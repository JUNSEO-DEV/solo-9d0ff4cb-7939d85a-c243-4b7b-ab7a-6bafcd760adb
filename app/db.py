"""SQLite 数据层：密钥、轮换轮次、归档三张表及全部状态机操作。"""
from __future__ import annotations

import sqlite3
import threading
import time
import uuid
from datetime import datetime, timezone

from . import config
from .crypto import (
    InvalidToken,
    encrypt_blob,
    generate_key,
    sha256_hex,
    try_decrypt_and_verify,
)

# 归档状态
PENDING = "pending"       # 本轮待切换
PREPARING = "preparing"   # 正在后台准备新密文（旧密文仍可用旧密钥读取）
SWITCHED = "switched"     # 本轮已切换
FAILED = "failed"         # 模拟切换失败，仍用旧密钥
IDLE = "idle"             # 上一轮结束后已切换、当前轮次不涉及

# 轮次状态
ROUND_ACTIVE = "active"
ROUND_DONE = "done"

_lock = threading.RLock()  # 串行化后台线程与请求线程的写事务


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, timeout=30)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


SCHEMA = """
CREATE TABLE IF NOT EXISTS keys (
    key_id        TEXT PRIMARY KEY,
    label         TEXT NOT NULL,
    material      TEXT NOT NULL,            -- Fernet key (base64)，演示用途
    active        INTEGER NOT NULL DEFAULT 1,
    retired_at    TEXT
);

CREATE TABLE IF NOT EXISTS rotation_rounds (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    old_key_id          TEXT NOT NULL REFERENCES keys(key_id),
    new_key_id          TEXT NOT NULL REFERENCES keys(key_id),
    state               TEXT NOT NULL DEFAULT 'active',
    switched_count      INTEGER NOT NULL DEFAULT 0,
    failed_count        INTEGER NOT NULL DEFAULT 0,
    bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
    started_at          TEXT NOT NULL,
    finished_at         TEXT
);

CREATE TABLE IF NOT EXISTS archives (
    id                  TEXT PRIMARY KEY,
    filename            TEXT NOT NULL,
    content_type        TEXT NOT NULL,
    plaintext_sha256    TEXT NOT NULL,
    ciphertext          BLOB NOT NULL,
    key_id              TEXT NOT NULL REFERENCES keys(key_id),
    status              TEXT NOT NULL DEFAULT 'idle',
    paused              INTEGER NOT NULL DEFAULT 0,
    fail_simulation     INTEGER NOT NULL DEFAULT 0,
    last_error          TEXT,
    bytes_rewritten     INTEGER NOT NULL DEFAULT 0,
    preparing_round_id  INTEGER,
    preparing_token     TEXT,
    updated_at          TEXT NOT NULL
);
"""


# --------------------------------------------------------------------------- #
# 初始化与样例数据
# --------------------------------------------------------------------------- #
SAMPLE_FILES = [
    ("quarterly-report.txt", "text/plain",
     b"Quarterly report\n=================\nRevenue: 1,203,442.10 CNY\n"
     b"Notes: backup vault rotation drill.\n" + b"x" * 2048),
    ("customers.csv", "text/csv",
     b"id,name,segment\n1,Alpha,enterprise\n2,Beta,smb\n3,Gamma,enterprise\n"
     + b"4,Delta,smb\n" * 400),
    ("manifest.json", "application/json",
     b'{"schema": 3, "shards": 7, "encrypted": true, "items": ['
     + b",".join(b'{"id": %d}' % i for i in range(300)) + b"]}"),
    ("engineering-notes.md", "text/markdown",
     b"# Engineering notes\n\n- rotate KEK quarterly\n- verify byte-identical "
     b"plaintext after rewrap\n" + b"detail line %d\n" * 500 % tuple(range(500))),
    ("logo.bin", "application/octet-stream",
     bytes(range(256)) * 16 + b"\x00\xff" * 512),
]


def init_db(seed: bool = True) -> None:
    """建表；空库时写入若干用首把密钥加密的样例归档。"""
    with _lock, get_conn() as conn:
        conn.executescript(SCHEMA)
        # 兼容旧库：补上“准备中”相关列（不破坏已有密文）
        columns = {r["name"] for r in conn.execute(
            "PRAGMA table_info(archives)")}
        if "preparing_round_id" not in columns:
            conn.execute("ALTER TABLE archives ADD COLUMN preparing_round_id INTEGER")
        if "preparing_token" not in columns:
            conn.execute("ALTER TABLE archives ADD COLUMN preparing_token TEXT")
        # 进程重启后可能残留“准备中”状态（准备只在内存里进行），恢复为
        # 待切换或暂停，让后台线程可以重新领取；旧密文本来就没动。
        conn.execute(
            "UPDATE archives SET status=CASE WHEN paused=1 THEN ? ELSE ? END, "
            "preparing_round_id=NULL, preparing_token=NULL WHERE status=?",
            (IDLE, PENDING, PREPARING),
        )
        conn.commit()
        if not seed or conn.execute(
                "SELECT 1 FROM archives LIMIT 1").fetchone():
            return

        key_material = generate_key()
        old_key_id = "key-v1"
        conn.execute(
            "INSERT INTO keys(key_id, label, material, active) VALUES (?,?,?,1)",
            (old_key_id, "初始主密钥 v1", key_material.decode()),
        )
        for filename, ctype, plaintext in SAMPLE_FILES[: config.SEED_SAMPLES]:
            archive_id = "arch-" + uuid.uuid4().hex[:10]
            ciphertext = encrypt_blob(key_material, plaintext)
            conn.execute(
                "INSERT INTO archives(id, filename, content_type, "
                "plaintext_sha256, ciphertext, key_id, status, updated_at) "
                "VALUES (?,?,?,?,?,?, 'idle', ?)",
                (archive_id, filename, ctype, sha256_hex(plaintext),
                 ciphertext, old_key_id, _now()),
            )
        conn.commit()


# --------------------------------------------------------------------------- #
# 状态读取
# --------------------------------------------------------------------------- #
def get_state() -> dict:
    with get_conn() as conn:
        keys = [dict(r) for r in conn.execute(
            "SELECT key_id, label, active, retired_at FROM keys "
            "ORDER BY key_id")]
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        active_round = dict(round_row) if round_row else None
        archives = [dict(r) for r in conn.execute(
            "SELECT id, filename, content_type, plaintext_sha256, key_id, "
            "status, paused, fail_simulation, last_error, bytes_rewritten, "
            "preparing_round_id, updated_at, "
            "length(ciphertext) AS ciphertext_len "
            "FROM archives ORDER BY id")]
        preparing = conn.execute(
            "SELECT id FROM archives WHERE status=? LIMIT 1",
            (PREPARING,)).fetchone()
        dependents = {
            r["key_id"]: r["n"]
            for r in conn.execute(
                "SELECT key_id, COUNT(*) AS n FROM archives GROUP BY key_id")
        }
    for key in keys:
        key["dependent_archives"] = dependents.get(key["key_id"], 0)
    return {
        "keys": keys,
        "active_round": active_round,
        "archives": archives,
        # 正在后台准备新密文的包（最多一个）；页面据此提示“准备中”
        "preparing_archive_id": preparing["id"] if preparing else None,
        "prepare_seconds": get_prepare_seconds(),
    }


def get_archive(archive_id: str) -> sqlite3.Row | None:
    with get_conn() as conn:
        return conn.execute(
            "SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()


def get_key_material(conn: sqlite3.Connection, key_id: str) -> bytes:
    row = conn.execute(
        "SELECT material FROM keys WHERE key_id=?", (key_id,)).fetchone()
    if row is None:
        raise LookupError(f"unknown key: {key_id}")
    return row["material"].encode()


# --------------------------------------------------------------------------- #
# 单包准备时长（页面可调，便于试跑“准备中被暂停”）
# --------------------------------------------------------------------------- #
_prepare_seconds_value = config.PREPARE_SECONDS


def get_prepare_seconds() -> float:
    return _prepare_seconds_value


def set_prepare_seconds(seconds) -> float:
    """设置单包准备耗时；限制在 [0, PREPARE_MAX_SECONDS]。"""
    global _prepare_seconds_value
    try:
        value = float(seconds)
    except (TypeError, ValueError):
        raise ValueError("准备时长必须是数字（秒）")
    if value < 0 or value > config.PREPARE_MAX_SECONDS:
        raise ValueError(f"准备时长需在 0 到 {config.PREPARE_MAX_SECONDS:g} 秒之间")
    _prepare_seconds_value = value
    return value


# --------------------------------------------------------------------------- #
# 下载：按归档当前依赖的密钥解密，逐字节还原
# --------------------------------------------------------------------------- #
def open_archive(archive_id: str) -> tuple[bytes, sqlite3.Row]:
    """返回 (明文, 归档行)。密钥不匹配/哈希不符时抛 InvalidToken/ValueError。

    准备中的包不提前换密钥：ciphertext/key_id 只在提交切换时才一起更新，
    因此这里拿到的始终是可以自洽解密的旧密文。
    """
    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM archives WHERE id=?", (archive_id,)).fetchone()
        if row is None:
            raise LookupError(archive_id)
        material = get_key_material(conn, row["key_id"])
        plaintext = try_decrypt_and_verify(
            material, row["ciphertext"], row["plaintext_sha256"])
    return plaintext, row


# --------------------------------------------------------------------------- #
# 轮换生命周期
# --------------------------------------------------------------------------- #
def start_rotation() -> dict:
    """创建新密钥并开启一轮轮换；已存在活动轮次时拒绝。"""
    with _lock, get_conn() as conn:
        existing = conn.execute(
            "SELECT id FROM rotation_rounds WHERE state='active'").fetchone()
        if existing:
            raise RuntimeError("已有正在进行的轮换轮次，请先等它结束或处理失败包")

        # 旧密钥 = 最近创建的启用密钥（即当前主密钥）。不能按 key_id 排序：
        # 上一把密钥尚未停用时它仍是启用状态，按 key_id 会误选到最早那把，
        # 导致新一轮没有任何归档可切而空转收尾。
        old = conn.execute(
            "SELECT key_id FROM keys WHERE active=1 "
            "ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if old is None:
            raise RuntimeError("没有可用的旧密钥")
        old_key_id = old["key_id"]

        n = conn.execute("SELECT COUNT(*) AS c FROM rotation_rounds").fetchone()["c"]
        new_key_id = f"key-v{n + 2}"
        conn.execute(
            "INSERT INTO keys(key_id, label, material, active) VALUES (?,?,?,1)",
            (new_key_id, f"轮换主密钥 v{n + 2}",
             generate_key().decode()),
        )
        cur = conn.execute(
            "INSERT INTO rotation_rounds(old_key_id, new_key_id, state, "
            "started_at) VALUES (?,?, 'active', ?)",
            (old_key_id, new_key_id, _now()),
        )
        round_id = cur.lastrowid
        # 所有仍依赖旧密钥的包归零本轮统计；未暂停的进入待切换。暂停的包
        # 保留状态等解除暂停，但绝不能把上一轮的改写字节算到本轮。
        conn.execute(
            "UPDATE archives SET status=?, last_error=NULL, "
            "bytes_rewritten=0, preparing_round_id=NULL, preparing_token=NULL "
            "WHERE key_id=? AND paused=0",
            (PENDING, old_key_id),
        )
        conn.execute(
            "UPDATE archives SET bytes_rewritten=0, preparing_round_id=NULL, "
            "preparing_token=NULL WHERE key_id=? AND paused=1",
            (old_key_id,),
        )
        conn.commit()
        return {"round_id": round_id, "old_key_id": old_key_id,
                "new_key_id": new_key_id}


def process_one_pending() -> dict | None:
    """后台线程调用：处理一个待切换包。

    分两段执行，中间不持有数据库锁：
      1. 准备：把状态从 pending 原子地改为 preparing 并领取一个 token，
         然后在锁外读取旧密文、完成“旧密钥解密 → 哈希校验 → 新密钥加密 →
         新密文回读校验”。期间旧密文与 key_id 完全不动，下载仍走旧密钥。
      2. 提交：重新加锁，只有在状态仍是 preparing 且 token 未被轮换（既没被
         暂停、也没被失败/收尾流程改写）时才一次性写入新密文、新 key_id 并
         计数。暂停发生在准备结束前时，本次准备结果直接丢弃，不改写、不计数。
    """
    claimed = _claim_pending()
    if claimed is None:
        return None
    if claimed.get("result"):
        return claimed  # 模拟失败，已在领取时记入本轮

    archive_id, round_id, token = claimed["archive_id"], claimed["round_id"], claimed["token"]

    # ---- 准备阶段：锁外进行，允许下载与暂停并发 ---- #
    try:
        new_ciphertext = _prepare_ciphertext(archive_id, round_id, token)
    except Exception as exc:
        log.exception("prepare failed for %s", archive_id)
        return _abort_prepare(archive_id, round_id, token, str(exc))

    # ---- 提交阶段：重新校验状态后再落库 ---- #
    return _commit_prepared(archive_id, round_id, token, new_ciphertext)


def _claim_pending() -> dict | None:
    """加锁领取一个待切换包；没有可处理包时尝试收尾轮次。"""
    with _lock, get_conn() as conn:
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        if round_row is None:
            return None
        # 严格串行：已有包在准备新密文时，本 tick 不再领取下一个包
        busy = conn.execute(
            "SELECT 1 FROM archives WHERE status=? LIMIT 1",
            (PREPARING,)).fetchone()
        if busy:
            return None
        # 顺序处理：已被领取但准备尚未结束的包在 preparing 状态，不会重复领取
        row = conn.execute(
            "SELECT * FROM archives WHERE status=? AND paused=0 "
            "ORDER BY id LIMIT 1", (PENDING,)).fetchone()
        if row is None:
            _maybe_finish_round(conn, round_row)
            conn.commit()
            return None

        # 模拟切换失败：原密文、原 key_id 完全不动
        if row["fail_simulation"]:
            conn.execute(
                "UPDATE archives SET status=?, last_error=?, updated_at=? "
                "WHERE id=?",
                (FAILED, "模拟故障：重封装中途切换失败（旧密文原样保留）",
                 _now(), row["id"]),
            )
            conn.execute(
                "UPDATE rotation_rounds SET failed_count=failed_count+1 "
                "WHERE id=?", (round_row["id"],))
            conn.commit()
            return {"archive_id": row["id"], "result": "failed",
                    "reason": "simulated failure"}

        token = uuid.uuid4().hex
        conn.execute(
            "UPDATE archives SET status=?, preparing_round_id=?, "
            "preparing_token=?, updated_at=? WHERE id=? AND status=?",
            (PREPARING, round_row["id"], token, _now(), row["id"], PENDING),
        )
        conn.commit()
        return {"archive_id": row["id"], "round_id": round_row["id"],
                "token": token}


def _prepare_ciphertext(archive_id: str, round_id: int, token: str) -> bytes:
    """锁外准备新密文，返回已自验的新密文。

    只读取密文与密钥，不写归档行：准备期间任何下载都继续用旧密钥读旧密文。
    """
    from .crypto import rewrap

    with get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM archives WHERE id=? AND status=? AND "
            "preparing_token=? AND preparing_round_id=?",
            (archive_id, PREPARING, token, round_id)).fetchone()
        if row is None:
            raise LookupError("准备中的归档已被暂停或状态变化")
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE id=?", (round_id,)).fetchone()
        if round_row is None:
            raise LookupError("轮次不存在")
        old_material = get_key_material(conn, round_row["old_key_id"])
        new_material = get_key_material(conn, round_row["new_key_id"])
        ciphertext = row["ciphertext"]
        expected_sha = row["plaintext_sha256"]

    # 可调的准备延迟：只放慢一个包，方便在结束前点暂停
    delay = get_prepare_seconds()
    if delay > 0:
        time.sleep(delay)

    new_ciphertext, _plaintext = rewrap(
        ciphertext, old_material, new_material, expected_sha)
    return new_ciphertext


def _abort_prepare(archive_id: str, round_id: int, token: str,
                   error: str) -> dict:
    """准备阶段异常：恢复为 pending 以便重试，不改动密文与 key_id。

    若期间已被暂停，则落到 idle（由解除暂停时补挂 pending），与正常暂停一致。
    """
    with _lock, get_conn() as conn:
        cur = conn.execute(
            "UPDATE archives SET status=CASE WHEN paused=1 THEN ? ELSE ? END, "
            "preparing_round_id=NULL, preparing_token=NULL, last_error=?, "
            "updated_at=? WHERE id=? AND status=? AND preparing_token=?",
            (IDLE, PENDING, f"准备新密文失败: {error}", _now(),
             archive_id, PREPARING, token),
        )
        conn.commit()
        if cur.rowcount == 0:
            return {"archive_id": archive_id, "result": "discarded",
                    "reason": "prepare result no longer applicable"}
    return {"archive_id": archive_id, "result": "prepare_failed",
            "reason": error}


def _commit_prepared(archive_id: str, round_id: int, token: str,
                     new_ciphertext: bytes) -> dict:
    """原子提交准备好的新密文；期间被暂停/改写则丢弃结果、不计数。"""
    with _lock, get_conn() as conn:
        row = conn.execute(
            "SELECT * FROM archives WHERE id=? AND status=? AND "
            "preparing_token=? AND preparing_round_id=?",
            (archive_id, PREPARING, token, round_id)).fetchone()
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE id=? AND state='active'",
            (round_id,)).fetchone()
        if row is None or round_row is None:
            # 准备期间被暂停（或轮次已收尾等）：旧密文保持原样，是否重新
            # 入队由暂停状态决定——暂停中的包解除暂停后再补挂 pending。
            conn.execute(
                "UPDATE archives SET status=?, preparing_round_id=NULL, "
                "preparing_token=NULL, updated_at=? "
                "WHERE id=? AND status=? AND preparing_token=?",
                (IDLE, _now(), archive_id, PREPARING, token),
            )
            conn.commit()
            return {"archive_id": archive_id, "result": "discarded",
                    "reason": "paused or round changed during prepare"}

        # 准备期间被标记模拟故障：按失败处理，旧密文与 key_id 原样保留
        if row["fail_simulation"]:
            conn.execute(
                "UPDATE archives SET status=?, last_error=?, "
                "preparing_round_id=NULL, preparing_token=NULL, "
                "bytes_rewritten=0, updated_at=? WHERE id=?",
                (FAILED, "模拟故障：重封装中途切换失败（旧密文原样保留）",
                 _now(), archive_id),
            )
            conn.execute(
                "UPDATE rotation_rounds SET failed_count=failed_count+1 "
                "WHERE id=?", (round_id,))
            conn.commit()
            return {"archive_id": archive_id, "result": "failed",
                    "reason": "simulated failure"}

        conn.execute(
            "UPDATE archives SET ciphertext=?, key_id=?, status=?, "
            "last_error=NULL, bytes_rewritten=?, preparing_round_id=NULL, "
            "preparing_token=NULL, updated_at=? WHERE id=?",
            (new_ciphertext, round_row["new_key_id"], SWITCHED,
             len(new_ciphertext), _now(), archive_id),
        )
        conn.execute(
            "UPDATE rotation_rounds SET switched_count=switched_count+1, "
            "bytes_rewritten=bytes_rewritten+? WHERE id=?",
            (len(new_ciphertext), round_id),
        )
        _maybe_finish_round(conn, round_row)
        conn.commit()
        return {"archive_id": archive_id, "result": "switched",
                "new_ciphertext_bytes": len(new_ciphertext)}


def _maybe_finish_round(conn: sqlite3.Connection, round_row: sqlite3.Row) -> None:
    """没有待处理/失败包、且不再有归档依赖本轮旧密钥时才收尾。

    暂停的包保持 idle 但仍挂在旧密钥上，因此轮次必须等它解除暂停并
    切换完成后才能结束。
    """
    pending = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE status=?", (PENDING,)
    ).fetchone()["c"]
    if pending:
        return
    # 后台正在准备新密文的包尚未提交切换，轮次必须等它处理完
    preparing = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE status=?", (PREPARING,)
    ).fetchone()["c"]
    if preparing:
        return
    failed = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE status=?", (FAILED,)
    ).fetchone()["c"]
    if failed:
        return
    on_old_key = conn.execute(
        "SELECT COUNT(*) AS c FROM archives WHERE key_id=?",
        (round_row["old_key_id"],),
    ).fetchone()["c"]
    if on_old_key:
        return
    conn.execute(
        "UPDATE rotation_rounds SET state=?, finished_at=? WHERE id=?",
        (ROUND_DONE, _now(), round_row["id"]),
    )
    conn.execute(
        "UPDATE archives SET status=? WHERE status=?", (IDLE, SWITCHED))


def retry_failed() -> dict:
    """把失败包重新置为 pending，让后台线程重试；只处理未换的包。"""
    with _lock, get_conn() as conn:
        round_row = conn.execute(
            "SELECT * FROM rotation_rounds WHERE state='active' "
            "ORDER BY id DESC LIMIT 1").fetchone()
        if round_row is None:
            raise RuntimeError("没有进行中的轮换轮次，无需重试")
        cur = conn.execute(
            "UPDATE archives SET status=?, last_error=NULL "
            "WHERE status=? AND paused=0", (PENDING, FAILED))
        if cur.rowcount == 0:
            raise RuntimeError("没有可重试的失败包（暂停的包请先解除暂停）")
        # 注意：轮次的 failed_count 是历史事实，重试不回零；
        # 页面实时失败数由 archives.status='failed' 动态统计。
        conn.commit()
        return {"requeued": cur.rowcount}


def set_paused(archive_id: str, paused: bool) -> None:
    """暂停/解除暂停。

    暂停一个正在准备新密文的包时：立即把状态从 preparing 改为 idle 并清空
    token，等于取消这次准备——背景线程随后算出的密文会在提交阶段因 token
    不匹配被丢弃，旧密文与 key_id 保持原样，本轮计数也不增加。请求不必
    等待准备结束，可立即返回成功。
    """
    with _lock, get_conn() as conn:
        row = conn.execute(
            "SELECT status FROM archives WHERE id=?", (archive_id,)
        ).fetchone()
        if row is None:
            raise LookupError(archive_id)
        if row["status"] == SWITCHED:
            raise RuntimeError("已切换完成的包不能再暂停本轮轮换")
        conn.execute(
            "UPDATE archives SET paused=?, "
            "status=CASE WHEN ?=1 AND status=? THEN ? ELSE status END, "
            "preparing_round_id=CASE WHEN ?=1 AND status=? THEN NULL "
            "  ELSE preparing_round_id END, "
            "preparing_token=CASE WHEN ?=1 AND status=? THEN NULL "
            "  ELSE preparing_token END "
            "WHERE id=?",
            (1 if paused else 0,
             1 if paused else 0, PREPARING, IDLE,
             1 if paused else 0, PREPARING,
             1 if paused else 0, PREPARING,
             archive_id),
        )
        # 解除暂停：把仍挂在旧密钥、属于本轮但尚未切换的包补回 pending。
        # 包含 idle 以及（理论上）遗留的失败包；switched 的包不受影响。
        if not paused:
            round_row = conn.execute(
                "SELECT * FROM rotation_rounds WHERE state='active' "
                "ORDER BY id DESC LIMIT 1").fetchone()
            if round_row is not None:
                conn.execute(
                    "UPDATE archives SET status=? WHERE id=? AND status IN (?,?) "
                    "AND key_id=?",
                    (PENDING, archive_id, IDLE, FAILED,
                     round_row["old_key_id"]),
                )
        conn.commit()


def set_fail_simulation(archive_id: str, enabled: bool) -> None:
    with _lock, get_conn() as conn:
        row = conn.execute(
            "SELECT status FROM archives WHERE id=?", (archive_id,)
        ).fetchone()
        if row is None:
            raise LookupError(archive_id)
        if row["status"] == SWITCHED:
            raise RuntimeError("已切换完成的包不能再设置故障模拟")
        conn.execute("UPDATE archives SET fail_simulation=? WHERE id=?",
                     (1 if enabled else 0, archive_id))
        conn.commit()


def retire_key(key_id: str) -> dict:
    """停用旧密钥。硬性前提：全库没有任何归档再依赖它，且所有归档都能
    不依赖它解密（逐包用各自当前密钥验证一遍）。"""
    with _lock, get_conn() as conn:
        key_row = conn.execute(
            "SELECT * FROM keys WHERE key_id=?", (key_id,)).fetchone()
        if key_row is None:
            raise LookupError(key_id)
        if not key_row["active"]:
            raise RuntimeError("该密钥已经停用")

        dependents = conn.execute(
            "SELECT COUNT(*) AS c FROM archives WHERE key_id=?", (key_id,)
        ).fetchone()["c"]
        if dependents:
            raise RuntimeError(
                f"仍有 {dependents} 个归档依赖该密钥，不能停用")

        active_round = conn.execute(
            "SELECT 1 FROM rotation_rounds WHERE state='active'").fetchone()
        if active_round:
            raise RuntimeError("轮换轮次尚未结束（还有失败/待处理包），不能停用")

        # 全库可脱旧密钥解密验证：逐包用其当前依赖密钥解密并核对哈希
        checked = 0
        for row in conn.execute("SELECT * FROM archives").fetchall():
            material = get_key_material(conn, row["key_id"])
            if row["key_id"] == key_id:  # 理论上不会发生，双保险
                raise RuntimeError("存在仍由该密钥加密的归档")
            try:
                try_decrypt_and_verify(
                    material, row["ciphertext"], row["plaintext_sha256"])
            except (InvalidToken, ValueError) as exc:
                raise RuntimeError(f"归档 {row['id']} 无法用当前密钥解密: {exc}")
            checked += 1

        conn.execute(
            "UPDATE keys SET active=0, retired_at=? WHERE key_id=?",
            (_now(), key_id))
        conn.commit()
        return {"retired_key_id": key_id, "verified_archives": checked}
