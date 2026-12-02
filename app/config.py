"""运行期配置（均可被环境变量覆盖）。"""
from __future__ import annotations

import os

DB_PATH = os.environ.get("ARCHIVE_DB_PATH", os.path.join("data", "archive.db"))
# 后台轮换线程每个 tick 的间隔，便于观察“轮换进行中”的状态
TICK_SECONDS = float(os.environ.get("ROTATION_TICK_SECONDS", "0.8"))
# 单包密文准备的默认耗时（秒），可在网页上调整；只放缓一个包的准备，
# 便于在准备结束前试跑暂停。0 表示不额外放慢。
PREPARE_SECONDS = float(os.environ.get("ROTATION_PREPARE_SECONDS", "0"))
# 允许通过页面/API 调整的上限，避免把演示卡死
PREPARE_MAX_SECONDS = 30.0
SEED_SAMPLES = int(os.environ.get("SEED_SAMPLES", "5"))
