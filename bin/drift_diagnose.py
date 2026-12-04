#!/usr/bin/env python3 -I
"""隔离模式 CLI 包装器：显式注入仓库根目录后转交 config_drift.cli。

用法:
    python3 -I bin/drift_diagnose.py diagnose examples/01_rollback_same_name.json
"""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from config_drift.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
