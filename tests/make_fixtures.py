"""生成 examples/ 下的样例 bundle。

按环境约定，样例数据是被分析的对象，生成脚本与数据目录分离，
并以 python3 -I 运行（隔离站点包与当前目录注入）。
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "examples"


def h(tag: str) -> str:
    return hashlib.sha256(tag.encode()).hexdigest()


def write(name: str, data: dict) -> None:
    (OUT / name).write_text(
        json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8"
    )


def scenario_rollback() -> None:
    """同名回退（v4 与 v1 同名但散列不同）+ 日志缺口。"""
    write("01_rollback_same_name.json", {
        "host_id": "web-01",
        "releases": [
            {"record_id": "R1", "version": "v1", "effective_at": "2026-11-01T00:00:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("A")}]},
            {"record_id": "R2", "version": "v2", "effective_at": "2026-11-01T00:10:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("B")}]},
            {"record_id": "R3", "version": "v3", "effective_at": "2026-11-01T00:30:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("C")}]},
            {"record_id": "R4", "version": "v4", "effective_at": "2026-11-01T00:40:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("A2")}]},
        ],
        "deliveries": [
            {"record_id": "D1", "delivery_id": "dlv-1", "version": "v1",
             "received_at": "2026-11-01T00:02:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("A")}]},
            {"record_id": "D2", "delivery_id": "dlv-2", "version": "v2",
             "received_at": "2026-11-01T00:12:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("B")}]},
            {"record_id": "D4", "delivery_id": "dlv-4", "version": "v4",
             "received_at": "2026-11-01T00:42:00Z",
             "artifacts": [{"name": "app.conf", "sha256": h("A2")}]},
        ],
        "starts": [
            {"record_id": "S1", "process": "svc",
             "started_at": "2026-11-01T00:05:00Z",
             "stopped_at": "2026-11-01T00:55:00Z", "params": {}},
        ],
        "log_events": [
            {"record_id": "E1", "at": "2026-11-01T00:05:10Z", "process": "svc",
             "kind": "loaded", "name": "app.conf", "sha256": h("A")},
            {"record_id": "E2", "at": "2026-11-01T00:15:00Z", "process": "svc",
             "kind": "loaded", "name": "app.conf", "sha256": h("B")},
        ],
        "log_coverage": [
            {"record_id": "C1", "process": "svc",
             "from": "2026-11-01T00:05:00Z", "to": "2026-11-01T00:25:00Z",
             "source": "journald-segment-1"},
        ],
        "analysis_window": {
            "from": "2026-11-01T00:00:00Z", "to": "2026-11-01T01:00:00Z",
        },
    })


def scenario_override() -> None:
    """启动参数把版本钉在 v1，发布已到 v2：实际加载与声明分离。"""
    write("02_startup_override.json", {
        "host_id": "db-02",
        "releases": [
            {"record_id": "R1", "version": "v1", "effective_at": "2026-11-02T00:00:00Z",
             "artifacts": [{"name": "db.conf", "sha256": h("X")}]},
            {"record_id": "R2", "version": "v2", "effective_at": "2026-11-02T00:20:00Z",
             "artifacts": [{"name": "db.conf", "sha256": h("Y")}]},
        ],
        "deliveries": [
            {"record_id": "D1", "delivery_id": "dlv-1", "version": "v1",
             "received_at": "2026-11-02T00:03:00Z",
             "artifacts": [{"name": "db.conf", "sha256": h("X")}]},
            {"record_id": "D2", "delivery_id": "dlv-2", "version": "v2",
             "received_at": "2026-11-02T00:22:00Z",
             "artifacts": [{"name": "db.conf", "sha256": h("Y")}]},
        ],
        "starts": [
            {"record_id": "S1", "process": "dbsvc",
             "started_at": "2026-11-02T00:10:00Z", "stopped_at": None,
             "params": {"--config-version": "v1"}},
        ],
        "log_events": [],
        "log_coverage": [
            {"record_id": "C1", "process": "dbsvc",
             "from": "2026-11-02T00:10:00Z", "to": "2026-11-02T00:40:00Z",
             "source": "file-log"},
        ],
        "analysis_window": {
            "from": "2026-11-02T00:00:00Z", "to": "2026-11-02T00:40:00Z",
        },
    })


def scenario_no_logs() -> None:
    """完全缺少本地日志：任何变化都只能是假设。"""
    write("03_missing_local_logs.json", {
        "host_id": "cache-03",
        "releases": [
            {"record_id": "R1", "version": "v1", "effective_at": "2026-11-03T00:00:00Z",
             "artifacts": [{"name": "cache.conf", "sha256": h("P")}]},
            {"record_id": "R2", "version": "v2", "effective_at": "2026-11-03T00:30:00Z",
             "artifacts": [{"name": "cache.conf", "sha256": h("Q")}]},
        ],
        "deliveries": [
            {"record_id": "D1", "delivery_id": "dlv-1", "version": "v2",
             "received_at": "2026-11-03T00:35:00Z",
             "artifacts": [{"name": "cache.conf", "sha256": h("Q")}]},
        ],
        "starts": [
            {"record_id": "S1", "process": "cache",
             "started_at": "2026-11-03T00:15:00Z", "stopped_at": None,
             "params": {}},
        ],
        "log_events": [],
        "log_coverage": [],
        "analysis_window": {
            "from": "2026-11-03T00:00:00Z", "to": "2026-11-03T01:00:00Z",
        },
    })


def scenario_hash_missing() -> None:
    """名字相同但双方都无散列：不可验证，不得判为漂移也不得判为一致。"""
    write("04_hash_unverifiable.json", {
        "host_id": "edge-04",
        "releases": [
            {"record_id": "R1", "version": "v1", "effective_at": "2026-11-04T00:00:00Z",
             "artifacts": [{"name": "edge.conf"}]},
            {"record_id": "R2", "version": "v2", "effective_at": "2026-11-04T00:20:00Z",
             "artifacts": [{"name": "edge.conf"}]},
        ],
        "deliveries": [
            {"record_id": "D1", "delivery_id": "dlv-1", "version": "v2",
             "received_at": "2026-11-04T00:25:00Z",
             "artifacts": [{"name": "edge.conf"}]},
        ],
        "starts": [
            {"record_id": "S1", "process": "edge",
             "started_at": "2026-11-04T00:05:00Z", "stopped_at": None,
             "params": {}},
        ],
        "log_events": [
            {"record_id": "E1", "at": "2026-11-04T00:06:00Z", "process": "edge",
             "kind": "loaded", "name": "edge.conf"},
            {"record_id": "E2", "at": "2026-11-04T00:30:00Z", "process": "edge",
             "kind": "loaded", "name": "edge.conf"},
        ],
        "log_coverage": [
            {"record_id": "C1", "process": "edge",
             "from": "2026-11-04T00:05:00Z", "to": "2026-11-04T00:40:00Z",
             "source": "journald"},
        ],
        "analysis_window": {
            "from": "2026-11-04T00:00:00Z", "to": "2026-11-04T00:40:00Z",
        },
    })


def scenario_clean() -> None:
    """全程一致：不应产生任何漂移/未决结论。"""
    write("05_clean.json", {
        "host_id": "ok-05",
        "releases": [
            {"record_id": "R1", "version": "v1", "effective_at": "2026-11-05T00:00:00Z",
             "artifacts": [{"name": "svc.conf", "sha256": h("Z")}]},
        ],
        "deliveries": [
            {"record_id": "D1", "delivery_id": "dlv-1", "version": "v1",
             "received_at": "2026-11-05T00:02:00Z",
             "artifacts": [{"name": "svc.conf", "sha256": h("Z")}]},
        ],
        "starts": [
            {"record_id": "S1", "process": "svc",
             "started_at": "2026-11-05T00:05:00Z", "stopped_at": None,
             "params": {}},
        ],
        "log_events": [
            {"record_id": "E1", "at": "2026-11-05T00:05:05Z", "process": "svc",
             "kind": "hash_verified", "name": "svc.conf", "sha256": h("Z")},
        ],
        "log_coverage": [
            {"record_id": "C1", "process": "svc",
             "from": "2026-11-05T00:05:00Z", "to": "2026-11-05T00:30:00Z",
             "source": "journald"},
        ],
        "analysis_window": {
            "from": "2026-11-05T00:00:00Z", "to": "2026-11-05T00:25:00Z",
        },
    })


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    scenario_rollback()
    scenario_override()
    scenario_no_logs()
    scenario_hash_missing()
    scenario_clean()
    print(f"样例已写入 {OUT}")
