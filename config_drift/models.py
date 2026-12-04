"""输入数据模型与解析。

输入 bundle 形如::

    {
      "host_id": "web-01",
      "releases": [
        {"version": "v3", "effective_at": "...",
         "artifacts": [{"name": "app.conf", "sha256": "...", "value": {...}}]}
      ],
      "deliveries": [
        {"delivery_id": "d1", "version": "v2", "received_at": "...",
         "artifacts": [{"name": "app.conf", "sha256": "..."}],
         "source": "config-center"}
      ],
      "starts": [
        {"process": "svc", "started_at": "...", "stopped_at": "...|null",
         "params": {"--config-version": "v1"}, "record_id": "s1"}
      ],
      "log_events": [
        {"at": "...", "process": "svc", "kind": "loaded|override|hash_verified",
         "name": "app.conf", "sha256": "...", "value": {...},
         "record_id": "e1", "detail": "..."}
      ],
      "log_coverage": [
        {"process": "svc", "from": "...", "to": "...", "source": "journald"}
      ],
      "analysis_window": {"from": "...", "to": "..."}   # 可选
    }

所有记录都可以带 ``record_id``；缺失时由解析器生成确定性 ID。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .timeutil import parse_ts


@dataclass(frozen=True)
class Identity:
    """配置工件的可比较身份。

    name 相同但 sha256 不同 => 回退后同名不同体；
    sha256 为 None => 没有散列证据，无法仅靠名字确认一致或不一致。
    """

    name: str
    sha256: str | None = None
    value: Any = None  # 发布声明里可带的结构化内容；None 表示未提供


@dataclass
class Artifact:
    name: str
    sha256: str | None
    value: Any = None

    def identity(self) -> Identity:
        return Identity(name=self.name, sha256=self.sha256, value=self.value)


@dataclass
class Release:
    version: str
    effective_at: float
    artifacts: dict[str, Artifact]
    record_id: str
    raw_index: int


@dataclass
class Delivery:
    delivery_id: str
    version: str
    received_at: float
    artifacts: dict[str, Artifact]
    source: str | None
    record_id: str
    raw_index: int


@dataclass
class Start:
    record_id: str
    process: str
    started_at: float
    stopped_at: float | None
    params: dict[str, str]
    raw_index: int


@dataclass
class LogEvent:
    record_id: str
    at: float
    process: str | None
    kind: str  # loaded | override | hash_verified | 其他
    name: str | None
    sha256: str | None
    value: Any
    detail: str | None
    raw_index: int


@dataclass
class Coverage:
    """日志采样覆盖区间 [from, to)；区间外 = 缺日志，而非"没有事件"。"""

    process: str | None
    start: float
    end: float
    source: str | None
    record_id: str


@dataclass
class Bundle:
    host_id: str | None
    releases: list[Release]
    deliveries: list[Delivery]
    starts: list[Start]
    log_events: list[LogEvent]
    coverage: list[Coverage]
    window: tuple[float, float] | None
    override_map: dict[str, str | None] = field(default_factory=dict)
    assumptions: list[str] = field(default_factory=list)


def _artifacts(raw: list[dict[str, Any]] | None) -> dict[str, Artifact]:
    out: dict[str, Artifact] = {}
    for i, item in enumerate(raw or []):
        if "name" not in item:
            raise ValueError(f"第 {i} 个工件缺少 name 字段")
        out[item["name"]] = Artifact(
            name=item["name"],
            sha256=item.get("sha256"),
            value=item.get("value"),
        )
    return out


def _id(item: dict[str, Any], prefix: str, index: int) -> str:
    return str(item.get("record_id") or f"{prefix}{index + 1}")


def parse_bundle(data: dict[str, Any]) -> Bundle:
    """解析并校验输入 bundle，时间统一转为 epoch 秒。"""
    assumptions: list[str] = []

    releases: list[Release] = []
    for i, r in enumerate(data.get("releases", [])):
        releases.append(
            Release(
                version=str(r["version"]),
                effective_at=parse_ts(r["effective_at"]),
                artifacts=_artifacts(r.get("artifacts")),
                record_id=_id(r, "R", i),
                raw_index=i,
            )
        )

    deliveries: list[Delivery] = []
    for i, d in enumerate(data.get("deliveries", [])):
        deliveries.append(
            Delivery(
                delivery_id=str(d.get("delivery_id") or f"d{i + 1}"),
                version=str(d["version"]),
                received_at=parse_ts(d["received_at"]),
                artifacts=_artifacts(d.get("artifacts")),
                source=d.get("source"),
                record_id=_id(d, "D", i),
                raw_index=i,
            )
        )

    starts: list[Start] = []
    for i, s in enumerate(data.get("starts", [])):
        stops = s.get("stopped_at")
        started = parse_ts(s["started_at"])
        stopped = parse_ts(stops) if stops is not None else None
        if stopped is not None and stopped < started:
            raise ValueError(
                f"启动记录 {_id(s, 'S', i)} 的 stopped_at 早于 started_at"
            )
        starts.append(
            Start(
                record_id=_id(s, "S", i),
                process=str(s.get("process") or "default"),
                started_at=started,
                stopped_at=stopped,
                params={str(k): str(v) for k, v in (s.get("params") or {}).items()},
                raw_index=i,
            )
        )

    events: list[LogEvent] = []
    for i, e in enumerate(data.get("log_events", [])):
        events.append(
            LogEvent(
                record_id=_id(e, "E", i),
                at=parse_ts(e["at"]),
                process=e.get("process"),
                kind=str(e.get("kind") or "loaded"),
                name=e.get("name"),
                sha256=e.get("sha256"),
                value=e.get("value"),
                detail=e.get("detail"),
                raw_index=i,
            )
        )

    coverage: list[Coverage] = []
    for i, c in enumerate(data.get("log_coverage", [])):
        coverage.append(
            Coverage(
                process=c.get("process"),
                start=parse_ts(c["from"]),
                end=parse_ts(c["to"]),
                source=c.get("source"),
                record_id=_id(c, "C", i),
            )
        )

    window = None
    if data.get("analysis_window"):
        w = data["analysis_window"]
        window = (parse_ts(w["from"]), parse_ts(w["to"]))
        if window[1] <= window[0]:
            raise ValueError("analysis_window 的 to 必须晚于 from")

    # 朴素时间戳检测（用于在报告中显式声明假设）
    def _is_naive(v: Any) -> bool:
        return isinstance(v, str) and not any(
            ch in v for ch in ("Z", "z", "+")
        ) and "T" in v and "-" in v

    for r in data.get("releases", []):
        if _is_naive(r.get("effective_at", "")):
            assumptions.append("存在不带时区的发布时间戳，按 UTC 解释")
            break

    bundle = Bundle(
        host_id=data.get("host_id"),
        releases=releases,
        deliveries=deliveries,
        starts=starts,
        log_events=events,
        coverage=coverage,
        window=window,
        override_map={
            str(k): (str(v) if v is not None else None)
            for k, v in (data.get("override_map") or {}).items()
        },
        assumptions=assumptions,
    )
    _validate(bundle)
    return bundle


def _validate(b: Bundle) -> None:
    # 发布版本号唯一、生效时间不重复
    seen_versions: set[str] = set()
    for r in b.releases:
        if r.version in seen_versions:
            raise ValueError(f"发布版本号重复: {r.version}")
        seen_versions.add(r.version)
    eff = sorted(r.effective_at for r in b.releases)
    if len(eff) != len(set(eff)):
        raise ValueError("存在相同 effective_at 的发布记录")

    # 接收记录引用的版本必须存在于发布清单
    known = seen_versions
    for d in b.deliveries:
        if d.version not in known:
            raise ValueError(
                f"接收记录 {d.record_id} 引用了未发布的版本 {d.version}"
            )

    # 启动参数引用的版本（若显式给出）也必须存在
    for s in b.starts:
        for key in ("--config-version", "--version", "-c"):
            if key in s.params and s.params[key] not in known:
                raise ValueError(
                    f"启动记录 {s.record_id} 的参数 {key} 引用了未发布版本 "
                    f"{s.params[key]}"
                )

    # 记录 ID 全局唯一
    ids: list[str] = []
    ids.extend(r.record_id for r in b.releases)
    ids.extend(d.record_id for d in b.deliveries)
    ids.extend(s.record_id for s in b.starts)
    ids.extend(e.record_id for e in b.log_events)
    ids.extend(c.record_id for c in b.coverage)
    dupes = {x for x in ids if ids.count(x) > 1}
    if dupes:
        raise ValueError(f"record_id 重复: {sorted(dupes)}")
