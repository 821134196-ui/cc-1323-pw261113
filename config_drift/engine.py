"""核心诊断引擎：时间线重建、逐窗比对、证据链与不确定性度量。

证据分级（tier）：
- OBSERVED：输入记录直接给出的事实（日志加载事件、散列校验、启动参数本身）。
- ENTAILED：由记录 + 报告中显式声明的假设推出（如"无重载事件则配置保持不变"）。
- UNKNOWN：证据不足，只能产生带 ``asserted=false`` 标记的假设，绝不写成事实。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

from .models import Bundle, Coverage, Identity, LogEvent, Release, Start

OBSERVED = "OBSERVED"
ENTAILED = "ENTAILED"
UNKNOWN = "UNKNOWN"

# 加载段的状态种类
ACTIVE = "ACTIVE"          # 有进程在运行，加载值已知或可推断
NO_PROCESS = "NO_PROCESS"  # 无运行进程，不存在"实际加载值"
GAP = "GAP"                # 进程在运行，但证据不足

# 未知原因码
R_NO_LOGS = "NO_LOGS_AT_ALL"
R_OUTSIDE = "OUTSIDE_SAMPLING"
R_GAP_INSIDE = "GAP_WITHIN_SAMPLING"
R_HASH = "HASH_UNVERIFIABLE"

# 报告中显式声明的假设（每条 ENTAILED 结论都能回溯到这里）
ASSUMPTION_PERSIST = (
    "A1: 在没有重载/重启事件的区间内，进程实际加载的配置保持不变"
)
ASSUMPTION_START_ENTAIL = (
    "A2: 进程启动且无加载日志时，按启动时刻最近接收的工件推断其加载内容；"
    "该推断为 ENTAILED 而非 OBSERVED"
)
ASSUMPTION_PARAM_HONORED = (
    "A3: 启动参数中的版本/配置覆盖被进程实际生效；参数记录本身是 OBSERVED，"
    "但参数指向的具体文件内容未经字节级验证"
)
ASSUMPTION_NAIVE_UTC = "A4: 不带时区的时间戳按 UTC 解释"


@dataclass
class LoadedSegment:
    start: float
    end: float | None
    kind: str                      # ACTIVE / NO_PROCESS / GAP
    identity: Identity | None
    tier: str
    source: str                    # log_loaded / log_verified / log_override /
    #                              # start_override / start_entail / none
    support: list[str]
    process: str | None
    unknown_reason: str | None = None
    override_param: str | None = None


@dataclass
class Window:
    start: float
    end: float
    key: str
    expected: Identity | None
    expected_support: list[str]
    received: Identity | None
    received_support: list[str]
    loaded: LoadedSegment | None


@dataclass
class Finding:
    finding_id: str
    kind: str                      # 见下方 KIND_*
    key: str
    start: float
    end: float | None
    expected: Identity | None
    actual: Identity | None
    tier: str
    cause: str | None
    support: list[str]
    windows: int
    detail: str
    relations: dict[str, str] = field(default_factory=dict)


KIND_RUNTIME_DRIFT = "RUNTIME_DRIFT"        # 实际加载 vs 发布声明
KIND_DELIVERY_DRIFT = "DELIVERY_DRIFT"      # 主机接收 vs 发布声明
KIND_UNRESOLVED = "UNRESOLVED_RUNTIME"      # 无法确认实际加载值
KIND_UNDECLARED = "UNDECLARED_LOAD"         # 加载了发布清单中不存在的工件
KIND_DELIVERY_GAP = "DELIVERY_GAP"          # 声明已发布但主机无接收记录
KIND_UNVERIFIABLE = "HASH_UNVERIFIABLE"     # 同名但散列不足，无法确认同体
KIND_NO_PROCESS = "NO_PROCESS"              # 信息类：窗口内无运行进程


def compare_identity(expected: Identity | None, actual: Identity | None) -> str:
    """返回 MATCH / NAME_DIFF / HASH_DIFF / HASH_UNVERIFIED / ABSENT。

    名字相同永远不能推出散列相同；任一散列缺失只能得到 HASH_UNVERIFIED。
    """
    if expected is None or actual is None:
        return "ABSENT"
    if expected.name != actual.name:
        return "NAME_DIFF"
    if expected.sha256 is None or actual.sha256 is None:
        return "HASH_UNVERIFIED"
    if expected.sha256 != actual.sha256:
        return "HASH_DIFF"
    return "MATCH"


class Engine:
    def __init__(self, bundle: Bundle):
        self.b = bundle
        self.notes: list[dict[str, Any]] = []
        self.assumptions: list[str] = []
        self.release_by_version: dict[str, Release] = {
            r.version: r for r in bundle.releases
        }
        self.all_keys = self._collect_keys()
        self.override_map = self._load_override_map()

    # ------------------------------------------------------------------ #
    # 基础索引
    # ------------------------------------------------------------------ #
    def _collect_keys(self) -> list[str]:
        keys: set[str] = set()
        for r in self.b.releases:
            keys.update(r.artifacts)
        for d in self.b.deliveries:
            keys.update(d.artifacts)
        for e in self.b.log_events:
            if e.name:
                keys.add(e.name)
        return sorted(keys)

    def _load_override_map(self) -> dict[str, str | None]:
        # 参数名 -> 工件名；None 表示参数值本身即工件名；"@VERSION" 表示
        # 参数值是发布版本号（版本级覆盖，展开为该版本全部工件）。
        mapping: dict[str, str | None] = {
            "--config": None,
            "-c": None,
            "--config-file": None,
            "--config-version": "@VERSION",
            "--version": "@VERSION",
        }
        mapping.update(self.b.override_map)
        return mapping

    def horizon(self) -> tuple[float, float]:
        if self.b.window:
            return self.b.window
        times: list[float] = []
        times.extend(r.effective_at for r in self.b.releases)
        times.extend(d.received_at for d in self.b.deliveries)
        times.extend(s.started_at for s in self.b.starts)
        times.extend(s.stopped_at for s in self.b.starts if s.stopped_at)
        times.extend(e.at for e in self.b.log_events)
        times.extend(c.start for c in self.b.coverage)
        times.extend(c.end for c in self.b.coverage)
        if not times:
            raise ValueError("输入中没有任何时间记录，无法确定分析区间")
        return min(times), max(times)

    # ------------------------------------------------------------------ #
    # 发布 / 接收时间线（按工件名）
    # ------------------------------------------------------------------ #
    def _expected_timeline(self, key: str) -> list[tuple[float, Identity, str]]:
        """返回 [(at, identity, record_id), ...]，按时间升序。"""
        out = []
        for r in sorted(self.b.releases, key=lambda x: x.effective_at):
            art = r.artifacts.get(key)
            if art is not None:
                out.append((r.effective_at, art.identity(), r.record_id))
        return out

    def _received_timeline(self, key: str) -> list[tuple[float, Identity, str]]:
        out = []
        for d in sorted(self.b.deliveries, key=lambda x: x.received_at):
            art = d.artifacts.get(key)
            if art is not None:
                out.append((d.received_at, art.identity(), d.record_id))
        return out

    @staticmethod
    def _at(timeline: list[tuple[float, Identity, str]], t: float
            ) -> tuple[Identity | None, list[str]]:
        current: Identity | None = None
        support: list[str] = []
        for at, ident, rid in timeline:
            if at <= t:
                current, support = ident, [rid]
            else:
                break
        return current, support

    # ------------------------------------------------------------------ #
    # 启动参数覆盖解析
    # ------------------------------------------------------------------ #
    def _resolve_override(self, start: Start) -> dict[str, tuple[Identity, str]]:
        """把启动参数解析为 {工件名: (identity, 原始参数)}。

        三条规则，全部基于输入中实际存在的数据，不发明语义：
        1. 显式 override_map；
        2. 参数值等于某个已发布版本号 -> 该版本下全部工件（版本级覆盖）；
        3. 参数值等于某个已知工件名 -> 覆盖该工件（散列未知）。
        """
        result: dict[str, tuple[Identity, str]] = {}
        for param, raw_value in start.params.items():
            if param not in self.override_map:
                if any(tok in param.lower() for tok in ("config", "feature", "flag")):
                    self.notes.append({
                        "type": "UNMAPPED_CONFIG_PARAM",
                        "record_id": start.record_id,
                        "param": param,
                        "message": (
                            f"启动参数 {param} 看起来与配置相关，但无法映射到具体工件，"
                            "其影响未纳入比对"
                        ),
                    })
                continue
            mapped_key = self.override_map[param]

            # 版本级覆盖：值必须是真实发布过的版本号
            if mapped_key == "@VERSION" or raw_value in self.release_by_version:
                if raw_value not in self.release_by_version:
                    self.notes.append({
                        "type": "UNMAPPED_CONFIG_PARAM",
                        "record_id": start.record_id,
                        "param": param,
                        "message": (
                            f"启动参数 {param} 引用的版本 {raw_value!r} 不存在于发布清单，"
                            "无法推断其加载内容"
                        ),
                    })
                    continue
                rel = self.release_by_version[raw_value]
                for name, art in rel.artifacts.items():
                    result[name] = (art.identity(), f"{param}={raw_value}")
                continue

            target = mapped_key if mapped_key else raw_value
            if target in self.all_keys:
                result[target] = (
                    Identity(name=target, sha256=None),
                    f"{param}={raw_value}",
                )
            else:
                self.notes.append({
                    "type": "UNMAPPED_CONFIG_PARAM",
                    "record_id": start.record_id,
                    "param": param,
                    "message": f"参数 {param} 的值 {raw_value!r} 无法对应任何已知工件",
                })
        return result

    # ------------------------------------------------------------------ #
    # 实际加载时间线
    # ------------------------------------------------------------------ #
    def _coverage_at(self, t: float, process: str | None) -> Coverage | None:
        for c in self.b.coverage:
            # process=None 的覆盖声明视为对所有进程生效
            if c.process is not None and process is not None and c.process != process:
                continue
            if c.start <= t < c.end:
                return c
        return None

    def _coverage_support(self, t: float, process: str | None) -> list[str]:
        cov = self._coverage_at(t, process)
        return [cov.record_id] if cov else []

    def _process_boundary_support(self, t: float) -> list[str]:
        """无直接停止记录时，找出界定"此刻无进程"的最近启动记录。"""
        out: list[str] = []
        later = [s for s in self.b.starts if s.started_at > t]
        if later:
            out.append(min(later, key=lambda s: s.started_at).record_id)
        earlier_open = [s for s in self.b.starts
                        if s.stopped_at is not None and s.stopped_at <= t]
        if earlier_open:
            out.append(max(earlier_open, key=lambda s: s.stopped_at).record_id)
        return out

    def _build_loaded_timeline(self, key: str) -> list[LoadedSegment]:
        # 收集与该 key 相关的事实：(time, order, kind, payload)
        # 注意：即使进程没有任何该 key 的日志，它的 START 也必须保留——
        # 启动参数覆盖可能是唯一的加载证据来源。
        facts: list[tuple[float, int, str, Any]] = []

        events_by_process: dict[str, list[LogEvent]] = {}
        for ev in self.b.log_events:
            if ev.name == key and ev.kind in ("loaded", "override", "hash_verified"):
                events_by_process.setdefault(ev.process or "default", []).append(ev)
                facts.append((ev.at, 2, "EVENT", ev))

        overrides_by_start: dict[str, dict[str, tuple[Identity, str]]] = {}
        # 只要工件出现在发布或接收清单中，任何进程的启动/停止都与其加载状态
        # 相关（无覆盖、无日志的启动恰恰是 UNRESOLVED 的主要来源）。
        key_is_managed = any(
            key in r.artifacts for r in self.b.releases
        ) or any(key in d.artifacts for d in self.b.deliveries)
        for st in self.b.starts:
            ov = self._resolve_override(st)
            overrides_by_start[st.record_id] = ov
            touches = (
                bool(ov.get(key))
                or st.process in events_by_process
                or key_is_managed
            )
            if touches:
                facts.append((st.started_at, 0, "START", st))
                if st.stopped_at is not None:
                    facts.append((st.stopped_at, 1, "STOP", st))

        facts.sort(key=lambda x: (x[0], x[1]))

        segments: list[LoadedSegment] = []
        cur: LoadedSegment | None = None

        def close(seg: LoadedSegment | None, end: float) -> None:
            if seg is not None and seg.end is None:
                seg.end = end

        for at, _order, kind, payload in facts:
            if kind == "START":
                st: Start = payload
                close(cur, at)
                ov = overrides_by_start[st.record_id].get(key)
                if ov is not None:
                    identity, raw_param = ov
                    cur = LoadedSegment(
                        start=at, end=None, kind=ACTIVE, identity=identity,
                        tier=ENTAILED, source="start_override",
                        support=[st.record_id], process=st.process,
                        override_param=raw_param,
                    )
                else:
                    ident, sup = self._at(self._received_timeline(key), at)
                    if ident is not None:
                        cur = LoadedSegment(
                            start=at, end=None, kind=ACTIVE, identity=ident,
                            tier=ENTAILED, source="start_entail",
                            support=[st.record_id] + sup, process=st.process,
                        )
                    else:
                        reason = (R_NO_LOGS if not self.b.coverage
                                  else R_GAP_INSIDE)
                        cur = LoadedSegment(
                            start=at, end=None, kind=GAP, identity=None,
                            tier=UNKNOWN, source="none",
                            support=[st.record_id] + self._coverage_support(
                                at, st.process),
                            process=st.process, unknown_reason=reason,
                        )
                segments.append(cur)
            elif kind == "STOP":
                close(cur, at)
                seg = LoadedSegment(
                    start=at, end=None, kind=NO_PROCESS, identity=None,
                    tier=OBSERVED, source="none",
                    support=[payload.record_id], process=payload.process,
                )
                cur = seg
                segments.append(seg)
            elif kind == "EVENT":
                ev: LogEvent = payload
                close(cur, at)
                source = {
                    "loaded": "log_loaded",
                    "override": "log_override",
                    "hash_verified": "log_verified",
                }[ev.kind]
                identity = Identity(
                    name=ev.name or key, sha256=ev.sha256, value=ev.value
                )
                process = ev.process or "default"
                if cur is None or cur.kind == NO_PROCESS:
                    self.notes.append({
                        "type": "EVENT_WITHOUT_START",
                        "record_id": ev.record_id,
                        "message": (
                            f"日志事件 {ev.record_id} 没有对应的进程启动记录，"
                            "仅按事件本身认定加载状态"
                        ),
                    })
                cur = LoadedSegment(
                    start=at, end=None, kind=ACTIVE, identity=identity,
                    tier=OBSERVED, source=source, support=[ev.record_id],
                    process=process,
                    override_param=(f"log:{ev.detail}" if ev.kind == "override"
                                    and ev.detail else None),
                )
                segments.append(cur)

        # 起点之前没有任何进程事实：不是"缺日志"，而是无运行进程
        lo, hi = self.horizon()
        if not segments or segments[0].start > lo:
            first = segments[0].start if segments else hi
            segments.insert(0, LoadedSegment(
                start=lo, end=first, kind=NO_PROCESS, identity=None,
                tier=ENTAILED, source="none", support=[], process=None,
                unknown_reason="NO_PROCESS_RECORD_IN_RANGE",
            ))
        # 末端开放段由 horizon 收口
        if segments:
            close(segments[-1], hi)
        return [s for s in segments if s.end is None or s.end > s.start]

    def _loaded_at(self, timeline: list[LoadedSegment], t: float
                   ) -> LoadedSegment | None:
        for seg in timeline:
            end = seg.end if seg.end is not None else float("inf")
            if seg.start <= t < end:
                return seg
        return None

    def _coverage_adjusted(self, seg: LoadedSegment, t: float) -> LoadedSegment:
        """日志类证据离开采样区间后降级为 UNKNOWN；启动记录类证据不受影响。"""
        if seg.kind != ACTIVE or not seg.source.startswith("log_"):
            return seg
        if self._coverage_at(t, seg.process) is None:
            reason = R_NO_LOGS if not self.b.coverage else R_OUTSIDE
            return LoadedSegment(
                start=seg.start, end=seg.end, kind=GAP, identity=None,
                tier=UNKNOWN, source=seg.source, support=list(seg.support),
                process=seg.process, unknown_reason=reason,
            )
        return seg
    # ------------------------------------------------------------------ #
    # 完整性检查
    # ------------------------------------------------------------------ #
    def _integrity_checks(self) -> None:
        # 日志事件落在所有声明的采样区间之外
        for ev in self.b.log_events:
            if self._coverage_at(ev.at, ev.process) is None and self.b.coverage:
                self.notes.append({
                    "type": "EVENT_OUTSIDE_COVERAGE",
                    "record_id": ev.record_id,
                    "message": (
                        f"日志事件 {ev.record_id} 位于声明的日志采样区间之外，"
                        "采样区间声明可能不完整"
                    ),
                })
        # 同一进程采样区间重叠
        by_proc: dict[str, list[Coverage]] = {}
        for c in self.b.coverage:
            by_proc.setdefault(c.process or "*", []).append(c)
        for proc, covs in by_proc.items():
            covs.sort(key=lambda c: c.start)
            for a, b2 in zip(covs, covs[1:]):
                if b2.start < a.end:
                    self.notes.append({
                        "type": "OVERLAPPING_COVERAGE",
                        "record_id": f"{a.record_id},{b2.record_id}",
                        "message": f"进程 {proc} 的日志采样区间存在重叠",
                    })
        # 接收时间早于其版本发布时间（时钟/顺序异常）
        for d in self.b.deliveries:
            rel = self.release_by_version.get(d.version)
            if rel and d.received_at < rel.effective_at:
                self.notes.append({
                    "type": "RECEIPT_BEFORE_RELEASE",
                    "record_id": d.record_id,
                    "message": (
                        f"接收记录 {d.record_id} 的时间早于版本 {d.version} "
                        "的发布生效时间"
                    ),
                })
        # 接收到发布清单中不存在的工件
        released_names = {n for r in self.b.releases for n in r.artifacts}
        for d in self.b.deliveries:
            for name in d.artifacts:
                if name not in released_names:
                    self.notes.append({
                        "type": "UNDECLARED_ARTIFACT",
                        "record_id": d.record_id,
                        "message": f"接收记录包含发布清单中不存在的工件 {name}",
                    })

    # ------------------------------------------------------------------ #
    # 主分析流程
    # ------------------------------------------------------------------ #
    def analyze(self) -> dict[str, Any]:
        self.assumptions = [ASSUMPTION_PERSIST, ASSUMPTION_START_ENTAIL,
                            ASSUMPTION_PARAM_HONORED]
        if self.b.assumptions:
            self.assumptions.append(ASSUMPTION_NAIVE_UTC)
        self._integrity_checks()

        lo, hi = self.horizon()
        boundaries = {lo, hi}
        for r in self.b.releases:
            boundaries.add(r.effective_at)
        for d in self.b.deliveries:
            boundaries.add(d.received_at)
        for st in self.b.starts:
            boundaries.add(st.started_at)
            if st.stopped_at is not None:
                boundaries.add(st.stopped_at)
        for ev in self.b.log_events:
            boundaries.add(ev.at)
        for c in self.b.coverage:
            boundaries.add(c.start)
            boundaries.add(c.end)
        ticks = sorted(t for t in boundaries if lo <= t <= hi)
        windows = [(a, b2) for a, b2 in zip(ticks, ticks[1:]) if b2 > a]

        loaded_timelines = {k: self._build_loaded_timeline(k) for k in self.all_keys}

        rows: list[dict[str, Any]] = []
        for key in self.all_keys:
            exp_tl = self._expected_timeline(key)
            rec_tl = self._received_timeline(key)
            for w_start, w_end in windows:
                t = w_start
                expected, exp_sup = self._at(exp_tl, t)
                received, rec_sup = self._at(rec_tl, t)
                seg = self._loaded_at(loaded_timelines[key], t)
                if seg is not None:
                    seg = self._coverage_adjusted(seg, t)
                rows.append(self._classify(key, w_start, w_end, expected,
                                           exp_sup, received, rec_sup, seg))

        findings = self._aggregate(rows)
        hypotheses = self._hypotheses(rows)
        uncertainty = self._uncertainty(rows, windows)
        collections = self._collections(rows, uncertainty)
        chains = self._evidence_chains(findings, rows)
        divergence = self._first_divergence(findings)

        report = {
            "schema_version": "1.0",
            "host_id": self.b.host_id,
            "analysis_window": {"from": lo, "to": hi},
            "assumptions": self.assumptions,
            "integrity_notes": self.notes,
            "findings": [self._finding_dict(f) for f in findings],
            "first_divergence": divergence,
            "hypotheses": hypotheses,
            "uncertainty": uncertainty,
            "collection_recommendations": collections,
            "evidence_chains": chains,
            "window_count": len(windows),
        }
        self.fill_ambiguity(report)
        return report

    # ------------------------------------------------------------------ #
    # 单窗口分类
    # ------------------------------------------------------------------ #
    def _classify(self, key: float, start: float, end: float,
                  expected: Identity | None, exp_sup: list[str],
                  received: Identity | None, rec_sup: list[str],
                  seg: LoadedSegment | None) -> dict[str, Any]:
        row: dict[str, Any] = {
            "key": key, "start": start, "end": end,
            "expected": expected, "expected_support": exp_sup,
            "received": received, "received_support": rec_sup,
            "segment": seg,
            "runtime_status": None, "delivery_status": None,
            "cause": None, "support": [], "delivery_support": [],
        }
        # ---- 接收侧（独立于进程） ----
        if expected is not None:
            if received is None:
                row["delivery_status"] = "DELIVERY_GAP"
            else:
                cmp_d = compare_identity(expected, received)
                row["delivery_status"] = {
                    "MATCH": "DELIVERY_MATCH",
                    "HASH_DIFF": "DELIVERY_DRIFT",
                    "NAME_DIFF": "DELIVERY_DRIFT",
                    "HASH_UNVERIFIED": "DELIVERY_HASH_UNVERIFIED",
                }[cmp_d]
                # 接收记录只支撑接收侧结论，不进入运行侧证据链
                row["delivery_support"] = list(rec_sup)
        else:
            row["delivery_support"] = []

        # ---- 运行侧 ----
        if seg is None or seg.kind == GAP:
            reason = seg.unknown_reason if seg else R_NO_LOGS
            row["runtime_status"] = "UNRESOLVED"
            row["cause"] = reason
            # 只收集运行侧证据（启动/日志/覆盖声明），接收记录不属于运行证据
            row["support"].extend(seg.support if seg else [])
            return row

        if seg.kind == NO_PROCESS:
            row["runtime_status"] = "NO_PROCESS"
            row["support"].extend(seg.support)
            # 无直接停止记录时，用覆盖该时刻的启动/覆盖声明界定无进程区间
            if not row["support"]:
                row["support"].extend(self._process_boundary_support(t=start))
            return row

        actual = seg.identity
        # 运行侧证据 = 加载证据本身 + 当前生效的发布声明（期望一侧必须可回放）
        row["support"].extend(seg.support)
        row["support"].extend(exp_sup)
        if expected is None:
            row["runtime_status"] = "UNDECLARED_LOAD"
            row["cause"] = seg.source
            return row

        cmp_r = compare_identity(expected, actual)
        if cmp_r in ("HASH_DIFF", "NAME_DIFF"):
            row["runtime_status"] = "RUNTIME_DRIFT"
            row["cause"] = (
                "STARTUP_OVERRIDE" if seg.source == "start_override"
                else "LOGGED_OVERRIDE" if seg.source == "log_override"
                else "HASH_DIFF" if cmp_r == "HASH_DIFF" else "NAME_DIFF"
            )
        elif cmp_r == "HASH_UNVERIFIED":
            row["runtime_status"] = "HASH_UNVERIFIABLE"
            row["cause"] = R_HASH
        else:
            row["runtime_status"] = (
                "MATCH_OVERRIDE" if seg.source in (
                    "start_override", "log_override") else "MATCH"
            )

        # 加载值与接收值的关系（用于区分"回退后本地保留"等剧情）
        if received is not None and actual is not None:
            row["loaded_vs_received"] = compare_identity(received, actual)
        return row

    # ------------------------------------------------------------------ #
    # 相邻同类窗口聚合为 finding
    # ------------------------------------------------------------------ #
    def _aggregate(self, rows: list[dict[str, Any]]) -> list[Finding]:
        findings: list[Finding] = []
        counter = 0
        for key in self.all_keys:
            key_rows = [r for r in rows if r["key"] == key]
            groups: list[list[dict[str, Any]]] = []
            last_sig = None
            for r in key_rows:
                sig = (r["runtime_status"], r["delivery_status"], r["cause"])
                if sig != last_sig or not groups:
                    groups.append([r])
                else:
                    groups[-1].append(r)
                last_sig = sig

            for grp in groups:
                emitted = self._emit_group(key, grp, counter)
                for f in emitted:
                    counter += 1
                    findings.append(f)
        findings.sort(key=lambda f: (f.start, f.key, f.kind))
        for i, f in enumerate(findings, 1):
            f.finding_id = f"F{i:03d}"
        return findings

    def _emit_group(self, key: str, grp: list[dict[str, Any]],
                    counter: int) -> list[Finding]:
        first, last = grp[0], grp[-1]
        start, end = first["start"], last["end"]
        out: list[Finding] = []
        rs, ds, cause = first["runtime_status"], first["delivery_status"], first["cause"]
        seg = first["segment"]
        support = sorted({s for r in grp for s in r["support"]})

        runtime_map = {
            "RUNTIME_DRIFT": KIND_RUNTIME_DRIFT,
            "UNRESOLVED": KIND_UNRESOLVED,
            "UNDECLARED_LOAD": KIND_UNDECLARED,
            "HASH_UNVERIFIABLE": KIND_UNVERIFIABLE,
            "NO_PROCESS": KIND_NO_PROCESS,
        }
        if rs in runtime_map:
            kind = runtime_map[rs]
            tier = seg.tier if seg else UNKNOWN
            actual = seg.identity if seg else None
            detail = self._detail(kind, key, cause, first)
            out.append(Finding(
                finding_id=f"F{counter:03d}", kind=kind, key=key,
                start=start, end=end, expected=first["expected"],
                actual=actual, tier=tier, cause=cause, support=support,
                windows=len(grp), detail=detail,
                relations={"loaded_vs_received": first.get("loaded_vs_received", "")}
                if first.get("loaded_vs_received") else {},
            ))

        if ds in ("DELIVERY_DRIFT", "DELIVERY_GAP", "DELIVERY_HASH_UNVERIFIED"):
            kind = {
                "DELIVERY_DRIFT": KIND_DELIVERY_DRIFT,
                "DELIVERY_GAP": KIND_DELIVERY_GAP,
                "DELIVERY_HASH_UNVERIFIED": KIND_UNVERIFIABLE,
            }[ds]
            d_support = sorted({s for r in grp for s in r["expected_support"]}
                               | {s for r in grp for s in r["delivery_support"]})
            out.append(Finding(
                finding_id=f"F{counter + len(out):03d}", kind=kind, key=key,
                start=start, end=end, expected=first["expected"],
                actual=first["received"], tier=OBSERVED,
                cause="RECEIPT_HASH_DIFF" if ds == "DELIVERY_DRIFT" else cause,
                support=d_support, windows=len(grp),
                detail=self._detail(kind, key, ds, first),
            ))
        return out

    def _finding_dict(self, f: Finding) -> dict[str, Any]:
        def ident(i: Identity | None) -> dict[str, Any] | None:
            if i is None:
                return None
            return {"name": i.name, "sha256": i.sha256,
                    "value_present": i.value is not None}

        return {
            "finding_id": f.finding_id,
            "kind": f.kind,
            "key": f.key,
            "window": {"from": f.start, "to": f.end},
            "expected_identity": ident(f.expected),
            "actual_identity": ident(f.actual),
            "evidence_tier": f.tier,
            "cause": f.cause,
            "support_record_ids": f.support,
            "window_count": f.windows,
            "detail": f.detail,
            "relations": f.relations,
        }

    def _detail(self, kind: str, key: str, cause: str | None,
                row: dict[str, Any]) -> str:
        exp = row["expected"]
        act = row.get("received") if kind == KIND_DELIVERY_DRIFT else (
            row["segment"].identity if row["segment"] else None)
        exp_h = exp.sha256[:12] if exp and exp.sha256 else "无散列"
        act_h = act.sha256[:12] if act and act.sha256 else "无散列"
        texts = {
            KIND_RUNTIME_DRIFT: (
                f"工件 {key} 实际加载值与发布声明分离：期望散列 {exp_h}，"
                f"实际散列 {act_h}（原因：{cause}）"
            ),
            KIND_DELIVERY_DRIFT: (
                f"工件 {key} 主机接收版本与发布声明不同名同体校验失败："
                f"期望散列 {exp_h}，接收散列 {act_h}"
            ),
            KIND_UNRESOLVED: (
                f"工件 {key} 在该区间内无法确认实际加载值（{cause}）；"
                "仅生成假设，不得据此断言发生过变化"
            ),
            KIND_UNDECLARED: f"工件 {key} 被加载但不存在于任何发布声明",
            KIND_DELIVERY_GAP: (
                f"工件 {key} 已在发布清单声明，但该时间点主机无接收记录"
            ),
            KIND_UNVERIFIABLE: (
                f"工件 {key} 名字一致但至少一方缺少散列，无法确认是否同体"
            ),
            KIND_NO_PROCESS: f"工件 {key} 对应进程在该区间未运行",
        }
        return texts[kind]

    # ------------------------------------------------------------------ #
    # 假设（全部 asserted=false）
    # ------------------------------------------------------------------ #
    def _hypotheses(self, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        for key in self.all_keys:
            key_rows = [r for r in rows if r["key"] == key]
            i = 0
            while i < len(key_rows):
                r = key_rows[i]
                if r["runtime_status"] != "UNRESOLVED":
                    i += 1
                    continue
                j = i
                while (j + 1 < len(key_rows)
                       and key_rows[j + 1]["runtime_status"] == "UNRESOLVED"
                       and key_rows[j + 1]["cause"] == r["cause"]):
                    j += 1
                reason = r["cause"]
                statement = {
                    R_NO_LOGS: (
                        f"主机未提供任何日志采样，工件 {key} 在该区间的加载值"
                        "可能与声明一致，也可能发生过未观测的漂移"
                    ),
                    R_OUTSIDE: (
                        f"工件 {key} 的该区间位于日志采样区间之外，期间若发生"
                        "重载/回退将不会被观测到"
                    ),
                    R_GAP_INSIDE: (
                        f"日志采样覆盖了该区间，但没有 {key} 的加载/校验事件，"
                        "无法确认进程启动后实际读取的内容"
                    ),
                }.get(reason, f"工件 {key} 的加载状态无法确认（{reason}）")
                confirms = {
                    R_NO_LOGS: "补采该主机全程服务日志并检索配置加载记录",
                    R_OUTSIDE: "补采该时间区间的服务日志或持久化审计记录",
                    R_GAP_INSIDE: "采集进程当前加载文件散列或触发一次重载并观测日志",
                }.get(reason, "采集主机侧加载工件散列")
                out.append({
                    "hypothesis_id": f"H{len(out) + 1:03d}",
                    "key": key,
                    "reason": reason,
                    "window": {"from": key_rows[i]["start"],
                               "to": key_rows[j]["end"]},
                    "statement": statement,
                    "asserted": False,
                    "basis_record_ids": sorted({
                        s for k in range(i, j + 1)
                        for s in (key_rows[k]["segment"].support
                                  if key_rows[k]["segment"] else [])
                    }),
                    "confirmation_path": confirms,
                    "refutation_path": (
                        "补采证据显示该区间实际加载散列与发布声明一致，则假设的"
                        "漂移可能性被排除"
                    ),
                })
                i = j + 1
        return out

    # ------------------------------------------------------------------ #
    # 不确定性度量
    # ------------------------------------------------------------------ #
    def _uncertainty(self, rows: list[dict[str, Any]],
                     windows: list[tuple[float, float]]) -> dict[str, Any]:
        horizon = windows[-1][1] - windows[0][0] if windows else 0.0
        per_key: dict[str, dict[str, float]] = {}
        reason_seconds: dict[str, float] = {}
        for r in rows:
            dur = r["end"] - r["start"]
            slot = per_key.setdefault(r["key"], {
                "unknown_seconds": 0.0, "unverifiable_seconds": 0.0,
                "observed_seconds": 0.0, "entailed_seconds": 0.0,
                "no_process_seconds": 0.0, "drift_seconds": 0.0,
            })
            seg = r["segment"]
            status = r["runtime_status"]
            if status == "UNRESOLVED":
                slot["unknown_seconds"] += dur
                reason_seconds[r["cause"]] = reason_seconds.get(r["cause"], 0) + dur
            elif status == "HASH_UNVERIFIABLE":
                slot["unverifiable_seconds"] += dur
                reason_seconds[R_HASH] = reason_seconds.get(R_HASH, 0) + dur
            elif status == "NO_PROCESS":
                slot["no_process_seconds"] += dur
            elif seg and seg.tier == OBSERVED:
                slot["observed_seconds"] += dur
            elif seg and seg.tier == ENTAILED:
                slot["entailed_seconds"] += dur
            if status == "RUNTIME_DRIFT":
                slot["drift_seconds"] += dur

        total_unknown = sum(v["unknown_seconds"] for v in per_key.values())
        total_unverifiable = sum(v["unverifiable_seconds"] for v in per_key.values())
        total_key_seconds = horizon * max(len(self.all_keys), 1)

        coverage_stats = []
        for c in self.b.coverage:
            coverage_stats.append({
                "process": c.process, "from": c.start, "to": c.end,
                "seconds": c.end - c.start, "source": c.source,
            })

        return {
            "horizon_seconds": horizon,
            "key_seconds_total": total_key_seconds,
            "unknown_seconds": total_unknown,
            "unknown_fraction": (total_unknown / total_key_seconds
                                 if total_key_seconds else 0.0),
            "unverifiable_seconds": total_unverifiable,
            "unverifiable_fraction": (total_unverifiable / total_key_seconds
                                      if total_key_seconds else 0.0),
            "unknown_seconds_by_reason": reason_seconds,
            "ambiguity_count": 0,  # 由 analyze 后补
            "per_key": per_key,
            "log_coverage": coverage_stats,
        }

    # ------------------------------------------------------------------ #
    # 补采建议：量化每类主机信息最多能消除多少不确定性
    # ------------------------------------------------------------------ #
    def _collections(self, rows: list[dict[str, Any]],
                     uncertainty: dict[str, Any]) -> list[dict[str, Any]]:
        reason_sec = uncertainty["unknown_seconds_by_reason"]
        hash_sec = reason_sec.get(R_HASH, 0.0) + uncertainty["unverifiable_seconds"]
        total_possible = (uncertainty["unknown_seconds"]
                          + uncertainty["unverifiable_seconds"])

        candidates = [
            {
                "collection": "host_loaded_hashes",
                "label": "主机当前加载工件的路径与散列（校验和/进程映射）",
                "eliminates_reasons": [R_HASH],
                "potential_reduction_seconds": hash_sec,
                "caveat": "只证明采集时刻的状态，不能回溯历史区间",
            },
            {
                "collection": "missing_log_segments",
                "label": "采样区间外及区间内缺口时段的服务日志/审计日志",
                "eliminates_reasons": [R_OUTSIDE, R_NO_LOGS, R_GAP_INSIDE],
                "potential_reduction_seconds": sum(
                    reason_sec.get(r, 0.0)
                    for r in (R_OUTSIDE, R_NO_LOGS, R_GAP_INSIDE)),
                "caveat": "若日志已轮转删除，缺口可能无法恢复",
            },
            {
                "collection": "effective_launch_params",
                "label": "完整启动命令行、环境变量与 systemd drop-in（/proc/cmdline 等）",
                "eliminates_reasons": [R_GAP_INSIDE],
                "potential_reduction_seconds": reason_sec.get(R_GAP_INSIDE, 0.0),
                "caveat": "确认参数是否生效仍需一次加载事件或文件散列佐证",
            },
            {
                "collection": "local_file_inventory",
                "label": "本地配置文件清单：路径、散列、mtime、软链目标",
                "eliminates_reasons": [R_HASH, R_GAP_INSIDE],
                "potential_reduction_seconds": (
                    reason_sec.get(R_GAP_INSIDE, 0.0) + hash_sec),
                "caveat": "磁盘文件不等于进程已加载内容（可能尚未重载）",
            },
            {
                "collection": "delivery_receipts",
                "label": "配置代理接收回执与投递确认日志",
                "eliminates_reasons": [R_GAP_INSIDE],
                "potential_reduction_seconds": 0.0,
                "caveat": "只闭合接收侧缺口，不证明进程加载状态",
            },
        ]
        # DELIVERY_GAP 的补采价值单独计入回执建议（接收侧，不降低运行不确定性）
        gap_windows = [r for r in rows if r["delivery_status"] == "DELIVERY_GAP"]
        gap_seconds = sum(r["end"] - r["start"] for r in gap_windows)
        candidates[-1]["potential_reduction_seconds"] = gap_seconds
        candidates[-1]["uncertainty_domain"] = "delivery"

        ranked = [c for c in candidates
                  if c["potential_reduction_seconds"] > 0]
        # 运行侧建议按降不确定性上界排序；接收侧建议（fraction=0）排在后面
        ranked.sort(
            key=lambda c: c["potential_reduction_seconds"]
            if c.get("uncertainty_domain") != "delivery" else -1,
            reverse=True,
        )
        for rank, c in enumerate(ranked, 1):
            c["rank"] = rank
            c["reduction_fraction_of_current_uncertainty"] = (
                c["potential_reduction_seconds"] / total_possible
                if total_possible and c.get("uncertainty_domain") != "delivery"
                else 0.0
            )
            c.setdefault("uncertainty_domain", "runtime")
            c["asserted"] = False
            c["note"] = "potential_reduction_seconds 是上界估计，实际收益取决于补采质量"
        return ranked

    # ------------------------------------------------------------------ #
    # 最短证据链：每条记录都必须支撑结论，否则剔除
    # ------------------------------------------------------------------ #
    def _evidence_chains(self, findings: list[Finding],
                         rows: list[dict[str, Any]]) -> dict[str, Any]:
        record_index = self._record_index()
        chains: dict[str, list[dict[str, Any]]] = {}
        for f in findings:
            chain: list[dict[str, Any]] = []
            for rid in f.support:
                rec = record_index.get(rid)
                if rec is None:
                    continue
                chain.append({
                    "record_id": rid,
                    "record_type": rec["record_type"],
                    "at": rec.get("at"),
                    "payload_excerpt": rec["payload"],
                    "role": self._role(rec["record_type"], f.kind),
                })
            chain.sort(key=lambda e: (e["at"] is None, e["at"] or 0.0,
                                      e["record_id"]))
            chains[f.finding_id] = chain
        return chains

    def _role(self, record_type: str, kind: str) -> str:
        roles = {
            ("release", KIND_RUNTIME_DRIFT): "发布声明给出的期望工件散列/名字",
            ("release", KIND_DELIVERY_DRIFT): "发布声明给出的期望工件散列/名字",
            ("release", KIND_UNVERIFIABLE): "发布声明（注意其散列是否缺失）",
            ("delivery", KIND_RUNTIME_DRIFT): "主机实际接收的工件，用于区分未投递与本地漂移",
            ("delivery", KIND_DELIVERY_DRIFT): "主机接收记录，与发布声明直接矛盾",
            ("delivery", KIND_DELIVERY_GAP): "最接近的接收记录，证明该时点之前无更新投递",
            ("log_event", KIND_RUNTIME_DRIFT): "日志中实际加载/校验的工件散列，漂移的直接证据",
            ("log_event", KIND_UNRESOLVED): "采样区间边界或相邻事件，界定证据缺口范围",
            ("start", KIND_RUNTIME_DRIFT): "启动参数覆盖记录，解释漂移来源",
            ("start", KIND_UNRESOLVED): "进程启动记录，界定无日志区间的起点",
            ("coverage", KIND_UNRESOLVED): "日志采样区间声明，证明缺口是缺日志而非无变化",
        }
        return roles.get((record_type, kind), "结论所依赖的输入记录")

    def _record_index(self) -> dict[str, dict[str, Any]]:
        idx: dict[str, dict[str, Any]] = {}
        for r in self.b.releases:
            idx[r.record_id] = {
                "record_type": "release", "at": r.effective_at,
                "payload": {"version": r.version, "effective_at": r.effective_at,
                            "artifacts": [
                                {"name": a.name,
                                 "sha256": a.sha256} for a in r.artifacts.values()]},
            }
        for d in self.b.deliveries:
            idx[d.record_id] = {
                "record_type": "delivery", "at": d.received_at,
                "payload": {"delivery_id": d.delivery_id, "version": d.version,
                            "received_at": d.received_at,
                            "artifacts": [
                                {"name": a.name, "sha256": a.sha256}
                                for a in d.artifacts.values()]},
            }
        for s in self.b.starts:
            idx[s.record_id] = {
                "record_type": "start", "at": s.started_at,
                "payload": {"process": s.process, "started_at": s.started_at,
                            "stopped_at": s.stopped_at, "params": s.params},
            }
        for e in self.b.log_events:
            idx[e.record_id] = {
                "record_type": "log_event", "at": e.at,
                "payload": {"at": e.at, "process": e.process, "kind": e.kind,
                            "name": e.name, "sha256": e.sha256,
                            "detail": e.detail},
            }
        for c in self.b.coverage:
            idx[c.record_id] = {
                "record_type": "coverage", "at": c.start,
                "payload": {"process": c.process, "from": c.start,
                            "to": c.end, "source": c.source},
            }
        return idx

    def _first_divergence(self, findings: list[Finding]) -> dict[str, Any] | None:
        drifts = [f for f in findings
                  if f.kind in (KIND_RUNTIME_DRIFT, KIND_DELIVERY_DRIFT)]
        if not drifts:
            return None
        earliest = min(drifts, key=lambda f: f.start)
        return {
            "at": earliest.start,
            "finding_id": earliest.finding_id,
            "kind": earliest.kind,
            "key": earliest.key,
            "statement": (
                "这是输入证据所能定位的最早分离时刻；其精度由事件边界决定，"
                "真实变化可能发生在上一证据点与该时刻之间"
            ),
        }

    # 供报告层补齐假设计数
    def fill_ambiguity(self, report: dict[str, Any]) -> None:
        report["uncertainty"]["ambiguity_count"] = len(report["hypotheses"])
