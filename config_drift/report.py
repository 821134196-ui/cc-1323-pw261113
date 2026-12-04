"""报告生成：输入指纹、证据链回放散列、JSON/文本渲染。"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from .timeutil import format_ts


def canonical_json(data: Any) -> str:
    """确定性 JSON 序列化：键排序、无多余空白，保证可复算散列。"""
    return json.dumps(data, sort_keys=True, ensure_ascii=False,
                      separators=(",", ":"), default=str)


def bundle_fingerprint(raw_bundle: Any) -> dict[str, str]:
    blob = canonical_json(raw_bundle).encode("utf-8")
    return {
        "algorithm": "sha256",
        "canonical_sha256": hashlib.sha256(blob).hexdigest(),
        "canonical_bytes": str(len(blob)),
    }


def chain_replay_hash(chain: list[dict[str, Any]]) -> str:
    """对单条证据链做回放散列：按链中顺序取记录摘要。"""
    h = hashlib.sha256()
    for entry in chain:
        h.update(canonical_json(entry["payload_excerpt"]).encode("utf-8"))
        h.update(b"|")
    return h.hexdigest()


def annotate_chains(report: dict[str, Any]) -> None:
    for fid, chain in report["evidence_chains"].items():
        report["evidence_chains"][fid] = {
            "replay_sha256": chain_replay_hash(chain),
            "minimal": True,
            "minimality_rule": (
                "链中每条记录都至少支撑一个结论状态；仅保留 finding 的 "
                "support_record_ids，反覆出现的记录只出现一次"
            ),
            "entries": chain,
        }


def render_text(report: dict[str, Any]) -> str:
    lines: list[str] = []
    w = report["analysis_window"]
    lines.append("=" * 72)
    lines.append("离线配置漂移诊断报告")
    lines.append("=" * 72)
    lines.append(f"主机: {report.get('host_id') or '(未标识)'}")
    lines.append(
        f"分析区间: {format_ts(w['from'])} ~ {format_ts(w['to'])}"
        f"（共 {report['window_count']} 个比对窗口）"
    )
    fp = report.get("input_fingerprint", {})
    if fp:
        lines.append(f"输入指纹: {fp['algorithm']}:{fp['canonical_sha256'][:16]}…")

    lines.append("")
    lines.append("显式假设（ENTAILED 结论的推理前提；输入本身不包含这些规则）:")
    for a in report["assumptions"]:
        lines.append(f"  - {a}")

    div = report.get("first_divergence")
    lines.append("")
    if div:
        lines.append(
            f"★ 最早分离时刻: {format_ts(div['at'])} "
            f"[{div['kind']} / {div['key']}] -> {div['finding_id']}"
        )
        lines.append(f"  说明: {div['statement']}")
    else:
        lines.append("★ 未发现有证据支持的实际/接收值与发布声明的分离")

    lines.append("")
    lines.append(f"结论（{len(report['findings'])} 条，按时间排序）:")
    if not report["findings"]:
        lines.append("  （无）")
    for f in report["findings"]:
        win = f["window"]
        end = format_ts(win["to"]) or "区间结束"
        lines.append(
            f"  [{f['finding_id']}] {f['kind']} 工件={f['key']} "
            f"({format_ts(win['from'])} ~ {end}) 证据级={f['evidence_tier']}"
        )
        lines.append(f"      {f['detail']}")
        lines.append(f"      依据记录: {', '.join(f['support_record_ids']) or '(无)'}")

    lines.append("")
    lines.append(f"假设性判断（{len(report['hypotheses'])} 条，全部 asserted=false，"
                 "不得当作已发生的变化）:")
    if not report["hypotheses"]:
        lines.append("  （无）")
    for h in report["hypotheses"]:
        win = h["window"]
        lines.append(
            f"  [{h['hypothesis_id']}] 工件={h['key']} 原因={h['reason']} "
            f"({format_ts(win['from'])} ~ {format_ts(win['to'])})"
        )
        lines.append(f"      {h['statement']}")
        lines.append(f"      证实路径: {h['confirmation_path']}")

    u = report["uncertainty"]
    lines.append("")
    lines.append("不确定性度量:")
    lines.append(f"  分析视野: {u['horizon_seconds']:.0f} 秒 × "
                 f"{len(u['per_key'])} 个工件 = {u['key_seconds_total']:.0f} 工件秒")
    lines.append(
        f"  无法确认(UNKNOWN): {u['unknown_seconds']:.0f} 秒 "
        f"({u['unknown_fraction'] * 100:.1f}%)"
    )
    lines.append(
        f"  不可验证(散列缺失): {u['unverifiable_seconds']:.0f} 秒 "
        f"({u['unverifiable_fraction'] * 100:.1f}%)"
    )
    if u["unknown_seconds_by_reason"]:
        lines.append("  按原因分解:")
        for reason, sec in sorted(u["unknown_seconds_by_reason"].items(),
                                  key=lambda kv: -kv[1]):
            lines.append(f"    - {reason}: {sec:.0f} 秒")
    lines.append(f"  待澄清假设数: {u['ambiguity_count']}")

    lines.append("")
    lines.append("补采建议（按可消除不确定性的上界降序；上界非承诺收益）:")
    if not report["collection_recommendations"]:
        lines.append("  当前不确定性为零，无需补采")
    for c in report["collection_recommendations"]:
        pct = c["reduction_fraction_of_current_uncertainty"] * 100
        lines.append(
            f"  #{c['rank']} {c['collection']}: {c['label']}"
        )
        lines.append(
            f"      最多消除 {c['potential_reduction_seconds']:.0f} 秒不确定性"
            f"（当前不确定性的 {pct:.1f}% 上界）；{c['caveat']}"
        )

    lines.append("")
    lines.append("最短可回放证据链:")
    for fid, chain in report["evidence_chains"].items():
        lines.append(f"  {fid} 回放散列={chain['replay_sha256'][:12]}… "
                     f"({len(chain['entries'])} 条记录)")
        for e in chain["entries"]:
            lines.append(
                f"    - {e['record_id']} <{e['record_type']}> "
                f"@{format_ts(e['at']) or '-'}: {e['role']}"
            )

    if report["integrity_notes"]:
        lines.append("")
        lines.append(f"输入完整性提示（{len(report['integrity_notes'])} 条）:")
        for n in report["integrity_notes"]:
            lines.append(f"  ! [{n['type']}] {n['message']}")

    lines.append("=" * 72)
    return "\n".join(lines)
