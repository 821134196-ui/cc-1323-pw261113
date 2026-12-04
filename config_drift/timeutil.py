"""时间解析与格式化。

内部统一使用 epoch 秒（float，UTC）。输入接受 RFC3339/ISO8601 字符串，
末尾的 ``Z`` 按 UTC 处理；不带时区的朴素时间戳按 UTC 解释（显式假设，
会在报告 assumptions 中声明）。
"""

from __future__ import annotations

from datetime import datetime, timezone

NAIVE_UTC_ASSUMPTION = (
    "不带时区的时间戳被解释为 UTC（输入未声明本地时区）"
)


def parse_ts(value: str | int | float) -> float:
    """把 ISO8601 字符串或 epoch 数值转为 epoch 秒。"""
    if isinstance(value, (int, float)):
        return float(value)
    if not isinstance(value, str):
        raise ValueError(f"无法解析时间戳: {value!r}")
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(f"无法解析时间戳: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def format_ts(epoch: float | None) -> str | None:
    if epoch is None:
        return None
    return datetime.fromtimestamp(epoch, tz=timezone.utc).isoformat().replace(
        "+00:00", "Z"
    )


def iso_now() -> str:
    return datetime.now(tz=timezone.utc).isoformat().replace("+00:00", "Z")
