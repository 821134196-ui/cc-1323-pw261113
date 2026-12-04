"""命令行入口。

用法:
    python3 -m config_drift.cli diagnose bundle.json [--format json|text]
                                                    [--output report.json]

只读离线分析：不访问网络、不执行输入中的任何代码。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .engine import Engine
from .models import parse_bundle
from .report import annotate_chains, bundle_fingerprint, render_text


def diagnose(raw_bundle: dict) -> dict:
    bundle = parse_bundle(raw_bundle)
    report = Engine(bundle).analyze()
    report["input_fingerprint"] = bundle_fingerprint(raw_bundle)
    annotate_chains(report)
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="config_drift",
        description="离线配置漂移诊断工具：定位实际加载值与发布声明的分离点",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)
    diag = sub.add_parser("diagnose", help="对输入 bundle 执行诊断")
    diag.add_argument("bundle", type=Path, help="输入 bundle 的 JSON 文件路径")
    diag.add_argument("--format", choices=("json", "text"), default="text")
    diag.add_argument("--output", type=Path, default=None,
                      help="输出文件；缺省输出到 stdout")
    args = parser.parse_args(argv)

    try:
        with args.bundle.open("r", encoding="utf-8") as fh:
            raw = json.load(fh)
        report = diagnose(raw)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        print(f"输入无效: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    else:
        rendered = render_text(report)

    if args.output:
        args.output.write_text(rendered, encoding="utf-8")
        print(f"报告已写入 {args.output}", file=sys.stderr)
    else:
        print(rendered)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
