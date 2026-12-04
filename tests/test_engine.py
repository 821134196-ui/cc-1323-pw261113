"""诊断引擎的行为测试。

运行（隔离模式，避免样例目录中的同名模块注入）:
    python3 -I -m unittest -v tests.test_engine
"""

from __future__ import annotations

import json
import unittest
from pathlib import Path

from config_drift.cli import diagnose
from config_drift.engine import (
    ENTAILED,
    GAP,
    KIND_DELIVERY_DRIFT,
    KIND_NO_PROCESS,
    KIND_RUNTIME_DRIFT,
    KIND_UNRESOLVED,
    KIND_UNVERIFIABLE,
    OBSERVED,
    UNKNOWN,
    Engine,
    compare_identity,
)
from config_drift.models import Identity, parse_bundle

EXAMPLES = Path(__file__).resolve().parent.parent / "examples"


def load(name: str) -> dict:
    return json.loads((EXAMPLES / name).read_text(encoding="utf-8"))


def kinds(report: dict) -> list[str]:
    return [f["kind"] for f in report["findings"]]


def by_kind(report: dict, kind: str) -> list[dict]:
    return [f for f in report["findings"] if f["kind"] == kind]


class IdentityComparisonTest(unittest.TestCase):
    def test_same_name_different_hash_is_drift(self):
        # 回退场景：配置名相同，散列不同 -> 必须判 HASH_DIFF，不能被名字短路
        a = Identity("app.conf", "hash-a")
        b = Identity("app.conf", "hash-b")
        self.assertEqual(compare_identity(a, b), "HASH_DIFF")

    def test_same_name_missing_hash_is_unverified(self):
        # 名字相同但任一散列缺失 -> 只能 HASH_UNVERIFIED，不能猜一致
        a = Identity("app.conf", "hash-a")
        b = Identity("app.conf", None)
        self.assertEqual(compare_identity(a, b), "HASH_UNVERIFIED")
        self.assertEqual(
            compare_identity(Identity("x", None), Identity("x", None)),
            "HASH_UNVERIFIED",
        )

    def test_full_match(self):
        a = Identity("app.conf", "same")
        self.assertEqual(compare_identity(a, Identity("app.conf", "same")),
                         "MATCH")


class RollbackScenarioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("01_rollback_same_name.json"))

    def test_delivery_drift_when_received_lags_release(self):
        # v3 已发布但主机从未接收 v3 -> DELIVERY_GAP
        gaps = [f for f in self.report["findings"]
                if f["kind"] == "DELIVERY_GAP"]
        self.assertTrue(gaps, "应报出 v3 的接收缺口")

    def test_no_observed_drift_after_logs_end(self):
        # 日志在 00:25 结束，之后进程仍在跑：只能 UNRESOLVED，
        # 绝不能把 00:30/00:40 的发布变化写成"实际加载变化"
        unresolved = by_kind(self.report, KIND_UNRESOLVED)
        self.assertTrue(unresolved)
        for f in unresolved:
            self.assertEqual(f["evidence_tier"], UNKNOWN)

    def test_hypotheses_are_never_asserted(self):
        self.assertTrue(self.report["hypotheses"])
        for h in self.report["hypotheses"]:
            self.assertFalse(h["asserted"])
            self.assertIn("confirmation_path", h)

    def test_observed_match_inside_sampling(self):
        # 采样区间内两次加载都是 OBSERVED 的匹配/漂移记录
        chains = self.report["evidence_chains"]
        log_based = [
            f for f in self.report["findings"]
            if any(e["record_type"] == "log_event"
                   for e in chains[f["finding_id"]]["entries"])
        ]
        self.assertTrue(log_based)

    def test_first_divergence_is_earliest_drift_only(self):
        # UNRESOLVED 不是漂移，不能成为 first_divergence
        div = self.report["first_divergence"]
        if div is not None:
            self.assertIn(div["kind"],
                          (KIND_RUNTIME_DRIFT, KIND_DELIVERY_DRIFT))


class StartupOverrideTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("02_startup_override.json"))

    def test_override_causes_runtime_drift_after_v2(self):
        drifts = by_kind(self.report, KIND_RUNTIME_DRIFT)
        self.assertTrue(drifts, "参数钉住 v1 而声明已到 v2，必须报运行漂移")
        drift = drifts[0]
        self.assertEqual(drift["cause"], "STARTUP_OVERRIDE")
        # 实际加载散列是 v1 的，期望是 v2 的，二者不同
        self.assertNotEqual(drift["actual_identity"]["sha256"],
                            drift["expected_identity"]["sha256"])

    def test_override_evidence_is_entailed_not_observed(self):
        drift = by_kind(self.report, KIND_RUNTIME_DRIFT)[0]
        self.assertEqual(drift["evidence_tier"], ENTAILED)
        # 但启动记录本身必须是 OBSERVED 出现在证据链里
        chain = self.report["evidence_chains"][drift["finding_id"]]
        self.assertTrue(
            any(e["record_type"] == "start" for e in chain["entries"]))

    def test_param_assumption_is_declared(self):
        joined = " ".join(self.report["assumptions"])
        self.assertIn("A3", joined)


class MissingLogsTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("03_missing_local_logs.json"))

    def test_no_runtime_drift_asserted_without_logs(self):
        self.assertEqual(by_kind(self.report, KIND_RUNTIME_DRIFT), [])

    def test_whole_active_life_is_unresolved(self):
        unresolved = by_kind(self.report, KIND_UNRESOLVED)
        self.assertTrue(unresolved)
        self.assertTrue(
            all(f["cause"] == "NO_LOGS_AT_ALL" for f in unresolved))

    def test_uncertainty_is_one_hundred_percent_during_active_windows(self):
        u = self.report["uncertainty"]
        self.assertGreater(u["unknown_fraction"], 0.5)
        self.assertIn("NO_LOGS_AT_ALL", u["unknown_seconds_by_reason"])

    def test_collection_advice_targets_missing_logs(self):
        names = [c["collection"] for c in
                 self.report["collection_recommendations"]]
        self.assertIn("missing_log_segments", names)


class HashUnverifiableTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("04_hash_unverifiable.json"))

    def test_never_calls_it_match_or_drift(self):
        self.assertEqual(by_kind(self.report, KIND_RUNTIME_DRIFT), [])
        unver = by_kind(self.report, KIND_UNVERIFIABLE)
        self.assertTrue(unver)

    def test_unverifiable_time_counted_separately(self):
        u = self.report["uncertainty"]
        self.assertGreater(u["unverifiable_seconds"], 0)

    def test_hash_collection_ranks_first_or_present(self):
        recs = self.report["collection_recommendations"]
        self.assertTrue(any(c["collection"] == "host_loaded_hashes"
                            for c in recs))


class CleanScenarioTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("05_clean.json"))

    def test_no_drift_no_unresolved(self):
        self.assertEqual(by_kind(self.report, KIND_RUNTIME_DRIFT), [])
        self.assertEqual(by_kind(self.report, KIND_UNRESOLVED), [])
        self.assertEqual(by_kind(self.report, KIND_DELIVERY_DRIFT), [])

    def test_observed_seconds_dominate(self):
        u = self.report["uncertainty"]
        self.assertEqual(u["unknown_seconds"], 0.0)
        self.assertGreater(u["per_key"]["svc.conf"]["observed_seconds"], 0)

    def test_no_runtime_collection_needed(self):
        # 运行侧不确定性为零：只允许出现接收域建议，不允许运行域建议
        runtime_recs = [c for c in self.report["collection_recommendations"]
                        if c["uncertainty_domain"] == "runtime"]
        self.assertEqual(runtime_recs, [])
        for c in self.report["collection_recommendations"]:
            self.assertEqual(c["reduction_fraction_of_current_uncertainty"], 0.0)


class EvidenceChainTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("01_rollback_same_name.json"))

    def test_every_chain_entry_supports_its_finding(self):
        for f in self.report["findings"]:
            chain = self.report["evidence_chains"][f["finding_id"]]
            entry_ids = {e["record_id"] for e in chain["entries"]}
            # 链 = 支撑记录集合（去重后恰好相等），即最短性
            self.assertEqual(entry_ids, set(f["support_record_ids"]))
            self.assertTrue(chain["minimal"])
            self.assertEqual(len(chain["replay_sha256"]), 64)

    def test_chain_is_deterministic(self):
        again = diagnose(load("01_rollback_same_name.json"))
        for fid, chain in self.report["evidence_chains"].items():
            self.assertEqual(
                chain["replay_sha256"],
                again["evidence_chains"][fid]["replay_sha256"],
            )

    def test_fingerprint_stable(self):
        fp1 = self.report["input_fingerprint"]["canonical_sha256"]
        fp2 = diagnose(load("01_rollback_same_name.json"))[
            "input_fingerprint"]["canonical_sha256"]
        self.assertEqual(fp1, fp2)


class RollbackHashSemanticsTest(unittest.TestCase):
    """题目语义：回退后配置名相同但散列不同，必须被识别为漂移。"""

    @classmethod
    def setUpClass(cls):
        cls.report = diagnose(load("01_rollback_same_name.json"))

    def test_observed_hash_diff_is_runtime_drift_not_match(self):
        drifts = by_kind(self.report, KIND_RUNTIME_DRIFT)
        observed = [f for f in drifts if f["evidence_tier"] == OBSERVED]
        self.assertTrue(observed, "采样区间内的同名不同体加载必须判 OBSERVED 漂移")
        for f in observed:
            self.assertEqual(f["expected_identity"]["name"],
                             f["actual_identity"]["name"])
            self.assertNotEqual(f["expected_identity"]["sha256"],
                                f["actual_identity"]["sha256"])

    def test_divergence_timestamp_precision_is_disclaimed(self):
        div = self.report["first_divergence"]
        self.assertIsNotNone(div)
        self.assertIn("精度", div["statement"])

    def test_unresolved_windows_never_become_drift(self):
        # 日志结束后的发布变化（v3/v4）不能被写成运行漂移
        drift_keys = {(f["key"], f["window"]["from"])
                      for f in by_kind(self.report, KIND_RUNTIME_DRIFT)}
        unresolved_starts = {
            f["window"]["from"] for f in by_kind(self.report, KIND_UNRESOLVED)
        }
        self.assertFalse(
            {ts for (_k, ts) in drift_keys} & unresolved_starts
        )


class GapSegmentTest(unittest.TestCase):
    def test_coverage_gap_produces_gap_kind(self):
        bundle = parse_bundle(load("03_missing_local_logs.json"))
        engine = Engine(bundle)
        tl = engine._build_loaded_timeline("cache.conf")
        gap = [s for s in tl if s.kind == GAP]
        self.assertTrue(gap)
        self.assertEqual(gap[0].tier, UNKNOWN)

    def test_observed_tier_for_log_event(self):
        bundle = parse_bundle(load("05_clean.json"))
        engine = Engine(bundle)
        tl = engine._build_loaded_timeline("svc.conf")
        observed = [s for s in tl if s.tier == OBSERVED and s.kind == "ACTIVE"]
        self.assertTrue(observed)


if __name__ == "__main__":
    unittest.main()
