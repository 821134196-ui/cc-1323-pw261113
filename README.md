# 离线配置漂移诊断工具（config_drift）

输入一台机器收到的**配置发布版本、启动参数、日志采样区间**，离线重建三条时间线并逐窗口比对，
指出**实际加载值与发布声明在何时分离**，输出可回放的最短证据链，并量化补采哪类主机信息
能减少多少不确定性。

纯 Python 标准库实现，无网络访问、不执行输入中的任何代码。

## 核心原则：不能把推测写成实际变化

每个结论都带证据层级（`evidence_tier`）：

| 层级 | 含义 | 例子 |
|---|---|---|
| `OBSERVED` | 输入记录直接给出的事实 | 日志里的加载散列、启动参数本身、接收回执 |
| `ENTAILED` | 记录 + 报告中**显式声明的假设**推出 | 无重载事件则加载值保持不变（假设 A1）、参数覆盖被进程生效（A3） |
| `UNKNOWN` | 证据不足 | 采样区间外、无日志、散列缺失 |

`UNKNOWN` 窗口只产生 `hypotheses`，每条都带 `"asserted": false`、证实路径与证伪路径；
它们永远不会出现在 `findings` 的漂移结论里，也不会成为 `first_divergence`。

### 同名不同体（回退）规则

- 名字相同 + 双方都有散列且散列不同 → `HASH_DIFF`，判漂移（回退到旧内容是漂移，不是一致）。
- 名字相同 + 任一方缺散列 → `HASH_UNVERIFIED`，只能给 `HASH_UNVERIFIABLE`，
  **既不能判漂移也不能判一致**。
- 名字不同 → `NAME_DIFF`。

## 安装与运行

无需安装依赖（Python 3.11+）。推荐用隔离模式运行，避免被分析数据目录中的同名模块注入：

```bash
# 生成样例数据
python3 -I tests/make_fixtures.py

# 文本报告
python3 -I bin/drift_diagnose.py diagnose examples/01_rollback_same_name.json

# JSON 报告（机器可消费，含输入指纹与证据链回放散列）
python3 -I bin/drift_diagnose.py diagnose examples/02_startup_override.json \
    --format json --output report.json

# 测试
python3 -I tests/run_tests.py
```

## 输入 bundle

```jsonc
{
  "host_id": "web-01",
  "releases": [{                 // 发布声明（"应该是什么"）
    "record_id": "R1",
    "version": "v2",
    "effective_at": "2026-11-01T00:10:00Z",
    "artifacts": [{"name": "app.conf", "sha256": "...", "value": {...}}]
  }],
  "deliveries": [{               // 机器实际收到的投递（可选散列）
    "record_id": "D1", "delivery_id": "dlv-1", "version": "v2",
    "received_at": "...",
    "artifacts": [{"name": "app.conf", "sha256": "..."}]
  }],
  "starts": [{                   // 进程启动；params 是启动参数覆盖来源
    "record_id": "S1", "process": "svc",
    "started_at": "...", "stopped_at": "... 或 null",
    "params": {"--config-version": "v1"}
  }],
  "log_events": [{               // 日志事件：loaded / override / hash_verified
    "record_id": "E1", "at": "...", "process": "svc",
    "kind": "loaded", "name": "app.conf", "sha256": "...", "detail": "..."
  }],
  "log_coverage": [{             // 日志采样覆盖区间 [from, to)
    "record_id": "C1", "process": "svc",
    "from": "...", "to": "...", "source": "journald"
  }],
  "analysis_window": {"from": "...", "to": "..."},  // 可选；缺省取全部事件边界
  "override_map": {"--my-flag": "app.conf"}         // 可选：参数名 -> 工件名
}
```

`log_coverage` 是采样**区间声明**：区间外没有事件 ≠ 没有发生变化，
区间外的运行窗口一律 `UNRESOLVED`（原因 `OUTSIDE_SAMPLING`）；
完全没有覆盖声明则为 `NO_LOGS_AT_ALL`。

### 启动参数覆盖的识别

内置映射：`--config`/`-c`/`--config-file` 的值为工件名；
`--config-version`/`--version` 的值必须是发布清单中真实存在的版本号，
展开为该版本下全部工件（版本级覆盖）。无法映射的配置类参数只产生
`UNMAPPED_CONFIG_PARAM` 完整性提示，不会被猜测语义。

## 输出结构

- `first_divergence`：证据能定位的最早分离时刻（仅 `RUNTIME_DRIFT`/`DELIVERY_DRIFT`，
  附精度说明——真实变化可能发生在上一证据点与该时刻之间）。
- `findings`：逐窗口聚合的结论，类型包括
  `RUNTIME_DRIFT`（实际加载 vs 声明）、`DELIVERY_DRIFT`（接收 vs 声明）、
  `DELIVERY_GAP`（声明已发布但主机无接收）、`HASH_UNVERIFIABLE`、
  `UNRESOLVED_RUNTIME`、`UNDECLARED_LOAD`、`NO_PROCESS`（信息类）。
- `hypotheses`：全部 `asserted=false`，带证实/证伪路径。
- `evidence_chains`：每个 finding 的**最短**证据链——链中每条记录都至少支撑
  一个结论状态，记录集合与 `support_record_ids` 精确相等；带 `replay_sha256`，
  同一输入重复运行散列不变，可回放复核。
- `input_fingerprint`：输入 bundle 规范化后的 sha256，报告与输入可绑定。
- `uncertainty`：按工件秒统计 `unknown_seconds`（含原因分解）、
  `unverifiable_seconds`（散列缺失）、占分析视野比例。
- `collection_recommendations`：补采建议，按 `potential_reduction_seconds`
  上界降序；**上界不是承诺收益**，每条带 caveat，并区分 `runtime`/`delivery` 域。

## 样例场景（examples/）

| 文件 | 考察点 | 预期行为 |
|---|---|---|
| `01_rollback_same_name.json` | 同名回退 + 日志只覆盖前半段 | 采样内漂移为 OBSERVED；采样外全部 UNRESOLVED + 假设，不编造变化 |
| `02_startup_override.json` | 启动参数把版本钉在 v1，发布已到 v2 | v2 生效后 RUNTIME_DRIFT，层级 ENTAILED，原因 STARTUP_OVERRIDE |
| `03_missing_local_logs.json` | 完全无本地日志 | 零漂移断言；运行期全部 UNRESOLVED（NO_LOGS_AT_ALL），不确定性占比最高 |
| `04_hash_unverifiable.json` | 同名但双方均无散列 | HASH_UNVERIFIABLE，不判漂移也不判一致 |
| `05_clean.json` | 全程一致 | 无漂移、无未决；只有接收域建议 |

## 目录

```
config_drift/   诊断包（models/timeutil/engine/report/cli）
bin/            隔离模式 CLI 包装器
tests/          单元测试 + 样例生成器 + 隔离运行器
examples/       生成出来的样例 bundle（被分析数据，与代码分离）
```
