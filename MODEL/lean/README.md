# Project SCHENGEN · Lean 4 验证库

本库将冻结版 v1.1 的两条路径投影到 Lean 4。纳入范围为单一发证国 MS_A、有有效护照且已有短停入境依据的第三国人、一次入境后留境、一个新申请和统一式居留许可、开放的 EES 记录以及至多一条待生效的 EES 删除消息。冻结模型的批准范围及证据等级见[范围说明](../approved/v1.1/PROVENANCE_AND_SCOPE_BOUNDARY_v1.1.md)。这是一段形式化子模型和可运行的对照夹具，不能据此推广到其他法域、身份或行动。Lean 证明的是编码命题，法律结论仍需要另行查证。

## 复现

使用 Lean 4.19.0、Lake、Python 3 和可导入的 `z3-solver`。从本目录运行：

```text
lake build
python verify_correspondence.py
```

便携工具链可通过 `python verify_correspondence.py --lake PATH/TO/lake.exe` 指定。夹具实时执行冻结版 Z3 探针和 Python Oracle，把事件及其六个时间锚传给 Lean，然后比对每条轨迹每一步的 13 个字段。它同时查验 Z3 的标志结果、删除已可见时的反例查询，以及顺序互换的配对判定和计数。所有检查均在本地运行。

## 五个验证方向

| 方向 | Lean 定义和定理 | 对应的冻结版 v1.1 实现 |
| --- | --- | --- |
| 日历与工作日 | [Calendar.lean](Schengen/Calendar.lean) 的 `calendarDays`、`workingDays`、`erasureDeadline_iff`、`holiday_changes_deadline`，以及 180 天窗口上界、重复区间不双计与第 90/91 天边界。 | [Oracle](../approved/v1.1/schengen_oracle.py) 的 `compute_rolling_180_days`、`precondition` 的 `ISSUE` 分支；[Z3 Probe 1](../approved/v1.1/approved_probes_v1_1.py) 的 `run_probe_1`。 |
| 居留权与数据库 | [Model.lean](Schengen/Model.lean) 的 `State.legal`、`State.ees`、`actualOverstay`、`EES.reportsOverstay`；[Proofs.lean](Schengen/Proofs.lean) 证明 EES 同步、更正、删除保持法律状态和入境事实。 | Oracle 的 `EntitlementState`、许可文书、`EESFile`、实体逾期和 EES 标志分别计算；`_step_synchronize`、`_step_correct`、`_step_delete`。 |
| 行政动作与法律状态 | `application_opens_pending_but_grants_no_residence`、`issuance_grants_residence_and_queues_erasure`、`status_change_leaves_database_as_is` 和成功转换的时间门槛。 | Oracle 的 `precondition`、`step` 和 `_step_apply`、`_step_issue`、`_step_change_residence_status`；[Core](../approved/v1.1/core_kernel.py) 的 `EventTimestamps.validate_lawful_timestamps`。 |
| 动作交换性 | `application_correction_commute` 证明同执行日、两种顺序都获准时的相等。 `synchronize_delete_counterexample` 证明从初态可到达的反例，两种顺序都获准，最终计数分别为 11 和 1。 | Oracle 的 EES 更正、删除和同步、`run_probe_4` 的 `(Synchronize, Delete)` 配对，以及 `_build_reachable_probe4_sync_delete_state`。 |
| 异常的可达性 | `probe1_reaches_anomaly` 从初态重放五个动作。 `probe1_erasure_control` 验证可见日同步清除标志。 [verify_correspondence.py](verify_correspondence.py) 对照运行的 Lean、冻结 Python 和 Z3。 | `run_probe_1` 优化后的 SAT 见证、删除先于或同时于判定的 UNSAT 检查，以及 Oracle 的实际五步重放。 |

## 时间口径与边界

- 时间是从零起算的整数日。逗留日包括入境日和评估日，窗口为 `[t−179,t]`。Lean 对窗口中的每一天只判断一次是否落入任一区间；Oracle 合并相交区间再求和。
- 冻结模型用决策到 EES 可见不超过七个日历日实现“五个工作日”近似。Lean 将这个实际约束与基于星期一为零、含可配置假日的工作日计数分别定义。计数区间为事件日之后到可见日（含）。例子证明，某些含假日的八日区间只有五个工作日。这个假日算法没有替换 Oracle 的七日上限，也未纳入各国假日。
- Probe 1 见证中的入境、申请、许可生效、决策、送达、入库、可见、评估依次为 `0,1,1,90,90,90,91,90`。生效早于决策是冻结探针允许的模型条件。是否可以将该次序适用于具体行政程序，仍需根据其依据和时间效力核验。夹具也从实际 Z3 调用读取这些时点。
- Lean 核心保留九个时间字段，夹具对应的探针只赋值六个。模型同步动作可以消费已到可见时间的单条删除消息并更新开放记录。对照涉及单次入境、匹配的 MS_A 文书与身份路径。VIS、其他消息、出境后的多个区间、复数文书、边检拒绝、其他居留路径和所有其他探针都超出此次验证。
- 每步投影一致证明的是这些执行实例的对应。对整个 Python/Z3 状态空间的双向模拟、一般工作日法律适用、全部 P1–P8 义务和动态 BMC v4/v5 均未在本库完成。

已在 Windows AMD64 使用 Lean 4.19.0、Python 3.12.16 和 Z3 4.15.4 运行上述构建及对照。四条重放共核对 22 个投影状态。Probe 1 主查询为 SAT，擦除已可见的控制查询为 UNSAT。Probe 4 的同步与删除交换后，EES 日数分别为 11 和 1。
