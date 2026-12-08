# Project SCHENGEN · Lean 4 形式化证明与验证库（Stage 1 Complete）

本库基于 **Lean 4.19.0（纯 `Init`，零外部 Mathlib 依赖）**，在保留 Codex 首版核心基线（`Calendar.lean`、`Model.lean`、`Proofs.lean`、`Replay.lean`）100% 原样不变的前提下，完成了 **冻结版 `MODEL/approved/v1.1/` 全 6/6 探针（Probe 1–6）**、**规范位阶与类型化法域**、**一般 `P1–P8` 性质（含任意步长 $k \in \mathbb{N}$ 无界归纳消除定理）** 以及 **零 `sorryAx` 公理审计** 的完整形式化与实时对照验证。

冻结模型的批准范围与证据等级见 [PROVENANCE_AND_SCOPE_BOUNDARY_v1.1.md](../approved/v1.1/PROVENANCE_AND_SCOPE_BOUNDARY_v1.1.md)。

> **认识论与边界声明**：Lean 4 内核证明的是“已编码状态机与迁移规则”上的数学必然性（包括对任意有限步长 $k \in \mathbb{N}$ 的无界性质），**不等于**自动证明现实欧盟法或各国国内法的真实法律效力，也**尚未**覆盖动态 `v4`/`v5` 50 国全空间双向模拟。具体法条的时间点与救济要件仍须以 `LEGAL/` 一手法源核验为准。

---

## 一键复现与核验命令

前置环境：Lean `4.19.0`（`lean-toolchain`）、Lake `5.0.0`、Python 3 与 `z3-solver`。在 `MODEL/lean/` 目录运行：

```bash
lake build
lake env lean CheckAxioms.lean
python3 verify_correspondence.py --lake "$(which lake)"
```

`verify_correspondence.py` 将在本地一次性实时执行以下全部核验：
1. 编译全部 7 个 Lean 4 模块（0 error / 0 warning）。
2. 运行 [CheckAxioms.lean](CheckAxioms.lean)，对全部 **45** 条核心定理逐一检查 `#print axioms`，断言 **0 个 `sorryAx`**、**0 个自定义公理**（仅允许 Lean 内核标准公理 `propext`、`Quot.sound`、`Classical.choice` 或空集）。
3. 通过 [Replay.lean](Replay.lean) 实时对照冻结 `v1.1` 的 `Probe 1`（SAT + 擦除控制 UNSAT）和 `Probe 4 (Synchronize, Delete)`，逐状态比对 **22 个投影状态 × 13 个字段**。
4. 通过 [ReplayExtended.lean](ReplayExtended.lean) 实时运行冻结 `v1.1` 的全部 **6/6** Z3 探针与 Python `SchengenOracle`，核验 **Probe 2、Probe 3、Probe 4 全配对（3 组非交换 + 1 组可交换）、Probe 5（Ryanair/McCarthy/Commission v Spain/Touring Tours）以及 Probe 6 的 14/14 续签×口岸矩阵单元格 + 4/4 精度差异检查**。

---

## 模块清单与 `P1–P8` 覆盖表（共 51 条定理，45 条核心定理已公理审计）

| 模块 | 核心定义与已证定理 | 对应冻结 `v1.1` / 法律义务 |
| --- | --- | --- |
| [Calendar.lean](Schengen/Calendar.lean) | `calendarDays`、`workingDays`、`erasureDeadline_iff`、`holiday_changes_deadline`、`rollingDays_le_180`、`duplicate_interval_no_double_count`、`day_90_91_cutoff` | `Oracle.compute_rolling_180_days`、EES Art. 35(6) 5 工作日 vs 7 日历日边界 |
| [Model.lean](Schengen/Model.lean) & [Proofs.lean](Schengen/Proofs.lean) | 单国核心状态机（Codex 基线，原样保留）：`synchronize/correction/deletion_preserves_legal_and_history`、`application_correction_commute`、`synchronize_delete_counterexample`、`probe1_reaches_anomaly`、`probe1_erasure_control` | `run_probe_1`、`run_probe_4` `(Synchronize, Delete)` 22 投影状态逐字段一致 |
| [Jurisdiction.lean](Schengen/Jurisdiction.lean) | `NormTier` 规范位阶（`charter_overrides_all_lower`、`regulation_overrides_national`）、类型化法域 `Jurisdiction`（编译期排除非领土 `THIRD-BILAT`）、`ie_eu_but_not_full_schengen`、`cy_eu_but_not_full_schengen`、7 国续签档案 `RenewalRegime`（`hu_extinguishes_while_pl_preserves`、`es_regreso_90day_cap`、`it_ricevuta_requires_same_bcp`） | `v1.1` 欧盟法位阶、IE/CY 非完全申根隔离、Probe 6 7 国国内法差异 |
| [ExtendedModel.lean](Schengen/ExtendedModel.lean) | 多国互操作状态机 `ExtState`（严格分离 `ExtLegalState` 与 `ExtSystemState`）、12 类动作 `ExtAction`、立法修复开关 `patchSisArt40IncludesSuspension` / `patchCarrierRecognizesNonArt39EuCards` | `v1.1` Probes 2–6 多国 SIS/MID/ETIAS/承运人/续签语义 |
| [ProbesV11.lean](Schengen/ProbesV11.lean) | **Probe 2**：`probe2_reaches_sis_suspension_refusal`、`p7_sbc_art6_5_a_transit_never_refused_sis`、`p7_art28_prior_consultation_blocks_unilateral_sis`；**Probe 3**：`probe3_mid_yellow_hold_and_white_resolution`、`p7_mid_yellow_never_formal_refusal_for_annex2`；**Probe 4 (`P5`)**：`p5_revoke_changeStatus_non_commutative`、`p5_revoke_syncEes_non_commutative`、`p5_syncEes_changeStatus_commute`；**Probe 5**：`probe5_ryanair_carrier_denial`、`p7_mccarthy_static_or_unaccompanied_never_derives_dir2004_38`、`p7_commission_v_spain_art27_sis_override`、`p7_touring_tours_bars_internal_carrier_checks`；**Probe 6**：`probe6_hub_reentry_asymmetry_all_7_regimes`、`probe6_es_90d_cap_and_it_same_bcp`、`probe6_hu_exit_surrender_vs_pl_preservation` | 全 6/6 冻结 `v1.1` 探针、`P5` 全配对矩阵、`P7` 全部上位法与 CJEU 保护定理 |
| [UnboundedP8.lean](Schengen/UnboundedP8.lean) | **无界不变量 (`P1–P4`)**：`p1_replay_clock_monotone`、`p3_replay_history_immutable`、`p2_p4_db_only_trace_preserves_legal_and_history`；**参数化可达性 (`P6`)**：`p6_sis_suspension_parametric`；**无界立法修复消除 (`P8`，对任意步长 $k \in \mathbb{N}$ 成立)**：`p8_ees_realtime_erasure_eliminates_day91_unbounded`、`p8_sis_art40_suspension_patch_eliminates_probe2_unbounded`、`p8_carrier_recognition_eliminates_ryanair_denial_unbounded`、`p8_uniform_annex22_eliminates_probe6_asymmetry_unbounded` | 突破 Z3 有界深度限制，对任意有限长度合法轨迹严格证明立法修复可彻底消除对应异常 |
| [CheckAxioms.lean](CheckAxioms.lean) | 45 条核心定理的 `#print axioms` 自动化公理审计 | 零 `sorryAx`、零自定义公理防线 |

---

## 本次验证结果摘要（Linux aarch64 · Lean 4.19.0 · Z3 4.15.4）

- `lake build`：**0 errors, 0 warnings**
- `CheckAxioms.lean`：**45 / 45** 核心定理通过公理检查，**`sorryAx = 0`**
- `verify_correspondence.py`：**6 / 6** 冻结 `v1.1` 探针全部实时通过：
  - `Replay.lean` 逐状态投影比对：**22 / 22** 状态（× 13 字段）完全一致
  - `ReplayExtended.lean` 扩展场景比对：**28 / 28** 检查全部一致
  - `Probe 4` 全配对矩阵：`(Synchronize, Delete)`、`(Revoke, ChangeResidenceStatus)`、`(Revoke, Synchronize)` 均为 `NON_COMMUTATIVE`；`(Synchronize, ChangeResidenceStatus)` 普遍可交换（与 Z3 `UNSAT` 完全一致）
  - `Probe 6` 续签矩阵：**14 / 14** 续签×口岸单元格 + **4 / 4** 精度差异检查（`IT` 同口岸、`ES` 90 天上限、`PL` 保留 vs `HU` 出境注销）三方（Z3 / Oracle / Lean）100% 一致

---

## 尚未完成的后续阶段（Stage 2–4 路线图，诚实披露）

1. **Stage 2（对齐 `LEGAL/V4_PRIORITY_TRACE_ACCEPTANCE.md` 与 `v5` 前置）**：将真实各国法定节假日工作日历及 4 个核心法律时间点（资格取得、行政决定/遣返、警报激活、司法暂缓救济）编码为 Lean 4 + Python/Z3 共享规范，消除 `v4` 法律验收中指出的 3 类模型失真（CH EES 工作日、LI/EE 遣返与上诉链）。
2. **Stage 3（50 国全法域 + Wave-2 Probes 7–10）**：将 50 国矩阵与 Wave-2 边界探针（UK-CTA/GI/双边协议/跨制度冲突）纳入类型化 Lean 4 证明。
3. **Stage 4（动态 `v5` 状态空间双向模拟 / 规范提取）**：在 `v5` 冻结后建立动态 BMC 与 Lean 4 之间的系统性细化/双向模拟证明。
