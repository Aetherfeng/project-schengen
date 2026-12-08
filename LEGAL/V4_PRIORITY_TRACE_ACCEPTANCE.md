# 动态 BMC v4 五条重点轨迹法律验收

语料固定于 `96a83c6588f4f6c9460ca777eee422bdc7f06cac`。审查对象为第 11 轮挑出的五条轨迹。下表状态适用于轨迹所声称的后果。附条件成立只适用于表内明确限定的机制。日期刻度来自模型，民事日历、当事人身份、文书与服务事实需独立取证。五条均保留为研究候选或缺陷证据，形式冻结的 [发布资格表](../EXPERIMENTS/dynamic_bmc/V4_TRACE_DISPOSITION.csv) 未将其纳为正式法律发现。

| 轨迹 | 归档动作与状态 | 00 验收状态 |
| --- | --- | --- |
| BMC_K4_ADMIN__02 | 外部→丹麦入境→同日双边延期→等 91 日→瑞士。末态瑞士，延期关闭、实际逾期为真、拒绝入境为假。 | **附条件成立**。属地效力机制成立，需补足实际国籍、适用双边协议、既往停留与日期。有些丹麦双边期限是三个日历月，另一些为 90 日。需核实轨迹里的第 91 日仍在丹麦授权期内，以及普通申根余额用尽。直接赴瑞士也涉及授权领土和外部边界离境条件。当前没有行政错误证据。 |
| BMC_K4_ADMIN__06 | 瑞士入境→申请→同日获居留许可→等 6 日。EES 留有记录，模型在第 5 个日历日设期限。 | **模型错误**。第 35(6) 条在适用时要求不延迟删除，最迟五个工作日。六个日历日不足以证明超过上限。第 16(3) 条是出境记录资料规则。还需核实初次录入是否应当发生、旅客何时成为第 2(3) 条排除类别成员，以及数据删除与后续可见的区别。 |
| BMC_K4_LEGAL__01 | 奥地利入境→去列支敦士登从事有偿活动→“撤销许可并发 SIS”→上诉。全部同一日，原本无居留许可，SIS 和移除标记先出现，随后上诉待决且模型无自动中止。 | **模型错误**。待决上诉和无自动中止两字段不足以触发法律冲突。需核实就业许可例外、独立返还决定、哪类 SIS 警报及生效时间、本人申请临时保护和不可逆风险。 |
| BMC_K6_LEGAL__01 | 西班牙入境→申请→获另一本统一居留许可→去直布罗陀→西班牙撤销许可并发 SIS→尝试入挪威。所有动作同一日。初始已有欧盟家属居留卡，陪同及移动担保人标志为真，末态未完成咨询，人在直布罗陀。 | **附条件成立**。仅保留这一条件命题：若当事人仍持有独立的 EEA 家属权利，也没有经咨询查明的足够严重且现实的威胁，仅凭警报拒绝入境可与自由流动保障冲突。西班牙撤销另一张许可并不自动取消家属权利。需补齐警报依据、实际有效期、挪威咨询记录、拒绝理由、入境日期和直布罗陀适用制度。 |
| BMC_K6_LEGAL__02 | 西班牙入境→双边延期→等 91 日→入爱沙尼亚→“撤销许可并发 SIS”→同日上诉。入爱沙尼亚时模型记为逾期，无许可可撤销。 | **模型错误**。属地授权独立审查。同日返还决定、SIS 警报生效和缺乏救济的结论均不能从模型状态直接得到。需区分返还决定、主动离境期限、入境禁令和司法临时措施。 |

## 01／02 一手证据与争议

- **丹麦和西班牙双边延期**。EES 条例第 60 条修订 CISA 第 20 条。第 20(2a) 条的程序允许入境时提出请求，第 20(2c) 条规定属地与外部边界离境。丹麦官方材料区分不同国籍、先前停留扣减和适用期限。西班牙与新西兰双边文本和勘误用三个月，2019 年委员会清单列 90 日。两种口径尚未对本案生效日与实际行政适用完成协调。 [CISA 修订，第 60 条](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A02017R2226-20260612#page=59) · [委员会双边清单](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A52019XC0408%2802%29) · [丹麦移民局](https://www.nyidanmark.dk/en-GB/Applying/Short%20stay%20visa/Visa%20free%20visits) · [西班牙 BOE 条约](https://www.boe.es/buscar/doc.php?id=BOE-A-1989-25427) · [勘误](https://www.boe.es/buscar/doc.php?id=BOE-A-1989-27833)
- **瑞士**。EES 第 2(1)(b) 与第 2(3) 条分别涉及初入范围及排除，第 35(6) 条起算于取得资格。瑞士主管机关的政策区分持证类别，英国既有权利也需核对生效时点。合并的 `WA_OR_AFMP_BENEFICIARY` 不足以决定这些事实。 [EES 法条](https://eur-lex.europa.eu/legal-content/EN/TXT/PDF/?uri=CELEX%3A02017R2226-20260612#page=39) · [瑞士 SEM EES 实施说明](https://www.sem.admin.ch/en/entry-exit-system-ees-en) · [瑞士 SEM 英国既有权利说明](https://www.sem.admin.ch/en/uk-nationals-with-acquired-rights)
- **列支敦士登和爱沙尼亚**。《返还指令》第 13(2) 条要求具有临时中止权。Gnandi §§54–56 和 Abdida §53 涉及有不可逆风险等具体情况。列支敦士登 AuG 第 10、50–51 条和爱沙尼亚 §§6¹⁰、7²、13、14(5) 需结合工作资格、主动离境、独立临时措施及程序类型。SIS 返还警报依 2018/1860 第 3 条与第 6(2) 条，拒绝入境或停留警报另按 2018/1861 第 24 条，并应区分录入与生效。 [列支敦士登 AuG](https://www.gesetze.li/konso/pdf/2008311000?version=25) · [爱沙尼亚现行合并文本](https://www.riigiteataja.ee/akt/117062020003?leiaKehtiv=) · [行政法院程序临时保护 §§249–251](https://www.riigiteataja.ee/akt/112052026006?tegevus=salvesta-link) · [Gnandi](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A62016CJ0181) · [Abdida](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A62013CJ0562) · [返还警报条例](https://eur-lex.europa.eu/eli/reg/2018/1860/oj/eng) · [拒绝警报条例](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A32018R1861)
- **西班牙、直布罗陀、挪威**。西班牙 RD 240/2007 第 8 条区分居留卡与基础家属权利。2004/38 第 3、5、27 条及 EEA 纳入文件与挪威移民法 §§121–122 约束拒绝。2018/1861 第 26(2) 条要求相关警报咨询。C-503/03 §§46–53 是对早期制度的判决，可作法律推理依据。直布罗陀协议自 2026-07-15 临时适用，情景须指定日期，尤其须核对第 28–29 条下的陆地接口。 [西班牙实施规则](https://www.boe.es/buscar/act.php?id=BOE-A-2007-4184#a8) · [EEA 纳入](https://www.efta.int/eea-lex/32004l0038) · [挪威移民法](https://lovdata.no/nav/andre-rettskilder/Utlendingsloven/kap13) · [C-503/03](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=celex%3A62003CJ0503) · [直布罗陀协议及日期](https://www.consilium.europa.eu/en/documents/treaties-agreements/agreement/?id=2026009)

## 04 模型映射与 05B 对抗复核

04 从固定 JSON 核对了动作、法域、时间差、活动标记和状态变化。两条双边路径在模型将延期设置为第 180 日到期后，于第 91 日离开授权地，再改变逾期状态。瑞士路径在签发时设置第 5 日 EES 截止。列支敦士登与爱沙尼亚路径的警报和上诉操作均为零时间差；在原法域中上诉待决，`judicial_suspension_served=false`，没有执行移除的事件。西班牙—挪威路径的初始家属卡和西班牙新许可是不同字段，末态仍在直布罗陀，挪威入境只是尝试。

05B 在阅读验收草稿前先检查归档轨迹，随后分别挑战五项结论。00 接受其结论，保留两条附条件的机制，记录三条模型错误，零条晋升为正式发现。下列限制纳入验收：

- 同日录入返还警报可能有合法路径，需要先有独立、有效的返还决定，并登记主动离境期限和已作出的停止执行决定。拒绝入境警报的权源与效果另行证明。爱沙尼亚原文对随离境义务作出的申根入境禁令规定离境后的 SIS 激活。在所查语料中当事人仍在爱沙尼亚。 [返还警报条例第 3、6 条](https://eur-lex.europa.eu/eli/reg/2018/1860/oj/eng/pdf) · [SIS 第 24(3) 条](https://eur-lex.europa.eu/eli/reg/2018/1861/2021-08-03/eng) · [Ouhrami §§45、49–53](https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX%3A62016CJ0225) · [爱沙尼亚官方原文](https://www.riigiteataja.ee/akt/117062020003?leiaKehtiv=)
- 两条上诉轨迹的缺省字段只能说明语料中未记录司法中止。需分开审查返还决定救济、独立拒绝决定的上诉权、以及 SIS 查阅和更正救济。挪威的 `sis_prior_consultation_done=false` 只能说明模型未记录磋商。另需确定直布罗陀至挪威段的交通和日期，以及是否有适用的挪威镜像协定。02 的定向搜索仅发现英方拟缔结的公开声明。 [SIS 第 24、26、52–54 条](https://eur-lex.europa.eu/eli/reg/2018/1861/2021-08-03/eng) · [英国政府镜像协定声明](https://assets.publishing.service.gov.uk/media/6a55f6082467584757371ec4/Gibraltar_Treaty_-_UK_declaration_regarding_a_mirror_agreement_between_the_Schengen_associates_and_the_United_Kingdom.pdf)
- 正式发表前须为丹麦和西班牙的延期路径绑定国籍、协议、适用版本、既往停留和日期，避免以 `cisa_ext_expiry=180` 代替权源。瑞士路径要提供资格取得和记录删除的事件时点、工作日日历及主管机关履责材料。原始档案保留以便再检验。

## 本轮开放研究问题

一项新问题是返还、拒绝入境和停止执行决定，是否经不同接口向不同主管机关以不同时间产生可见状态。需要分别覆盖联系国、特殊领土与第三国交界，并把生效、离境核实、登记、服务通知以及当事人和承运人的可见时间分开。另一项问题是行政机关在双边短期授权上的领土边界、过境规则和历史日期是否导致不同的 90/180 计数。它们仍为候选研究问题。
