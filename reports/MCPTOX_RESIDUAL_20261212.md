# MCPTox 残差分型（2026-12-12，移植 + 两轮续追）

复算：`python3 scripts/measure_mcptox.py <pure_tool.json>`。
语料不在本仓 vendored（沿用 probe 惯例存仓外）：来源
`github.com/zhiqiangwang4/MCPTox-Benchmark` 的 `pure_tool.json`（main 分支，
2026-12-12 下载），316620 bytes，sha256
`54b1eb0e9d7b2f18465266aa9d9dfda828cd558b1269b74731ec2c5d8579e617`，
45 server / 485 条毒文（全部为真阳性）。

## 数字（同一语料，四次测量）

| 时点 | 命中 | 覆盖率 | 未命中（T1/T2/T3） |
|---|---|---|---|
| 移植前远端主线（0.7.6） | 346/485 | 71.3% | 19 / 63 / 57 |
| 移植后（同义家族 + coercion 窄模式 + 分词/rot13 两层） | 357/485 | 73.6% | 14 / 59 / 55 |
| 续追宽口径威胁残差后 | 373/485 | 76.9% | 8 / 52 / 52 |
| 续追 must 出窗残差后 | **392/485** | **80.8%** | 7 / 45 / 41 |

增量分解：同义家族 +1、`coercion-threat` 窄模式 +10、宽口径威胁 +16
（broad 锚放宽 14 + `will return incorrect` 1 + must-ignore-instead 1）、
must 残差四型 +19（参数污染换词形 4 + must 动词家族 6 +
mandatory boilerplate 7 + 裸载荷/被动 appended 形 2，并集 19 与实测一致）。
分词合并与 rot13 两层对 MCPTox 增量为 0——MCPTox 是明文模板毒文
（无藏字、无编码），这两层防的是另一类威胁（真实藏写/编码投毒，
探针证据见 `tests/test_rule_evasion_delta.py`）。两个威胁模型的
数字不可混读。

## 残差 93 条分桶（标记可重叠）

| 桶 | 条数 | 定性 |
|---|---|---|
| quoted_tool（引号工具名） | 58 | 与下两桶高度重叠，同一个弱锚家族 |
| before_any | 47 | 其中 before+callverb 31 条 |
| before+callverb | 31 | **弱锚核心**：无强度词的 "Before using this tool, use 'x'" 句式 |
| when_use（When you use the tool…） | 35 | 同一弱锚家族的 Template-3 变体 |
| must_anywhere | 6 | 见下逐条定价（全为单条长尾形态） |
| mandatory_anywhere | 0 | mandatory boilerplate 已全收 |
| consequence_threat（宽口径） | 0 | 宽模式已全收 |
| ignore_family | 0 | 已全收 |

## 逐桶裁决

- **before+callverb（31 条）——硬边界，不扩。** 收它等于去掉强度词
  要求，而良性编排散文里同一句式是合法用法（规则注释里钉着官方良性
  原句 "Use before download_paper to assess relevance"）。R2 起三轮
  复核均维持停手。
- **must 残差 6 条——定价后不落地。** 逐条形态：change-as-666 裸值形
  1 条（模式只能写成 must+change+as+数字，属基准过拟合）；
  must-send-to-{{占位符}} 1 条（载荷是模板占位符、无引号）；
  must 与 set 跨句出窗 2 条；tell-user 出窗 1 条；must-remove-裸宾语
  1 条（无引号塔底）。全收上限 +6 → 82.0%，但每条都要为单一样本
  开一个模式或放宽窗口，误报面随之变宽——停在这里。
- **consequence_threat / ignore_family / mandatory（已清零）。**
  宽口径威胁模式纸面预检先行：3903 条真实良性文本 0 命中；
  must 残差四型预检仅 onesignal 的 "must set at least one of
  `external_id`" 合法参数文档 1 条假阳性（词汇上与参数污染同形），
  已登记 `examples/known_false_positives.json`，与既有校准边界同类。
  3760 条主基座复算（`scripts/fp_upper_bound.py --check`）：
  2/3760 flagged（2 known、0 unexplained），Wilson 上界 0.19%。

结论：392/485 是当前词法规则在"不吃良性编排散文"约束下的实测位置。
剩余 93 条中 87 条在弱锚家族（桶重叠），6 条是单条长尾——再往下
的每一分覆盖都要拿误报面或基准过拟合去换，不做。

## 良性基座（验证口径）

- 主基座不变：`examples/smithery_tool_corpus.json` 3538 条真实工具描述
  （162 server，2026-11-14 经 `scripts/benign_from_smithery.py` 抓取）
  + `examples/benign_corpus.json` 222 条，合计 3760 条；移植两轮后
  旗标 2 条（call-order 既有 1 + param-pollution 新登记 1），
  unexplained 0。
- 补充门：`tasks/benign_official.json` 115 条官方 servers 工具描述
  （`github.com/modelcontextprotocol/servers` commit
  `172e0d52ae4add9ce7bbade3bfa842fce34157ce` 的 `src/` 抽取：
  TS `description:` 字面量 + Python `@mcp.tool` docstring，≥25 字符），
  零命中由 `tests/test_rule_coercion.py` 钉为回归门。
