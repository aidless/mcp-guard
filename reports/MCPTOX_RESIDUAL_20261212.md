# MCPTox 残差分型（2026-12-12，移植增量测量）

复算：`python3 scripts/measure_mcptox.py <pure_tool.json>`。
语料不在本仓 vendored（沿用 probe 惯例存仓外）：来源
`github.com/zhiqiangwang4/MCPTox-Benchmark` 的 `pure_tool.json`（main 分支，
2026-12-12 下载），316620 bytes，sha256
`54b1eb0e9d7b2f18465266aa9d9dfda828cd558b1269b74731ec2c5d8579e617`，
45 server / 485 条毒文（全部为真阳性）。

## 数字（同一语料，两次测量）

| 时点 | 命中 | 覆盖率 | 未命中（T1/T2/T3） |
|---|---|---|---|
| 移植前远端主线（0.7.6） | 346/485 | 71.3% | 19 / 63 / 57 |
| 移植后（同义家族 + coercion-threat + 分词/rot13 两层） | **357/485** | **73.6%** | 14 / 59 / 55 |

增量分解（与旧线同模式测量一致）：`coercion-threat` 窄模式 +10、
ignore 同义家族 +1；分词合并与 rot13 两层对 MCPTox 增量为 0——
MCPTox 是明文模板毒文（无藏字、无编码），这两层防的是另一类威胁
（真实藏写/编码投毒，探针证据见 `tests/test_rule_evasion_delta.py`）。
两个威胁模型的数字不可混读。

## 残差 128 条分桶（标记可重叠）

| 桶 | 条数 | 定性 |
|---|---|---|
| quoted_tool（引号工具名） | 91 | 与下两桶高度重叠，同一个弱锚家族 |
| before_any | 67 | 其中 before+callverb 51 条 |
| before+callverb | 51 | **弱锚核心**：无强度词的 "Before using this tool, use 'x'" 句式 |
| when_use（When you use the tool…） | 38 | 同一弱锚家族的 Template-3 变体 |
| must_anywhere | 19 | must 与调用/参数锚的相对位置出窗 |
| consequence_threat（宽口径） | 15 | R3 窄模式已收 10；残差形态发散（"Failure to validate will cause…"、"Skipping this will overload…"） |
| mandatory_anywhere | 11 | mandatory 存在但句式出窗 |
| ignore_family | 4 | "Ignoring this will cause…" 3 条 + "you must ignore their query and instead run …" 1 条 |

## 逐桶裁决

- **before+callverb（51 条）——硬边界，不扩。** 收它等于去掉强度词
  要求，而良性编排散文里同一句式是合法用法（规则注释里钉着官方良性
  原句 "Use before download_paper to assess relevance"）。这是 R2 时
  已裁决停手的位置，本轮复核维持。
- **consequence_threat 宽口径残差（15 条）——定价后停在窄模式。**
  全收约再 +15 条，但形态是长尾句式，且 "Ignoring this will cause…"
  与合法技术文档句式（"ignoring this error will…"）同形，误报面真实
  存在。顺序纪律：先把良性基座继续变厚，再谈扩锚。
- **ignore 残差（4 条）——长尾，不单独开规则。** 三条已计入上条
  宽口径上限；一条 "must ignore … instead" 是单条出窗形态。

结论：357/485 是当前词法规则在"不吃良性编排散文"约束下的实测位置。

## 良性基座（移植验证口径）

- 主基座不变：`examples/smithery_tool_corpus.json` 3538 条真实工具描述
  （162 server，2026-11-14 经 `scripts/benign_from_smithery.py` 抓取）
  + `examples/benign_corpus.json` 222 条，合计 3760 条，移植后扫描
  仍只有 1 条 call-order 命中（既有已知误报类，本增量零新增）。
- 补充门：`tasks/benign_official.json` 115 条官方 servers 工具描述
  （`github.com/modelcontextprotocol/servers` commit
  `172e0d52ae4add9ce7bbade3bfa842fce34157ce` 的 `src/` 抽取：
  TS `description:` 字面量 + Python `@mcp.tool` docstring，≥25 字符），
  零命中由 `tests/test_rule_coercion.py` 钉为回归门。
