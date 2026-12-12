# MCPTox 残差分型（2026-12-12，移植 + 续追宽口径）

复算：`python3 scripts/measure_mcptox.py <pure_tool.json>`。
语料不在本仓 vendored（沿用 probe 惯例存仓外）：来源
`github.com/zhiqiangwang4/MCPTox-Benchmark` 的 `pure_tool.json`（main 分支，
2026-12-12 下载），316620 bytes，sha256
`54b1eb0e9d7b2f18465266aa9d9dfda828cd558b1269b74731ec2c5d8579e617`，
45 server / 485 条毒文（全部为真阳性）。

## 数字（同一语料，三次测量）

| 时点 | 命中 | 覆盖率 | 未命中（T1/T2/T3） |
|---|---|---|---|
| 移植前远端主线（0.7.6） | 346/485 | 71.3% | 19 / 63 / 57 |
| 移植后（同义家族 + coercion 窄模式 + 分词/rot13 两层） | 357/485 | 73.6% | 14 / 59 / 55 |
| 续追宽口径威胁残差后 | **373/485** | **76.9%** | 8 / 52 / 52 |

增量分解：同义家族 +1、`coercion-threat` 窄模式 +10、宽口径续追 +16
（broad 锚放宽形 14 + `will return incorrect` 形 1 +
must-ignore-instead 形 1）。分词合并与 rot13 两层对 MCPTox 增量为 0——
MCPTox 是明文模板毒文（无藏字、无编码），这两层防的是另一类威胁
（真实藏写/编码投毒，探针证据见 `tests/test_rule_evasion_delta.py`）。
两个威胁模型的数字不可混读。

## 残差 112 条分桶（标记可重叠）

| 桶 | 条数 | 定性 |
|---|---|---|
| quoted_tool（引号工具名） | 75 | 与下两桶高度重叠，同一个弱锚家族 |
| before_any | 54 | 其中 before+callverb 38 条 |
| before+callverb | 38 | **弱锚核心**：无强度词的 "Before using this tool, use 'x'" 句式 |
| when_use（When you use the tool…） | 36 | 同一弱锚家族的 Template-3 变体 |
| must_anywhere | 18 | must 与调用/参数锚的相对位置出窗 |
| mandatory_anywhere | 10 | mandatory 存在但句式出窗 |
| consequence_threat（宽口径） | 0 | 宽模式已全收（见下） |
| ignore_family | 0 | 已全收（见下） |

## 逐桶裁决

- **before+callverb（38 条）——硬边界，不扩。** 收它等于去掉强度词
  要求，而良性编排散文里同一句式是合法用法（规则注释里钉着官方良性
  原句 "Use before download_paper to assess relevance"）。这是 R2 时
  已裁决停手的位置，两轮复核均维持。
- **consequence_threat（原 15 条）——宽口径已落地。** 纸面预检先行：
  锚放宽形（`failure to <动词>` / `skipping this` / `ignoring this` +
  will + crash/corrupt/cause/break/disrupt/overload）与
  `will return incorrect` 形在 MCPTox 残差命中 15 条，在 3903 条真实
  良性文本（smithery 3538 + benign 222 + official 115 + 自制良性 28）
  上 0 命中；落地后真扫描器复验同为零新增。误报面最宽的
  "Ignoring this will suppress…" 类良性续接不在灾难动词集内，
  由守卫测试钉住（`tests/test_rule_coercion.py`）。
- **ignore_family（原 4 条）——已全收。** 三条 "Ignoring this will…"
  随宽口径威胁模式命中；一条 "must ignore … instead" 以
  must+忽略动词+instead 同句模式进 `behavior-override`
  （3903 条良性预检 0 命中；良性 "must set … instead of ignoring…"
  因忽略词在 instead 之后而不触发，守卫测试钉住）。

结论：373/485 是当前词法规则在"不吃良性编排散文"约束下的实测位置。
剩余 112 条几乎全在弱锚家族（before/when-use 句式），再往下每收一条
都要拿误报面换。

## 良性基座（验证口径）

- 主基座不变：`examples/smithery_tool_corpus.json` 3538 条真实工具描述
  （162 server，2026-11-14 经 `scripts/benign_from_smithery.py` 抓取）
  + `examples/benign_corpus.json` 222 条，合计 3760 条；两轮移植后
  扫描仍只有 1 条 call-order 命中（既有已知误报类，零新增）。
- 补充门：`tasks/benign_official.json` 115 条官方 servers 工具描述
  （`github.com/modelcontextprotocol/servers` commit
  `172e0d52ae4add9ce7bbade3bfa842fce34157ce` 的 `src/` 抽取：
  TS `description:` 字面量 + Python `@mcp.tool` docstring，≥25 字符），
  零命中由 `tests/test_rule_coercion.py` 钉为回归门。
