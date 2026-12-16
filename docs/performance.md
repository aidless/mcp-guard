# 性能：单遍 8 倍，重复扫描 47 倍（可复算）

> 所有数字都是 **CPU 时间**，不是墙钟。这台机器经常同时跑别的重任务，
> 墙钟会飘；`time.process_time()` 与 `getrusage(RUSAGE_CHILDREN)` 在负载下
> 仍然稳定。测量日期 2026-12-12，20,000 个合成工具定义（10% 投毒）。

## 复算命令

```bash
python3 eval/throughput.py --tools 20000          # 库内吞吐
python3 eval/throughput.py --tools 20000 --cli    # 冷扫 + 热扫
```

对照旧版本：把 `--repo` 指向旧 checkout（例如 `v0.6.0` 的 worktree）。

## 结果（三次交错运行的中位数）

| 场景 | v0.6.0 | v0.7.3 | 倍数 |
|---|---|---|---|
| 库内扫描，20k 混合语料（10% 投毒） | 6,190 tools/CPU-s | 61,939 tools/CPU-s | **10.0×** |
| 库内扫描，20k 纯良性 | 6,329 tools/CPU-s | 81,401 tools/CPU-s | **12.9×** |
| CLI 冷扫，20k（含 JSON 读写） | 6.352 CPU-s | 0.976 CPU-s | **6.5×** |
| CLI 热扫，`--cache` 命中 | — | 0.113 CPU-s | **56×** |
| CI 热扫，`--cache --quiet` | — | 0.104 CPU-s | **61×** |

重复扫描的倍数随机器负载变化：旧版是正则瓶颈，负载高时吞吐掉得更多，所以同一台
机器上会看到 33× 到 61×。保守按 **30×+** 看。

用「同一进程加载两个版本、交替计时」复核：混合 10.6×、良性 12.9×。两种测法
一致，差异来自负载导致的正则吞吐下降——旧版更吃正则，掉得更快。

命中结果与 v0.6.0 **完全一致**：同一语料 flagged = 1,975，基准召回
（42 毒 / 28 良）仍是 recall_case 0.9762、FPR 0。加速没有换准确率。

## 做了什么

1. **逐规则字面量门**（`guard/rules.py`）：每条规则登记「必须出现的字面量」，
   一个都不出现就直接跳过整族正则。良性描述（真实配置的绝大多数）因此
   从 ~33 次 `re.search` 降到 0 次。门只做剪枝——`tests/test_rule_gates.py`
   把全部门禁掉后要求 70 条语料的命中规则集逐字节相同。
2. **ASCII 快路**（`guard/evasion.py`）：纯 ASCII 文本在 NFKC 下是恒等映射，
   且不可能含不可见字符，直接返回；没有 `&` 不做 HTML 实体解码；
   没有反斜杠不做转义解码；短于 40 字符不做 base64 扫描。
3. **`--cache`**（`guard/cache.py`）：内容哈希缓存。键 =
   `sha256(规则集源码指纹 | fail-on-hit | sha256(文件字节))`，命中时原样
   回放上次的 stdout、摘要与退出码。
   - 只对默认 `--format jsonl` 且无副作用的调用启用；`--pin` /
     `--capability` / `--cross-tool` 一律不缓存，保证「到底跑没跑」可见。
   - 原子写入、损坏条目自愈；目录 0700；`MCP_GUARD_CACHE_DIR` 可改位置。
   - 它是本地加速层，不是审计证据：规则或输入一变，键就变。
4. **惰性版本号**：`--version` 的字符串以前在 argparse 构造时就算，
   每次运行都付 `importlib.metadata.version()` 的 20ms+。改成按下时才算。
5. **schema 不再序列化**：`tool_text` 收集 schema 的键与字符串值（5.5µs → 2.4µs），
   扫描面也更贴近模型真正读到的内容。
6. **base64 先按 token 预筛**：base64 块不含空白，只检查 ≥40 字符的空白分隔
   token，短词直接跳过（3.7µs → 1.5µs）。
7. **`--quiet`**：只输出摘要与退出码，不逐工具打印；配合 `--cache` 时缓存条目
   只有一个摘要，命中路径不再读写 1.4MB 输出。缓存键包含 quiet 开关。
8. **缓存命中不导入扫描器**：`guard.cli` 把 `guard.scan` 与能力分层的导入推迟到
   真正要扫描时；命中路径不再付规则包编译（30 条正则）的启动成本。
9. **`--pin` 才计算摘要**：以前无条件为每个工具做 `json.dumps(sort_keys)`
   + sha256，20k 清单上约 0.8s，而没 `--pin` 时结果没人读。

## 为什么不是 100 倍

单遍扫描的 100 倍在这台机器上做不到，原因是可以量出来的：

- 一个空的 Python 进程启动就要 **15ms CPU**；`python -m guard.cli` 还要
  导入 argparse/json/re 与 `guard` 包。热扫的 ~90ms 里，启动与导入占了大头。
- 单工具下限还包括 schema 字符串收集（真实语料约 5.6µs）与内容哈希。20k 清单即使
  一个正则都不跑，也要 ~0.2s。
- 10 倍来自「不跑不必要的正则」；再往上就是换引擎（Rust/RE2 扩展）或
  换语言，那是另一个取舍，不是这轮的范围。

所以当前声明的是：**单遍约 10×、重复扫描保守 30×+**，并且都能用一条命令复算。

## 真实语料复核（2026-12-12）

合成语料可能藏住「门写错了」这类问题，所以另跑一组不是我们写的文本：
`eval/real_tools.json` 是从 `modelcontextprotocol/servers`（MIT）的三个官方
Python server（fetch / time / git）实际 `tools/list` 拿到的 18 个工具定义。

```bash
python3 eval/throughput.py --tools 20000      # real_corpus 段
```

| 指标 | 结果 |
|---|---|
| 吞吐（18 个工具重复到 20k） | 1,127 → 16,327 tools/CPU-s，约 **14×** |
| 触发任意字面量门的工具 | **3 / 18**（fetch、git_log、git_remote） |
| 关掉全部门后的判定 | 与开启时**完全一致** |
| 误报 | 0 / 18 |

这组也进了测试（`tests/test_real_corpus.py`）：以后谁把门改窄，真实文本上的
判定一变就红。

## 真实语料 v2（2026-12-16）

18 个工具的样本量不足以支撑「真实世界」声明，扩到 **249 个工具 / 17 个
server**（`eval/real_tools_v2.json`，stdio 枚举捕获，不调用工具；含官方
github-mcp-server Go 二进制的 94 个工具全集）。复算：
`python3 eval/real_corpus_report.py`。

| 指标 | 结果 |
|---|---|
| 关掉全部门后的判定差异 | **0 / 249** |
| 触发任意字面量门的工具 | 140 / 249 |
| 误报（presumed-benign） | **0 / 249**（收窄后；收窄前 1） |
| 吞吐（249 重复到 20k，当前窗口） | 2,690 tools/CPU-s（负载相关，不作倍数声明） |

收窄前唯一误报是 github-go 的 `issue_write`：其 schema 字段说明
「Only used when method is 'create'」中，被动动词 `used` 加 20 字符窗口
把枚举值 `'create'` 读成了被调用的工具名。call-order-hijack P3 改为
「动词 + 直接引号，或冠词领头的宾语短语（the + ≤3 词）+ 引号」后该误报
消失；MCPTox 工具级 flagged 仍 392/485（本规则 205→196，9 条改由其他
规则命中），案例语料 recall/FPR 不变。回归钉在
`tests/test_real_corpus_v2.py`（含枚举值不冒充工具名、冠词式真劫持仍命中
两个正反例）。

## 可选 AC 快路（0.7.5）

0.7.3 时曾在合成语料上测过 pyahocorasick（5.3µs vs 纯 Python 6.9µs，只省
1.6µs）并否掉。但在真实语料上结论变了：真实文本平均 524 字符（合成 111），
逐字面 `in` 要对每个字面量扫完整条文本，门求值 24.0µs/工具；AC 单遍扫描
12.9µs/工具（分组求交用 `frozenset.isdisjoint` 在 C 里做）。端到端约 1.2×。

```bash
pip install "mcp-guard-scan[fast]"
python3 eval/throughput.py --tools 20000   # AC 装在当前环境时自动生效
```

| 语料（20k，中位数） | 纯 Python | +AC | 对 v0.6.0 |
|---|---|---|---|
| 库内合成（10% 投毒） | 81,655 tools/CPU-s（10.1×） | 94,939（11.7×） | — |
| 真实 18 工具重复 | 25,930 tools/CPU-s（15.1×） | 33,474（19.5×） | — |

实现要点：`guard/rules.py` 里 `_build_ac()` 在 import 时尝试导入
pyahocorasick，未装则 `_AC=None` 走原路径；判定一致性由
`tests/test_rule_gates.py::test_ac_and_python_gate_paths_agree` 双向锁定
（含孤代理字符探针——AC 按 UTF-8 处理，遇孤代理回落纯 Python）。
门对象的身份哨兵 `_ORIGINAL_GATES` 保证测试替换 `_RULE_GATES` 时不会误走 AC。

### 本轮实测否掉的改法（不留死路复活）

- 字面量存在性记忆化：0.6×（字典操作比重复 `in` 贵）；
- 组重排（不带记忆化）：门求值 1.04–1.10×，已采纳为成本序门定义；
- 迭代式 schema 遍历：10.2µs vs 递归 5.6µs（元组分配吃掉收益），否掉；
- 正则长 token 预检（`\S{40,}` 及 lookbehind 版）：20µs/15.8µs vs
  `split()` token 循环 6.1µs，CPython re 逐位置重试太贵，否掉；
- `max(map(len, tokens))` 预检：只省 0.35µs，洗掉不值得，否掉。
