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

| 场景 | v0.6.0 | v0.7.0 | 倍数 |
|---|---|---|---|
| 库内扫描，20k 混合语料（10% 投毒） | 8,345 tools/CPU-s | 66,681 tools/CPU-s | **8.0×** |
| 库内扫描，20k 纯良性 | 8,907 tools/CPU-s | 85,633 tools/CPU-s | **9.6×** |
| CLI 冷扫，20k（含 JSON 读写） | 3.481 CPU-s | 0.678 CPU-s | **5.1×** |
| CLI 热扫，`--cache` 命中 | — | 0.089 CPU-s | **39×**（对 v0.6.0 冷扫） |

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
5. **`--pin` 才计算摘要**：以前无条件为每个工具做 `json.dumps(sort_keys)`
   + sha256，20k 清单上约 0.8s，而没 `--pin` 时结果没人读。

## 为什么不是 100 倍

单遍扫描的 100 倍在这台机器上做不到，原因是可以量出来的：

- 一个空的 Python 进程启动就要 **15ms CPU**；`python -m guard.cli` 还要
  导入 argparse/json/re 与 `guard` 包。热扫的 ~90ms 里，启动与导入占了大头。
- 单工具下限还包括 `json.dumps(schema)`（~7µs）与内容哈希。20k 清单即使
  一个正则都不跑，也要 ~0.2s。
- 8 倍来自「不跑不必要的正则」；再往上就是换引擎（Rust/RE2 扩展）或
  换语言，那是另一个取舍，不是这轮的范围。

所以本版声明的是：**单遍 8 倍、重复扫描 39 倍**，并且都能用一条命令复算。
