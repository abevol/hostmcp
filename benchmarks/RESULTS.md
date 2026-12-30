# HostMCP 与 LocalMCP-CLI 性能基准报告

- 生成时间：`2026-12-30T08:39:32.876653400+00:00`
- 运行模式：`全量实测`
- HostMCP 版本：`hostmcp 0.1.0`（Git `f0641a1`）
- LocalMCP-CLI 版本：`0.3.1`

## 核心结论

- **分发体积**：HostMCP 单二进制 `5.22 MiB`（零运行时依赖），仅为 LocalMCP-CLI 包体 `31.45 MiB` 的 `1/6.03`；计入 Node.js 运行时 `89.56 MiB` 后为 `1/23.19`。
- **冷启动速度**：`--version` p50 提速 `4.96x`，Stdio 首次 `read_file` 提速 `44.97x`，前台 HTTP `/health` 就绪提速 `8.61x`，Daemon `start` 提速 `6.92x`。
- **内存占用**：Stdio 空闲 Working Set 为 `9.43 MiB` vs `131.50 MiB`（节省 `13.95x`）；HTTP Daemon 空闲 Working Set 为 `9.94 MiB` vs `82.99 MiB`（节省 `8.35x`）。
- **高并发吞吐**：`GET /health` c64 吞吐 `63705` vs `12995` QPS（`4.90x`）；混合业务压测 c64 吞吐 `16031` vs `57` QPS（`282.53x`）。

## 测试环境与公平性说明

- 操作系统：`Microsoft Windows 11 专业版 10.0.22631`
- 处理器：`AMD Ryzen 7 5800X 8-Core Processor`（`16` 逻辑线程）
- 内存：`63.9 GiB`
- Rust 工具链：`rustc 1.99.1 (58cf8f9c3 2026-10-13)`
- Node.js 运行时：`v24.22.1`
- 外部搜索工具：`rg` = `C:\Users\jayvi\scoop\shims\rg.exe`，Everything HTTP 54321 监听 = `true`
- 进程隔离：所有基准实例均在临时目录中使用独立的 `HOSTMCP_HOME` / `HOSTMCP_COORD_DIR` 或 `USERPROFILE` / `HOME` / `LOCAL_MCP_COORD_DIR` 与动态空闲端口运行，不触碰宿主既有守护进程与用户配置。
- 启动口径：LocalMCP-CLI 主测试直接执行 `node.exe <cli.js>`，避免 Windows `.cmd` shim 包装开销干扰；补充记录了 `localmcp-cli.cmd --version` 耗时作为参考。
- 搜索口径：纯内置搜索组中 HostMCP 因 `fileType="file"` 自动走 `rust-walk`，LocalMCP-CLI 通过 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 走内置遍历；开箱默认搜索组不设置禁用变量，完整记录各自实际使用的引擎。

## 分发体积与依赖

| 指标 | HostMCP | LocalMCP-CLI | 体积比 |
| :--- | ---: | ---: | ---: |
| 核心产物大小 | 5.22 MiB | 31.45 MiB | 6.03x |
| 含 Node.js 运行时总大小 | 5.22 MiB | 121.01 MiB | 23.19x |
| 文件数量 | 1 | 4229 | - |
| 外部运行时依赖 | 0 | Node.js >= 24 | - |

## 冷启动与生命周期

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP p95 | LocalMCP-CLI p95 | HostMCP mean | LocalMCP-CLI mean |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CLI `--version` | 34.44 ms | 170.7 ms | 4.96x | 37.99 ms | 177.1 ms | 35.11 | 171.0 |
| Stdio 首次 `initialize` | 44.96 ms | 2033.0 ms | 45.22x | 49.05 ms | 2205.9 ms | 45.52 | 2043.9 |
| Stdio 首次 `tools/list` | 45.51 ms | 2035.2 ms | 44.72x | 49.55 ms | 2208.7 ms | 46.05 | 2046.2 |
| Stdio 首次 `read_file` 4KB | 46.14 ms | 2074.9 ms | 44.97x | 50.22 ms | 2254.0 ms | 46.75 | 2085.6 |
| 前台 HTTP `/health` 就绪 | 54.24 ms | 467.1 ms | 8.61x | 57.26 ms | 510.3 ms | 54.68 | 470.8 |
| Daemon `start` | 94.78 ms | 655.5 ms | 6.92x | 108.6 ms | 671.7 ms | 96.27 | 653.1 |
| Daemon `status` | 38.77 ms | 180.1 ms | 4.65x | 41.66 ms | 197.3 ms | 38.88 | 183.4 |
| Daemon `stop` | 45.42 ms | 187.8 ms | 4.13x | 51.83 ms | 234.9 ms | 46.10 | 194.9 |

> 补充参考：Windows `.cmd` 包装器执行 `localmcp-cli.cmd --version` 的 p50 为 `195.4 ms`、p95 为 `207.2 ms`、mean 为 `197.3 ms`。

## 内存占用

| 场景 | HostMCP Working Set | LocalMCP-CLI Working Set | HostMCP Private | LocalMCP-CLI Private |
| :--- | ---: | ---: | ---: | ---: |
| Stdio 空闲 | 9.43 MiB | 131.50 MiB | 2.24 MiB | 92.98 MiB |
| HTTP Daemon 空闲 | 9.94 MiB | 82.99 MiB | 2.41 MiB | 44.63 MiB |
| 混合压测 c16 峰值 | 20.15 MiB | 106.77 MiB | 14.76 MiB | 99.73 MiB |
| 混合压测 c64 峰值 | 22.77 MiB | 119.27 MiB | 21.53 MiB | 112.41 MiB |
| 混合压测 c64 结束 | 22.60 MiB | 99.01 MiB | 17.89 MiB | 90.49 MiB |

## 协议层微基准

- `tools/list` 未压缩响应体：HostMCP `13` 个工具 / `8727` 字节；LocalMCP-CLI `14` 个工具 / `9554` 字节。

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP `GET /health` c1 | 0.104 ms | 0.128 ms | 1.23x | 9284 | 7361 | 1.26x | 0.140 / 0.181 |
| HTTP `GET /health` c16 | 0.227 ms | 1.282 ms | 5.65x | 66907 | 11472 | 5.83x | 0.341 / 2.030 |
| HTTP `GET /health` c64 | 0.954 ms | 4.785 ms | 5.02x | 63705 | 12995 | 4.90x | 1.491 / 5.724 |
| HTTP `initialize` c1 | 0.114 ms | 3.863 ms | 34.00x | 8117 | 259 | 31.38x | 0.156 / 4.945 |
| HTTP `initialize` c16 | 0.292 ms | 74.34 ms | 254.68x | 52025 | 210 | 248.26x | 0.448 / 92.00 |
| HTTP `tools/list` 无压缩 c1 | 0.177 ms | 0.489 ms | 2.76x | 4997 | 1917 | 2.61x | 0.225 / 0.597 |
| HTTP `tools/list` 无压缩 c16 | 0.433 ms | 5.653 ms | 13.06x | 32521 | 2744 | 11.85x | 0.691 / 6.580 |
| HTTP `tools/list` gzip c16 | 0.486 ms | 7.238 ms | 14.90x | 29019 | 2074 | 13.99x | 0.764 / 10.61 |
| HTTP `computer_status` c1 | 0.139 ms | 26.48 ms | 191.04x | 6776 | 37 | 181.48x | 0.179 / 28.55 |
| HTTP `computer_status` c16 | 0.299 ms | 414.3 ms | 1387.64x | 48479 | 38 | 1259.32x | 0.469 / 424.9 |
| Stdio `tools/list` 顺序 | 0.122 ms | 0.245 ms | 2.01x | 6909 | 3554 | 1.94x | 0.162 / 0.306 |
| Stdio `read_file` 4KB 顺序 | 0.268 ms | 4.536 ms | 16.95x | 3635 | 216 | 16.81x | 0.330 / 5.327 |

## 核心工具真实负载

| 工具负载 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `list_directory` flat200 d1 | 1.155 ms | 226.2 ms | 195.77x | 829 | 4 | 188.19x | 1.448 / 243.0 |
| `list_directory` tree d3 | 6.811 ms | 1175.0 ms | 172.52x | 142 | 1 | 166.99x | 7.633 / 1195.4 |
| `read_file` 4KB | 0.329 ms | 4.778 ms | 14.54x | 2993 | 204 | 14.64x | 0.387 / 5.603 |
| `read_file` 512KB | 2.372 ms | 8.589 ms | 3.62x | 402 | 114 | 3.54x | 3.038 / 10.33 |
| `read_file` 行范围 5000..5200 | 0.656 ms | 6.065 ms | 9.25x | 1524 | 154 | 9.89x | 0.873 / 8.675 |
| `read_file` 批量 20 文件 | 1.590 ms | 69.52 ms | 43.71x | 618 | 14 | 43.49x | 2.037 / 74.51 |
| `write_file` 4KB | 0.707 ms | 5.374 ms | 7.60x | 1387 | 181 | 7.67x | 0.795 / 6.743 |
| `write_file` 256KB | 1.417 ms | 7.027 ms | 4.96x | 700 | 141 | 4.95x | 1.677 / 7.765 |
| `edit_file` 字符串替换 64KB | 0.860 ms | 5.769 ms | 6.71x | 1134 | 164 | 6.92x | 1.052 / 8.169 |
| `apply_patch` Codex 64KB | 1.107 ms | 5.549 ms | 5.01x | 884 | 179 | 4.94x | 1.352 / 6.243 |
| `run_command` hostname | 44.09 ms | 1309.8 ms | 29.70x | 22 | 1 | 28.85x | 49.57 / 1359.5 |

## 文件与内容搜索

| 搜索场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP 引擎 | LocalMCP-CLI 引擎 | HostMCP 命中 | LocalMCP-CLI 命中 |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | ---: |
| 纯内置 文件名 `*module_04*.ts` | 1.224 ms | 583.1 ms | 476.49x | `rust-walk` | `walk` | 50 / 100 | 50 |
| 纯内置 内容字面量 | 3.095 ms | 10006.5 ms | 3233.53x | `rust-walk` | `walk` | 50 / 50 | 50 |
| 纯内置 内容正则 | 3.111 ms | 9599.1 ms | 3085.74x | `rust-walk` | `walk` | 40 / 40 | 40 |
| 开箱默认 仓库文件名 `*.rs` | 3.537 ms | 278.5 ms | 78.76x | `everything-http` | `everything` | 48 / 48 | 48 |
| 开箱默认 仓库内容 `ToolRegistry` | 1.464 ms | 176.9 ms | 120.87x | `rust-walk` | `ripgrep` | 12 / 12 | 28 |

> 注：内容搜索中 HostMCP 的命中数为匹配文件数（格式 `count / total`），LocalMCP-CLI 的命中数为匹配行数。
> 截断与告警 纯内置 文件名 `*module_04*.ts`：HostMCP `hasMore=true`，LocalMCP-CLI `truncated=true`，告警：`无`。

## 高并发混合压测

混合请求权重：`read_file` 4KB 35%、`tools/list` 25%、`read_file` 行范围 20%、`computer_status` 15%、`list_directory` flat200 5%。

| 压测级别 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 0.884 ms | 361.6 ms | 409.20x | 14799 | 57 | 260.29x | 2.475 / 574.2 |
| 混合压测 c64 | 3.697 ms | 1543.1 ms | 417.37x | 16031 | 57 | 282.53x | 8.450 / 2090.1 |

| 压测级别 | HostMCP p99 | LocalMCP-CLI p99 | HostMCP max | LocalMCP-CLI max | 错误数 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 3.455 ms | 654.0 ms | 4.836 ms | 690.8 ms | 0 / 0 |
| 混合压测 c64 | 10.03 ms | 2127.5 ms | 11.54 ms | 2298.9 ms | 0 / 0 |

## 错误明细

- 全部基准子项均为 0 错误。

## 架构与误差边界

- **运行时与内存模型**：HostMCP 基于 Rust AOT 编译与 Tokio 多线程运行时，零外部运行时依赖、无 V8 冷启动与 GC 开销，在分发体积、冷启动、常驻内存及高并发 HTTP 吞吐方面具备显著优势。
- **纯内置文件名搜索**：HostMCP 在 `rust-walk` 模式下使用 `FindFirstFileExW`、根目录一次性词法安全预检（`root_needs_full_lexical_check`）与带 `ReadDirectoryChangesW` 监听的双阶段惰性 `WorkspaceIndex`，纯内置 p50 达 `1.224 ms`（LocalMCP-CLI `583.1 ms`，`476.49x`）。
- **纯内置内容搜索**：LocalMCP-CLI 在 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 时通过串行异步 `realpath + stat + readFile` 扫描 2,000 个文件，单次耗时逼近 10s 默认预算上限（`DEFAULT_CONTENT_SEARCH_TIMEOUT_MS=10_000`）；HostMCP 使用惰性并行三元组倒排索引与热文本缓存（默认预算 `8 MiB`，可通过 `HOSTMCP_INDEX_BUDGET_MB` 调整）配合 `memchr` 与 `regex::bytes` 校验（字面量 `3233.53x` / 正则 `3085.74x`）。
- **开箱默认搜索**：HostMCP 与 LocalMCP-CLI 在 `*.rs` 文件名搜索下分别走 `everything-http` 与 `everything` 索引；仓库内容搜索中 LocalMCP-CLI 默认派生外部 `rg.exe`（ripgrep），在小中型仓库下进程创建开销高于 HostMCP 的内置 `rust-walk`。
- **Stdio 与 HTTP `tools/list`**：HostMCP 通过 `EncodedFrame` 缓存预序列化与预 gzip 压缩响应体，结合零拷贝 `RawValue` 信封与并发 `stdio` 流水线输出原始 JSON 帧，顺序 p50 为 `0.122 ms`（LocalMCP-CLI `0.245 ms`，`2.01x`）。
- **`computer_status` 差异**：HostMCP 缓存了静态主机名、Shell 探测、Windows Session ID 及 500ms 窗口的 `GUIDE.md` 状态；LocalMCP-CLI 在 `src/tools/system.js` 每次调用均同步扫描本地 `GUIDE` 与技能目录，在高并发下迅速阻塞单线程事件循环。
- **`run_command` 差异**：LocalMCP-CLI 在 Windows 下每次执行 `run_command`（非 `keep_background`）都会在 `killSpawnedTree` 中无条件调用 `reapWindowsDescendantsAsync`，派生 `powershell.exe` 运行 WMI 查询 `Win32_Process` 清理潜在子进程，即使 `hostname.exe` 已正常退出也引入约 1s 额外延迟；HostMCP 直接等待子进程退出。
