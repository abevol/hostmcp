# HostMCP 与 LocalMCP-CLI 性能基准报告

- 生成时间：`2026-12-30T06:25:19.520782300+00:00`
- 运行模式：`全量实测`
- HostMCP 版本：`hostmcp 0.1.0`（Git `2e5d50c`）
- LocalMCP-CLI 版本：`0.3.1`

## 核心结论

- **分发体积**：HostMCP 单二进制 `5.22 MiB`（零运行时依赖），仅为 LocalMCP-CLI 包体 `31.45 MiB` 的 `1/6.03`；计入 Node.js 运行时 `89.56 MiB` 后为 `1/23.20`。
- **冷启动速度**：`--version` p50 提速 `4.58x`，Stdio 首次 `read_file` 提速 `43.35x`，前台 HTTP `/health` 就绪提速 `8.46x`，Daemon `start` 提速 `6.74x`。
- **内存占用**：Stdio 空闲 Working Set 为 `9.90 MiB` vs `131.73 MiB`（节省 `13.30x`）；HTTP Daemon 空闲 Working Set 为 `10.44 MiB` vs `82.70 MiB`（节省 `7.92x`）。
- **高并发吞吐**：`GET /health` c64 吞吐 `61179` vs `13048` QPS（`4.69x`）；混合业务压测 c64 吞吐 `13826` vs `59` QPS（`235.10x`）。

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
| 含 Node.js 运行时总大小 | 5.22 MiB | 121.01 MiB | 23.20x |
| 文件数量 | 1 | 4229 | - |
| 外部运行时依赖 | 0 | Node.js >= 24 | - |

## 冷启动与生命周期

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP p95 | LocalMCP-CLI p95 | HostMCP mean | LocalMCP-CLI mean |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CLI `--version` | 36.04 ms | 165.2 ms | 4.58x | 40.60 ms | 171.8 ms | 37.13 | 164.1 |
| Stdio 首次 `initialize` | 43.70 ms | 1890.7 ms | 43.27x | 45.74 ms | 2014.5 ms | 43.89 | 1913.3 |
| Stdio 首次 `tools/list` | 44.17 ms | 1892.9 ms | 42.86x | 46.21 ms | 2016.6 ms | 44.34 | 1915.4 |
| Stdio 首次 `read_file` 4KB | 44.63 ms | 1934.7 ms | 43.35x | 46.69 ms | 2055.4 ms | 44.79 | 1953.7 |
| 前台 HTTP `/health` 就绪 | 52.93 ms | 447.7 ms | 8.46x | 62.52 ms | 453.4 ms | 55.00 | 448.5 |
| Daemon `start` | 94.66 ms | 638.5 ms | 6.74x | 104.7 ms | 663.0 ms | 98.09 | 640.6 |
| Daemon `status` | 38.96 ms | 178.9 ms | 4.59x | 39.87 ms | 182.4 ms | 38.93 | 179.6 |
| Daemon `stop` | 98.89 ms | 189.6 ms | 1.92x | 106.9 ms | 197.6 ms | 99.54 | 191.3 |

> 补充参考：Windows `.cmd` 包装器执行 `localmcp-cli.cmd --version` 的 p50 为 `196.0 ms`、p95 为 `206.5 ms`、mean 为 `194.6 ms`。

## 内存占用

| 场景 | HostMCP Working Set | LocalMCP-CLI Working Set | HostMCP Private | LocalMCP-CLI Private |
| :--- | ---: | ---: | ---: | ---: |
| Stdio 空闲 | 9.90 MiB | 131.73 MiB | 2.93 MiB | 92.82 MiB |
| HTTP Daemon 空闲 | 10.44 MiB | 82.70 MiB | 2.98 MiB | 44.82 MiB |
| 混合压测 c16 峰值 | 22.75 MiB | 107.10 MiB | 17.34 MiB | 99.50 MiB |
| 混合压测 c64 峰值 | 28.98 MiB | 118.25 MiB | 28.74 MiB | 112.06 MiB |
| 混合压测 c64 结束 | 24.29 MiB | 110.11 MiB | 20.20 MiB | 103.74 MiB |

## 协议层微基准

- `tools/list` 未压缩响应体：HostMCP `13` 个工具 / `7695` 字节；LocalMCP-CLI `14` 个工具 / `9554` 字节。

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP `GET /health` c1 | 0.098 ms | 0.132 ms | 1.34x | 9420 | 7152 | 1.32x | 0.135 / 0.175 |
| HTTP `GET /health` c16 | 0.240 ms | 1.210 ms | 5.04x | 62528 | 12612 | 4.96x | 0.365 / 1.624 |
| HTTP `GET /health` c64 | 0.974 ms | 4.775 ms | 4.90x | 61179 | 13048 | 4.69x | 1.635 / 6.000 |
| HTTP `initialize` c1 | 0.126 ms | 2.979 ms | 23.56x | 7488 | 305 | 24.53x | 0.164 / 4.279 |
| HTTP `initialize` c16 | 0.297 ms | 65.80 ms | 221.32x | 50207 | 240 | 209.47x | 0.477 / 75.42 |
| HTTP `tools/list` 无压缩 c1 | 0.173 ms | 0.491 ms | 2.83x | 4842 | 1868 | 2.59x | 0.238 / 0.610 |
| HTTP `tools/list` 无压缩 c16 | 0.426 ms | 5.633 ms | 13.21x | 33987 | 2814 | 12.08x | 0.601 / 6.279 |
| HTTP `tools/list` gzip c16 | 0.912 ms | 7.156 ms | 7.84x | 15960 | 2155 | 7.40x | 1.562 / 9.865 |
| HTTP `computer_status` c1 | 0.164 ms | 26.27 ms | 160.27x | 5677 | 38 | 149.97x | 0.222 / 28.22 |
| HTTP `computer_status` c16 | 0.319 ms | 412.7 ms | 1295.68x | 46276 | 39 | 1196.51x | 0.462 / 423.6 |
| Stdio `tools/list` 顺序 | 0.120 ms | 0.230 ms | 1.92x | 6593 | 3601 | 1.83x | 0.175 / 0.309 |
| Stdio `read_file` 4KB 顺序 | 0.309 ms | 4.635 ms | 15.02x | 3120 | 213 | 14.63x | 0.388 / 5.207 |

## 核心工具真实负载

| 工具负载 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `list_directory` flat200 d1 | 2.084 ms | 210.6 ms | 101.08x | 463 | 5 | 97.64x | 2.348 / 215.5 |
| `list_directory` tree d3 | 12.13 ms | 1149.8 ms | 94.78x | 81 | 1 | 93.44x | 12.60 / 1165.2 |
| `read_file` 4KB | 0.375 ms | 4.590 ms | 12.24x | 2577 | 215 | 11.96x | 0.457 / 5.269 |
| `read_file` 512KB | 2.815 ms | 7.871 ms | 2.80x | 348 | 123 | 2.83x | 3.449 / 9.774 |
| `read_file` 行范围 5000..5200 | 0.817 ms | 5.924 ms | 7.26x | 1234 | 158 | 7.80x | 0.987 / 8.705 |
| `read_file` 批量 20 文件 | 6.511 ms | 66.54 ms | 10.22x | 152 | 15 | 10.15x | 6.986 / 68.51 |
| `write_file` 4KB | 0.829 ms | 5.051 ms | 6.10x | 1174 | 196 | 5.99x | 0.980 / 5.571 |
| `write_file` 256KB | 2.255 ms | 6.588 ms | 2.92x | 450 | 151 | 2.98x | 2.596 / 7.483 |
| `edit_file` 字符串替换 64KB | 0.975 ms | 5.286 ms | 5.42x | 998 | 188 | 5.32x | 1.141 / 5.886 |
| `apply_patch` Codex 64KB | 1.091 ms | 5.220 ms | 4.78x | 908 | 191 | 4.76x | 1.228 / 5.745 |
| `run_command` hostname | 41.95 ms | 1045.8 ms | 24.93x | 24 | 1 | 24.84x | 43.33 / 1058.9 |

## 文件与内容搜索

| 搜索场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP 引擎 | LocalMCP-CLI 引擎 | HostMCP 命中 | LocalMCP-CLI 命中 |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | ---: |
| 纯内置 文件名 `*module_04*.ts` | 15.69 ms | 536.4 ms | 34.20x | `rust-walk` | `walk` | 50 / 100 | 50 |
| 纯内置 内容字面量 | 43.72 ms | 9336.9 ms | 213.55x | `rust-walk` | `walk` | 50 / 50 | 50 |
| 纯内置 内容正则 | 45.17 ms | 9272.3 ms | 205.30x | `rust-walk` | `walk` | 40 / 40 | 40 |
| 开箱默认 仓库文件名 `*.rs` | 3.344 ms | 257.8 ms | 77.09x | `everything-http` | `everything` | 43 / 43 | 43 |
| 开箱默认 仓库内容 `ToolRegistry` | 3.397 ms | 180.6 ms | 53.17x | `rust-walk` | `ripgrep` | 12 / 12 | 30 |

> 注：内容搜索中 HostMCP 的命中数为匹配文件数（格式 `count / total`），LocalMCP-CLI 的命中数为匹配行数。
> 截断与告警 纯内置 文件名 `*module_04*.ts`：HostMCP `hasMore=true`，LocalMCP-CLI `truncated=true`，告警：`无`。

## 高并发混合压测

混合请求权重：`read_file` 4KB 35%、`tools/list` 25%、`read_file` 行范围 20%、`computer_status` 15%、`list_directory` flat200 5%。

| 压测级别 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 0.868 ms | 351.4 ms | 404.94x | 13951 | 59 | 238.03x | 3.007 / 569.4 |
| 混合压测 c64 | 4.312 ms | 1483.5 ms | 344.07x | 13826 | 59 | 235.10x | 11.21 / 2026.3 |

| 压测级别 | HostMCP p99 | LocalMCP-CLI p99 | HostMCP max | LocalMCP-CLI max | 错误数 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 4.629 ms | 625.4 ms | 5.109 ms | 655.7 ms | 0 / 0 |
| 混合压测 c64 | 13.39 ms | 2042.5 ms | 17.63 ms | 2204.1 ms | 0 / 0 |

## 错误明细

- 全部基准子项均为 0 错误。

## 架构与误差边界

- **运行时与内存模型**：HostMCP 基于 Rust AOT 编译与 Tokio 多线程运行时，零外部运行时依赖、无 V8 冷启动与 GC 开销，在分发体积、冷启动、常驻内存及高并发 HTTP 吞吐方面具备显著优势。
- **纯内置文件名搜索**：HostMCP 在 `rust-walk` 模式下已实现零 `canonicalize` 词法安全校验（`assert_public_dir_entry`），纯遍历 p50 达 `15.69 ms`（LocalMCP-CLI `536.4 ms`，`34.20x`）。
- **纯内置内容搜索**：LocalMCP-CLI 在 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 时通过串行异步 `realpath + stat + readFile` 扫描 2,000 个文件，单次耗时逼近 10s 默认预算上限（`DEFAULT_CONTENT_SEARCH_TIMEOUT_MS=10_000`）；HostMCP 使用 `std::thread::scope` 并行扫描与整文件正则预过滤（字面量 `213.55x` / 正则 `205.30x`）。
- **开箱默认搜索**：HostMCP 与 LocalMCP-CLI 在 `*.rs` 文件名搜索下分别走 `everything-http` 与 `everything` 索引；仓库内容搜索中 LocalMCP-CLI 默认派生外部 `rg.exe`（ripgrep），在小中型仓库下进程创建开销高于 HostMCP 的内置 `rust-walk`。
- **Stdio `tools/list`**：HostMCP 通过 `ToolRegistry::descriptors_json_for` 缓存预序列化描述符数组并直接输出原始 JSON 帧，顺序 p50 为 `0.120 ms`（LocalMCP-CLI `0.230 ms`，`1.92x`）。
- **`computer_status` 差异**：HostMCP 缓存了静态主机名、Shell 探测、Windows Session ID 及 500ms 窗口的 `GUIDE.md` 状态；LocalMCP-CLI 在 `src/tools/system.js` 每次调用均同步扫描本地 `GUIDE` 与技能目录，在高并发下迅速阻塞单线程事件循环。
- **`run_command` 差异**：LocalMCP-CLI 在 Windows 下每次执行 `run_command`（非 `keep_background`）都会在 `killSpawnedTree` 中无条件调用 `reapWindowsDescendantsAsync`，派生 `powershell.exe` 运行 WMI 查询 `Win32_Process` 清理潜在子进程，即使 `hostname.exe` 已正常退出也引入约 1s 额外延迟；HostMCP 直接等待子进程退出。
