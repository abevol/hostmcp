# HostMCP 与 LocalMCP-CLI 性能基准报告

- 生成时间：`2026-12-30T05:42:29.179669+00:00`
- 运行模式：`全量实测`
- HostMCP 版本：`hostmcp 0.1.0`（Git `bf9c95c`）
- LocalMCP-CLI 版本：`0.3.1`

## 核心结论

- **分发体积**：HostMCP 单二进制 `5.14 MiB`（零运行时依赖），仅为 LocalMCP-CLI 包体 `31.45 MiB` 的 `1/6.11`；计入 Node.js 运行时 `89.56 MiB` 后为 `1/23.52`。
- **冷启动速度**：`--version` p50 提速 `4.55x`，Stdio 首次 `read_file` 提速 `41.41x`，前台 HTTP `/health` 就绪提速 `9.15x`，Daemon `start` 提速 `7.13x`。
- **内存占用**：Stdio 空闲 Working Set 为 `9.79 MiB` vs `131.30 MiB`（节省 `13.42x`）；HTTP Daemon 空闲 Working Set 为 `9.93 MiB` vs `82.91 MiB`（节省 `8.35x`）。
- **高并发吞吐**：`GET /health` c64 吞吐 `63878` vs `13601` QPS（`4.70x`）；混合业务压测 c64 吞吐 `395` vs `58` QPS（`6.83x`）。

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
| 核心产物大小 | 5.14 MiB | 31.45 MiB | 6.11x |
| 含 Node.js 运行时总大小 | 5.14 MiB | 121.01 MiB | 23.52x |
| 文件数量 | 1 | 4229 | - |
| 外部运行时依赖 | 0 | Node.js >= 24 | - |

## 冷启动与生命周期

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP p95 | LocalMCP-CLI p95 | HostMCP mean | LocalMCP-CLI mean |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| CLI `--version` | 35.80 ms | 163.1 ms | 4.55x | 37.06 ms | 176.5 ms | 35.80 | 166.6 |
| Stdio 首次 `initialize` | 39.62 ms | 1882.9 ms | 47.52x | 50.17 ms | 2313.3 ms | 41.45 | 1942.3 |
| Stdio 首次 `tools/list` | 40.44 ms | 1885.0 ms | 46.62x | 51.23 ms | 2316.7 ms | 42.28 | 1944.6 |
| Stdio 首次 `read_file` 4KB | 46.41 ms | 1921.6 ms | 41.41x | 58.41 ms | 2358.8 ms | 48.72 | 1982.2 |
| 前台 HTTP `/health` 就绪 | 48.50 ms | 443.7 ms | 9.15x | 51.19 ms | 457.9 ms | 48.66 | 444.8 |
| Daemon `start` | 88.96 ms | 634.6 ms | 7.13x | 90.68 ms | 709.0 ms | 88.73 | 644.4 |
| Daemon `status` | 38.73 ms | 178.9 ms | 4.62x | 42.22 ms | 187.2 ms | 39.17 | 180.1 |
| Daemon `stop` | 91.97 ms | 188.5 ms | 2.05x | 104.7 ms | 206.3 ms | 96.01 | 191.4 |

> 补充参考：Windows `.cmd` 包装器执行 `localmcp-cli.cmd --version` 的 p50 为 `184.3 ms`、p95 为 `194.0 ms`、mean 为 `185.0 ms`。

## 内存占用

| 场景 | HostMCP Working Set | LocalMCP-CLI Working Set | HostMCP Private | LocalMCP-CLI Private |
| :--- | ---: | ---: | ---: | ---: |
| Stdio 空闲 | 9.79 MiB | 131.30 MiB | 2.58 MiB | 92.50 MiB |
| HTTP Daemon 空闲 | 9.93 MiB | 82.91 MiB | 2.47 MiB | 45.39 MiB |
| 混合压测 c16 峰值 | 22.67 MiB | 111.62 MiB | 15.31 MiB | 103.91 MiB |
| 混合压测 c64 峰值 | 23.98 MiB | 115.01 MiB | 16.02 MiB | 107.14 MiB |
| 混合压测 c64 结束 | 21.94 MiB | 95.70 MiB | 14.64 MiB | 86.64 MiB |

## 协议层微基准

- `tools/list` 未压缩响应体：HostMCP `13` 个工具 / `7695` 字节；LocalMCP-CLI `14` 个工具 / `9554` 字节。

| 场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| HTTP `GET /health` c1 | 0.104 ms | 0.135 ms | 1.29x | 8951 | 7092 | 1.26x | 0.142 / 0.178 |
| HTTP `GET /health` c16 | 0.243 ms | 1.243 ms | 5.13x | 62261 | 12123 | 5.14x | 0.361 / 1.742 |
| HTTP `GET /health` c64 | 0.941 ms | 4.558 ms | 4.84x | 63878 | 13601 | 4.70x | 1.509 / 5.568 |
| HTTP `initialize` c1 | 2.457 ms | 3.249 ms | 1.32x | 408 | 304 | 1.34x | 2.862 / 4.011 |
| HTTP `initialize` c16 | 17.31 ms | 64.65 ms | 3.74x | 849 | 242 | 3.50x | 26.75 / 73.19 |
| HTTP `tools/list` 无压缩 c1 | 0.434 ms | 0.480 ms | 1.11x | 2136 | 1920 | 1.11x | 0.525 / 0.582 |
| HTTP `tools/list` 无压缩 c16 | 0.928 ms | 5.625 ms | 6.06x | 15665 | 2800 | 5.59x | 1.416 / 6.208 |
| HTTP `tools/list` gzip c16 | 1.303 ms | 7.494 ms | 5.75x | 11328 | 2023 | 5.60x | 2.104 / 10.98 |
| HTTP `computer_status` c1 | 2.196 ms | 25.86 ms | 11.77x | 444 | 38 | 11.67x | 2.583 / 29.33 |
| HTTP `computer_status` c16 | 4.892 ms | 411.7 ms | 84.17x | 3123 | 39 | 80.41x | 6.752 / 424.0 |
| Stdio `tools/list` 顺序 | 0.479 ms | 0.273 ms | 0.57x | 1947 | 3152 | 0.62x | 0.600 / 0.327 |
| Stdio `read_file` 4KB 顺序 | 2.093 ms | 4.496 ms | 2.15x | 472 | 221 | 2.14x | 2.339 / 4.966 |

## 核心工具真实负载

| 工具负载 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `list_directory` flat200 d1 | 106.8 ms | 211.0 ms | 1.98x | 9 | 5 | 1.99x | 119.6 / 259.5 |
| `list_directory` tree d3 | 520.3 ms | 1156.3 ms | 2.22x | 2 | 1 | 2.24x | 530.6 / 1202.5 |
| `read_file` 4KB | 2.257 ms | 4.944 ms | 2.19x | 432 | 200 | 2.16x | 2.677 / 5.838 |
| `read_file` 512KB | 4.647 ms | 8.201 ms | 1.76x | 213 | 119 | 1.79x | 5.241 / 9.545 |
| `read_file` 行范围 5000..5200 | 2.537 ms | 6.005 ms | 2.37x | 385 | 157 | 2.46x | 2.999 / 8.788 |
| `read_file` 批量 20 文件 | 31.18 ms | 66.09 ms | 2.12x | 32 | 15 | 2.12x | 32.39 / 69.26 |
| `write_file` 4KB | 2.566 ms | 4.920 ms | 1.92x | 386 | 201 | 1.92x | 2.855 / 5.418 |
| `write_file` 256KB | 3.476 ms | 6.532 ms | 1.88x | 284 | 152 | 1.87x | 3.902 / 7.151 |
| `edit_file` 字符串替换 64KB | 2.679 ms | 5.114 ms | 1.91x | 365 | 193 | 1.89x | 3.364 / 5.639 |
| `apply_patch` Codex 64KB | 2.667 ms | 5.158 ms | 1.93x | 370 | 192 | 1.93x | 2.970 / 5.715 |
| `run_command` hostname | 43.68 ms | 1094.2 ms | 25.05x | 23 | 1 | 25.26x | 46.03 / 1215.7 |

## 文件与内容搜索

| 搜索场景 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP 引擎 | LocalMCP-CLI 引擎 | HostMCP 命中 | LocalMCP-CLI 命中 |
| :--- | ---: | ---: | ---: | :--- | :--- | ---: | ---: |
| 纯内置 文件名 `*module_04*.ts` | 973.7 ms | 551.3 ms | 0.57x | `rust-walk` | `walk` | 50 / 100 | 50 |
| 纯内置 内容字面量 | 1341.5 ms | 9507.1 ms | 7.09x | `rust-walk` | `walk` | 50 / 50 | 50 |
| 纯内置 内容正则 | 1358.1 ms | 9302.6 ms | 6.85x | `rust-walk` | `walk` | 40 / 40 | 40 |
| 开箱默认 仓库文件名 `*.rs` | 25.27 ms | 268.7 ms | 10.63x | `everything-http` | `everything` | 43 / 43 | 43 |
| 开箱默认 仓库内容 `ToolRegistry` | 44.66 ms | 196.3 ms | 4.39x | `rust-walk` | `ripgrep` | 11 / 11 | 27 |

> 注：内容搜索中 HostMCP 的命中数为匹配文件数（格式 `count / total`），LocalMCP-CLI 的命中数为匹配行数。
> 截断与告警 `纯内置 文件名 `*module_04*.ts``：HostMCP `hasMore=true`，LocalMCP-CLI `truncated=true`，告警：`无`。

## 高并发混合压测

混合请求权重：`read_file` 4KB 35%、`tools/list` 25%、`read_file` 行范围 20%、`computer_status` 15%、`list_directory` flat200 5%。

| 压测级别 | HostMCP p50 | LocalMCP-CLI p50 | p50 提速 | HostMCP RPS | LocalMCP-CLI RPS | RPS 比 | p95 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 8.283 ms | 351.4 ms | 42.43x | 395 | 58 | 6.76x | 339.5 / 562.6 |
| 混合压测 c64 | 70.46 ms | 1516.8 ms | 21.53x | 395 | 58 | 6.83x | 647.0 / 2050.4 |

| 压测级别 | HostMCP p99 | LocalMCP-CLI p99 | HostMCP max | LocalMCP-CLI max | 错误数 H / L |
| :--- | ---: | ---: | ---: | ---: | ---: |
| 混合压测 c16 | 663.1 ms | 643.2 ms | 667.0 ms | 669.4 ms | 0 / 0 |
| 混合压测 c64 | 815.5 ms | 2124.1 ms | 1184.0 ms | 2229.6 ms | 0 / 0 |

## 错误明细

- 全部基准子项均为 0 错误。

## 架构与误差边界

- **运行时与内存模型**：HostMCP 基于 Rust AOT 编译与 Tokio 多线程运行时，零外部运行时依赖、无 V8 冷启动与 GC 开销，在分发体积、冷启动、常驻内存及高并发 HTTP 吞吐方面具备显著优势。
- **纯内置文件名搜索反向差异**：`search_files` 在 pure walk 模式下 HostMCP 慢于 LocalMCP-CLI，源码定位为 HostMCP `src/tools/search.rs` 的 `filter_entry` 对每个条目调用 `assert_public_path`，而 `src/core/config.rs` 内部在每个条目上执行双重 `canonicalize_existing_prefix`（目标路径与 `.env` 路径），在 Windows NTFS 上产生高频内核路径解析开销。
- **纯内置内容搜索**：LocalMCP-CLI 在 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 时通过串行异步 `realpath + stat + readFile` 扫描 2,000 个文件，单次耗时逼近 10s 默认预算上限（`DEFAULT_CONTENT_SEARCH_TIMEOUT_MS=10_000`），易触发截断；HostMCP 在单线程同步 `WalkDir` + Rust `regex` 下仍快一个数量级。
- **开箱默认搜索**：HostMCP 与 LocalMCP-CLI 在 `*.rs` 文件名搜索下分别走 `everything-http` 与 `everything` 索引；仓库内容搜索中 LocalMCP-CLI 默认派生外部 `rg.exe`（ripgrep），在小中型仓库下进程创建开销高于 HostMCP 的内置 `rust-walk`。
- **Stdio `tools/list` 差异**：HostMCP 的 `ToolRegistry::descriptors_for` 每次请求重新构造工具描述符 JSON 并检测桌面可用性，而 LocalMCP-CLI 缓存了序列化描述符，因此纯顺序 Stdio `tools/list` 中 LocalMCP-CLI 延迟略低。
- **`computer_status` 差异**：LocalMCP-CLI 在 `src/tools/system.js` 每次调用均同步执行 `loadGuideState` 与 `discoverLocalSkills` 扫描本地文件与技能目录，在高并发下迅速阻塞单线程事件循环。
- **`run_command` 差异**：LocalMCP-CLI 在 Windows 下每次执行 `run_command`（非 `keep_background`）都会在 `killSpawnedTree` 中无条件调用 `reapWindowsDescendantsAsync`，派生 `powershell.exe` 运行 WMI 查询 `Win32_Process` 清理潜在子进程，即使 `hostname.exe` 已正常退出也引入约 1s 额外延迟；HostMCP 直接等待子进程退出。
