# HostMCP 与 LocalMCP-CLI 性能基准套件

本目录存放 HostMCP 与 LocalMCP-CLI 的可复现性能基准产出与说明文档，基准执行器源码位于 [benchmark.rs](file:///d:/workspace/engines/ai/gateway/hostmcp/examples/benchmark.rs)，零额外 Cargo 依赖，不影响 `hostmcp` 正式发布产物。

## 目录结构

| 文件 | 用途 |
| :--- | :--- |
| `../examples/benchmark.rs` | 纯 Rust 基准测试执行器，负责夹具生成、隔离启动、压测采样与报告渲染 |
| `results.json` | 完整机器可读原始统计结果，含环境信息、各指标分位值、吞吐、错误明细与内存采样 |
| `RESULTS.md` | 由实测数据自动生成的中文评测报告 |
| `README.md` | 本复现指南与方法学说明 |

## 前置条件

- 已编译 HostMCP Release 二进制：执行 `cargo build --release`
- 已安装 Node.js >= 24 与 `localmcp-cli`（全局安装或通过参数显式指定入口）
- 可选：`rg`（ripgrep）与本地 Everything HTTP 服务（仅影响“开箱默认搜索”对照维度）

默认自动发现逻辑：

- `--hostmcp-bin` 未指定时，自动定位基准可执行文件同 target 目录下的 `release/hostmcp.exe`（Unix 为 `release/hostmcp`）。
- `--node-bin` 与 `--localmcp-entry` 未指定时，通过 `where.exe localmcp-cli.cmd` 定位同目录下的 `node.exe` 与 `node_modules\localmcp-cli\bin\cli.js`。

## 复现命令

编译基准执行器：

```powershell
cargo build --release --example benchmark
```

运行快速冒烟验证：

```powershell
cargo run --release --example benchmark -- --quick
```

运行全量性能基准测试：

```powershell
cargo run --release --example benchmark
```

## 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--hostmcp-bin <PATH>` | 自动探测 | 指定 HostMCP 可执行文件路径 |
| `--node-bin <PATH>` | 自动探测 | 指定 Node.js 运行时路径 |
| `--localmcp-entry <PATH>` | 自动探测 | 指定 `localmcp-cli` 的 `bin/cli.js` 入口路径 |
| `--localmcp-cmd <PATH>` | 自动探测 | 指定 Windows `.cmd` 包装器路径，仅用于补充测量包装层 `--version` 耗时 |
| `--json-out <PATH>` | `benchmarks/results.json` | 原始 JSON 统计输出路径 |
| `--md-out <PATH>` | `benchmarks/RESULTS.md` | Markdown 评测报告输出路径 |
| `--quick` | 关闭 | 快速冒烟模式，缩减各子项迭代次数 |
| `--hostmcp-only` | 关闭 | 仅测量 HostMCP 单端指标（含热/冷搜索、重复 `run_shell`、桌面控制与 `stdio` 流水线） |

## 隔离机制与公平性原则

- **完全隔离**：每次运行在 `%TEMP%\hostmcp-bench-<uuid>` 下生成确定性测试夹具与独立状态目录，分别通过 `HOSTMCP_HOME` / `HOSTMCP_COORD_DIR` 与 `USERPROFILE` / `HOME` / `LOCAL_MCP_COORD_DIR` 以及动态空闲端口隔离，绝不触碰宿主机已有守护进程与用户配置；退出时通过 RAII `Drop` 自动停止进程并清理临时目录。
- **直接启动口径**：LocalMCP-CLI 主基准直接调用 `node.exe <cli.js>`，避免 Windows `.cmd` shim 包装开销造成不公平惩罚；`.cmd` 包装层仅作为补充参考记录。
- **只读与全权分离**：协议微基准与高并发混合压测均在 `--read-only` 守护进程下执行（避免 `--full-control` 模式触发无关后台预热），读写、补丁与命令执行在独立的 `--full-control` 守护进程下顺序测量。
- **搜索口径透明区分**：纯内置搜索组中 HostMCP 因 `fileType="file"` 或 `content` 参数走 `rust-walk`，LocalMCP-CLI 设置 `LOCAL_MCP_DISABLE_FAST_SEARCH=1` 走内置遍历；开箱默认搜索组不禁用任何加速机制，并在结果中如实记录各自实际使用的引擎与截断状态。
- **参数严格对齐**：`search_files` 显式传入 `maxResults: 50`，`list_directory` 显式传入 `limit`，避免两端默认值不同造成工作量不对等。
- **禁止外部端口假死伪影**：前台 HTTP 冷启动通过监听子进程 stdout 输出就绪 URL 后立即请求 `GET /health` 验证；不将 `HOSTMCP_EVERYTHING_URL` 指向未监听 loopback 端口。

## 评测维度与统计口径

1. **分发体积与依赖**：统计核心产物字节数、文件数及含 Node.js 运行时总大小。
2. **冷启动与生命周期**：各运行 7 次（`--quick` 为 3 次），覆盖 CLI `--version`、Stdio 首次 `initialize`/`tools/list`/`read_file`、前台 HTTP `/health` 就绪及 Daemon `start`/`status`/`stop`。
3. **内存占用**：在 Windows 下通过 `K32GetProcessMemoryInfo` 采样 Working Set 与 Private Usage，覆盖 Stdio 空闲、HTTP Daemon 空闲及混合压测期间 50ms 间隔峰值与结束值。
4. **协议层微基准**：覆盖 HTTP `GET /health`（c1/c16/c64）、`initialize`、`tools/list`（无压缩与 gzip）、`computer_status` 以及长连接 Stdio 顺序 RPC。
5. **核心工具真实负载**：覆盖 `list_directory`、`read_file`（4KB/512KB/行范围/批量 20 文件）、`write_file`（4KB/256KB）、`edit_file`、`apply_patch`（Codex 格式）、`run_command` 以及纯内置与开箱默认 `search_files`。
6. **高并发混合压测**：按 35% `read_file` 4KB、25% `tools/list`、20% `read_file` 行范围、15% `computer_status`、5% `list_directory` flat200 的权重在 c16 与 c64 下压测吞吐与尾延迟。

全部请求均严格校验 HTTP 200、JSON-RPC 无 `error` 及工具 `isError != true`；关键读写与搜索项额外校验返回长度或命中数，出现任何错误时记录首条错误详情以便归因。
