# delete-guard

面向 macOS Antigravity 的 **纯 Rust 单二进制可撤销删除防护插件（v4.0.0）** 与 **原子废纸篓 CLI 工具（`safe-trash` / `safe-restore` v2.1.0，Journal Schema v1）**。

## 核心特性

1. **纯 Rust 单二进制多路分发 + 三套真 AST 引擎**：仓库为 100% 纯 Rust + 极简 POSIX `sh` 脚本（零 Python 依赖）；产出单个 stripped arm64 可执行文件（约 2.8 MiB，预算上限 8 MiB），内置 Shell（`brush-parser 0.5.0`）、Python（`rustpython-parser 0.4.0`）、JS/TS/JSX/TSX（`oxc_parser =0.158.0`）三套真 AST 引擎；支持通过 `argv[0]` 直接以 `safe-trash` / `safe-restore` 运行，或通过子命令 `hook | trash | restore | install | doctor | version` 调用。
2. **零用户目录限制**：不拦截 `~/.gemini/config/**`、`~/.zshenv`、`~/.local/share/**` 等用户目录、配置目录或 dotfiles 的读写与命令引用；仅在 `safe-trash` / `safe-restore` 中保留防止误操作操作系统核心目录、顶层目录、`cwd` 及废纸篓循环的极简防手抖底线。
3. **结构化硬拦截 + 安全可撤销替代**：所有不可逆删除、清空已存在非空文件（含 `write_file`/`edit_file`、Shell 重定向、`open(..., 'w')`/`Path.write_text('')`、以及 `fs.writeFileSync(p, '')`/`fs.openSync(p, 'w')`）和本地破坏性 Git 丢弃操作，统一返回：
   `[DG-<CODE>] <拦截原因> | Safe alternative: <可直接执行的可撤销命令>`
4. **原子可撤销与零 `unlink` 双门禁**：基于 macOS `renamex_np(..., RENAME_EXCL)` 原子移入 `~/.Trash`，维护 `flock` + `fsync` 的 `journal.jsonl` Schema v1 日志（与历史 Python v3.0.0 归档版双向兼容）；`clippy.toml` 禁用 `std::fs::remove_*` 与 `libc::{unlink,unlinkat,rmdir}`，并通过 Gate A（9 个库 crate 的 `.rlib`）与 Gate B（release 与已安装三副本二进制）`nm -u` 审计确保 0 个 `_unlink` / `_unlinkat` / `_rmdir` / `_remove` 符号。
5. **Fail-Closed 与 APFS CoW 三副本部署**：Hook 退出路径统一经由 `emit_hook_stdout_once` 原子输出一次合法 JSON（异常/超时/崩溃时输出 `force_ask`），`hooks.json` 内联零额外 fork 的兜底逻辑；`install` 部署 3 个独立 inode 的 APFS CoW 可执行文件（`bin/delete-guard`、`~/.local/bin/safe-trash`、`~/.local/bin/safe-restore`）并写入 `MANIFEST.sha256`，支持插件目录自身移入废纸篓后由独立 `safe-restore` 恢复；`scripts/doctor.sh` 与全套测试均零 Python 依赖。

## 目录结构

```text
delete-guard/
├── Cargo.toml / Cargo.lock   # Rust workspace（edition 2024，rust-version 1.97）
├── clippy.toml               # 禁用 std::fs::remove_* 与 libc::{unlink,unlinkat,rmdir}
├── LICENSE                   # MIT License
├── plugin.json               # Antigravity 插件元数据（v4.0.0）
├── hooks.json                # PreToolUse Hook 配置（4 类 matcher + 内联 fallback）
├── rules/AGENTS.md           # Layer 0：随插件注入 Agent 的软规则（英文）
├── crates/
│   ├── dg-macos-fs/          # 唯一允许 unsafe：renamex_np / clonefile / flock / 信号外壳
│   ├── dg-core/              # 17 种 RuleCode、Decision 契约、分析预算与 trait
│   ├── dg-paths/             # ICU NFC+casefold、不解引用叶节点规范化、极简防手抖底线
│   ├── dg-trash/             # safe-trash / safe-restore Schema v1 与 APFS CoW 部署
│   ├── dg-lang-py/           # rustpython-parser 真 AST + 词法作用域隐式截断
│   ├── dg-lang-js/           # oxc_parser 真 AST + JS/TS 隐式截断
│   ├── dg-lang-misc/         # Perl/Ruby/PHP/Swift/Awk/osascript/sqlite3 检查与豁免判定
│   ├── dg-shell/             # Zsh 预适配 + brush-parser + FlowState + Git + 包装器穿透
│   ├── dg-hook/              # cmd / write / send_input / workflow 四模式与轮转审计日志
│   └── dg-cli/               # argv[0] 多路分发、子命令、16 MiB 主线程栈与集成测试
│       └── tests/
│           ├── hook_e2e.rs       # 4 模式 Hook、栈溢出防护、双次安装与自删恢复（2 用例）
│           ├── layer1_parity.rs  # 多路分发、并发冲突、防线、Schema v1 黄金兼容与恢复模式（4 用例）
│           ├── rule_matrix.rs    # 全量 345 项规则矩阵与 protojson 契约测试（6 组用例）
│           ├── fmea_e2e.rs       # 9 项故障模式端到端测试（F1–F4、F6–F10；8 用例）
│           └── install_doctor.rs # install.sh / doctor.sh 零删除、dry-run、CoW/备份/漂移检测（4 用例）
├── scripts/
│   ├── install.sh            # 按需构建 release 并调用 delete-guard install（自动备份，零 rm）
│   └── doctor.sh             # 零 Python 依赖：Gate B 审计 + MANIFEST 校验 + 冒烟测试
└── docs/
    ├── ARCHITECTURE.md       # 三层架构、Crate 分层、预算阈值、数据流格与故障防护
    └── RULES.md              # 完整 17 个 [DG-*] 规则码、兜底阈值与防手抖底线手册
```

## CLI 速查

### `delete-guard` 子命令

```text
delete-guard hook <cmd | write | send_input | send-input | workflow>
delete-guard trash [args...]
delete-guard restore [args...]
delete-guard install [--repo-dir <d>] [--plugin-dir <d>] [--bin-dir <d>] [--backup-dir <d>] [--dry-run] [--no-backup]
delete-guard doctor [--plugin-dir <d>] [--bin-dir <d>]
delete-guard version | --version | -V
```

### `safe-trash`（v2.1.0）

```text
safe-trash [--json] [--] <path> [path...]
safe-trash -h | --help | --version
```

- 不接受 `-r`/`-f` 等删除参数（在 `--` 之前出现任何未知 `-*` 参数返回退出码 `64`）。
- 退出码：`0` 成功；`1` 路径/防手抖/重叠批处理/跨卷（`EXDEV`）/日志写入失败；`2` 废纸篓或状态目录不可用；`64` 参数错误。

### `safe-restore`（v2.1.0）

```text
safe-restore --list [--all] [--limit N] [--json]
safe-restore <tx_id | batch_id> [options]
safe-restore --last [options]
safe-restore --last-file [options]
safe-restore --path <orig_path> [options]
safe-restore --prune-missing [--dry-run] [--json]
safe-restore -h | --help | --version

Options:
  --to <dir> | --to=<dir>  恢复到指定目录（允许 /tmp，拒绝 ~/.Trash、/etc 等受保护子树）
  --backup-existing        目标已存在时先备份原文件再恢复
  --ignore-checksum        跳过 <= 10 MiB 常规文件的 SHA-256 校验
  --dry-run                仅预览操作，不修改文件系统或日志
  --json                   输出 JSON 格式结果
```

- 退出码：`0` 成功；`1` 目标不存在、已恢复、校验失败、防手抖拒绝、覆盖冲突或移动/清理失败；`2` 状态目录/锁/日志不可用；`64` 参数错误。

## 快速开始

### 安装 / 同步到 Antigravity

```sh
# 预览安装操作（不写入任何文件）
./scripts/install.sh --dry-run

# 若未构建则自动执行 cargo build --release --locked，再原子安装到：
#   ~/.gemini/config/plugins/delete-guard（仅 5 个纯 Rust 文件：plugin.json、hooks.json、rules/AGENTS.md、bin/delete-guard、MANIFEST.sha256）
#   与 ~/.local/bin/{safe-trash,safe-restore}
# 目标已存在时自动备份至 ~/.gemini/config-backups/delete-guard-install-<时间戳>
./scripts/install.sh
```

更新 `hooks.json` / `plugin.json` / `rules/AGENTS.md` 后，请重新加载或新开 Antigravity 会话以确保生效。

### 自检与漂移检测

```sh
# 仅校验仓库元数据、JSON 语法、release 二进制体积、Gate B 零删除符号与冒烟测试
./scripts/doctor.sh --repo-only

# 校验已安装三副本二进制 Gate B、MANIFEST.sha256、版本、实时 Hook 冒烟与 ~/.Trash 可写性
./scripts/doctor.sh
```

注意：`scripts/doctor.sh` 自动化执行的是 Gate B 检查；Gate A（库 crate `.rlib`）请按下方验证命令单独执行。

### 开发与完整验证

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo build --release --locked
# 全部 54 个 Rust 单元与集成测试（24 suites，含 345 项端到端规则矩阵用例）
cargo test --workspace

# Gate A（9 个库 crate dev .rlib）与 Gate B（release 可执行文件）零删除符号审计
nm -u target/debug/deps/libdg_*.rlib 2>/dev/null | grep -E '_(unlink|unlinkat|rmdir|remove)$' || echo "Gate A clean"
nm -u target/release/delete-guard | grep -E '_(unlink|unlinkat|rmdir|remove)$' || echo "Gate B clean"

./scripts/doctor.sh --repo-only
shellcheck scripts/install.sh scripts/doctor.sh
shfmt -d -i 2 scripts/install.sh scripts/doctor.sh
```

### 回滚至历史 Python v3.0.0

```sh
# 历史 Python v3.0.0 基线保留在 Git 标签 v3.0.0 (commit 58b8394)
# 以及本机安装前备份目录：~/.gemini/config-backups/delete-guard-v3.0.0-baseline/
cp -Rp ~/.gemini/config-backups/delete-guard-v3.0.0-baseline/delete-guard ~/.gemini/config/plugins/delete-guard
cp -p  ~/.gemini/config-backups/delete-guard-v3.0.0-baseline/safe-trash ~/.local/bin/safe-trash
cp -p  ~/.gemini/config-backups/delete-guard-v3.0.0-baseline/safe-restore ~/.local/bin/safe-restore
```

## 环境变量

| 变量 | 优先级 / 用途 | 默认值 |
| --- | --- | --- |
| `SAFE_TRASH_STATE_DIR` | 覆盖 `journal.jsonl` / `journal.lock` 目录（未设 `DELETE_GUARD_LOG_DIR` 时也用于 `guard.log`） | `~/.local/state/safe-trash` |
| `DELETE_GUARD_LOG_DIR` | 独立覆盖 Hook 审计日志 `guard.log` / `.guard.log.lock` 目录（优先于 `SAFE_TRASH_STATE_DIR` 与 `PLUGIN_DATA`） | 回退至 `SAFE_TRASH_STATE_DIR` / `PLUGIN_DATA` / `~/.local/state/safe-trash` |
| `PLUGIN_DATA` | 当上述两变量均未设置时，作为 `guard.log` 目录候选 | `~/.local/state/safe-trash` |
| `DELETE_GUARD_BIN` | 可选，覆盖 `scripts/install.sh` 使用的 `delete-guard` 可执行文件路径（主要用于测试） | `target/release/delete-guard` |
| `HOME` | 解析 `~`、`~/.Trash` 与默认状态目录 | `/`（环境变量为空时回退） |

## 延伸阅读

- [架构说明 (docs/ARCHITECTURE.md)](docs/ARCHITECTURE.md)
- [完整规则与替代命令手册 (docs/RULES.md)](docs/RULES.md)
- [变更日志 (CHANGELOG.md)](CHANGELOG.md)

## License

[MIT](LICENSE)
