# Changelog

## v4.0.0 / CLI v2.1.0 (2026-12-27)

### 纯 Rust 单二进制与真 AST 引擎重构
- **彻底纯 Rust 化**：移除全部遗留 Python v3.0.0 源码、测试脚本与配置文件（`bin/`、`cli/`、`tests/`、`pyproject.toml`）；将全部测试迁移至 `crates/dg-cli/tests/`（`hook_e2e.rs`、`layer1_parity.rs`、`rule_matrix.rs`、`fmea_e2e.rs`、`install_doctor.rs`），仓库仅保留 Rust workspace、Antigravity 元数据、文档与极简 POSIX `sh` 安装/自检脚本。
- **单二进制多路分发**：以 Rust workspace（9 个库 crate + `dg-cli`，`edition = "2024"`、`rust-version = "1.97"`）重构，生成单个 stripped arm64 可执行文件 `delete-guard`（约 2.8 MiB，远低于 8 MiB 预算），通过 `argv[0]` 支持 `safe-trash` / `safe-restore`，并提供 `hook | trash | restore | install | doctor | version` 子命令。
- **三套真 AST 引擎与语言检查器**：
  - Shell：`brush-parser 0.5.0` 两阶段 lowering + 引号/注释感知的 Zsh 预适配（`=(...)`、`|&`）+ 确定性回退词法器 + 双格 `FlowState` 数据流（输出重定向/`tee`/`cp`/`mv`/`install`/`dd of=` 执行 KILL + `may_written` TOCTOU，`ln`/`tar -x`/`unzip`/`touch`/`curl -o`/`wget -O` 仅执行 KILL，`!`/`|`/`||`/`;`/子 shell 与 `CwdState::Unknown`）+ 统一 `eval_static_printf` + 覆盖 8 类规则码（9 个子命令）的 Git 检查器。
  - Python：`rustpython-parser 0.4.0`（支持 PEP 695/701），词法作用域 `PyEnv`、`Path` 追踪、字符串变量传播、空 `writelines`、`open(..., 'w')` 隐式截断及 `os`/`subprocess`/`asyncio`/`pty` 静态 Shell 委托。
  - JS/TS/JSX/TSX：`oxc_parser =0.158.0`（关闭 `regular_expression`），TSX/TS 回退，消除正则、注释、对象字面量（如 `{ remove: true, truncate: 80 }`）与 `str.truncate(80)` 误报；拦截 `execFileSync("rm", ["-rf", "a"])`、``Bun.$`rm -rf a` ``、动态 `import("node:fs").then(f => ...)`、`deno eval` 及 JS/TS 隐式截断（`fs.writeFileSync`/`fs.writeFile`/`Buffer.alloc(0)`/`Buffer.from("")`/`fs.openSync(p, "w")`，排除 `"wx"`）。
  - 其他语言（`dg-lang-misc`）：接入 Perl、Ruby、PHP、Swift（`removeItem()`）、Awk/`gawk`（内联/heredoc/管道）、osascript、sqlite3（逐行 `.shell`/`.system`），补齐 `dg-shell` 中 `swift`/`gawk` 命令与 `.swift`/`.scpt`/`.applescript`/`.jsx`/`.tsx` 脚本后缀分发。
- **关键行为约定**：
  1. 固定 `oxc_parser = "=0.158.0"` 适配本机 `rustc 1.97.1`。
  2. JS/TS 隐式截断与 Python 对齐并保持零误报。
  3. 未调用的 Shell 函数定义（如 `f() { rm -f a; }; echo ok`）仅在调用点展开分析并带循环递归保护。
- **Fail-Closed 与零不可逆删除双门禁**：
  - `dg-macos-fs` 为唯一允许 `unsafe` 的 crate（其余全部 `#![forbid(unsafe_code)]`，含全部 5 个集成测试），内置单线程信号外壳（64 KiB `sigaltstack` + `SA_ONSTACK` + `alarm(3|2)` + 原子单次 stdout 输出）及 macOS 可执行文件 16 MiB 主线程栈。
  - `hooks.json` 使用零额外 fork 的内联 `|| printf '{"decision":"force_ask",...}\n'` 兜底。
  - Gate A（全部 9 个库 crate 的 dev `.rlib`）与 Gate B（release 与已安装三副本二进制 `nm -u`）均为 0 个 `_unlink`/`_unlinkat`/`_rmdir`/`_remove` 符号。
- **APFS CoW 三副本原子安装与零 Python 自检**：`install` 部署 3 个独立 inode 的 APFS CoW 可执行文件（`bin/delete-guard`、`safe-trash`、`safe-restore`）并生成 `MANIFEST.sha256`；支持插件目录自身移入废纸篓后由独立 `safe-restore` 恢复；`scripts/install.sh` 支持可选 `DELETE_GUARD_BIN` 覆盖；`scripts/doctor.sh` 零 Python 依赖；`delete-guard doctor` 移除未实现的空 `--repo-only` 选项。
- **代码与文档清理**：为全部 10 个 crate 补齐 `Cargo.toml` `description` 元数据并修正 `gcp`/`gmv` 拦截文案中的命令名展示；移除未使用的 `ir.rs` 变体/字段（含 `IrWordPart`、`IrWord.parts`、`IrWord.has_unquoted_glob`）、`WrapperOutcome::Unwrapped.rewrote_to_python`、`parse_copy_install_args` 空返回值、`SIGNAL_FALLBACK_JSON`、重复 `is_open_sync_write_call` 调用、不可达 `parse_to_ir` `Err` 分支及测试中的硬编码用户路径；完善全部文档与边界说明。
- **Schema v1 黄金兼容与纯 Rust 验证套**：完整兼容历史 Python v3.0.0 的 `journal.jsonl` Schema v1 格式（17 字段 `trash` / 9 字段 `restore`）；纯 Rust `crates/dg-cli/tests/` 覆盖全量 345 项规则矩阵与 protojson 契约、9 项 FMEA 端到端场景（F1–F4、F6–F10）、并发/防线/黄金兼容/恢复模式及 4 项安装/自检脚本测试。

### 回滚说明
- 历史 Python v3.0.0 基线保留在 Git 标签 `v3.0.0`（commit `58b8394`）以及安装前备份目录 `~/.gemini/config-backups/delete-guard-v3.0.0-baseline/`。

## v3.0.0 / CLI v2.1.0 (2026-12-27)

### 独立仓库化与工程完善
- 将插件代码、CLI 工具、规则文档、测试套整合为独立可移植项目仓库，移除测试与源码中的硬编码用户路径。
- 新增 `DELETE_GUARD_BIN_DIR` 环境变量支持，便于在仓库内隔离测试与多环境部署。
- 新增 `scripts/install.sh`（自动备份、零 `rm`）与 `scripts/doctor.sh`（完整性、语法、SHA256 漂移检测与 Hook 冒烟测试）。
- 新增 `pyproject.toml`、`docs/ARCHITECTURE.md`、`docs/RULES.md`、`tests/test_install_doctor.py`、`LICENSE`。
- 补充 `printf '%.0s' 'ignored' > f` 与 `printf '%.0b' 'ignored' > f` 零字节清空拦截。

### 重大变更（相对于 v2.0.0）
- **移除全部目录/文件自保护**：不再拦截对 `~/.gemini/config/**`、`~/.local/share/**`、`~/.zshenv` 等路径的读写与命令引用；`protected_paths.py` 仅保留极简防手抖底线作用于 `safe-trash`/`safe-restore`。
- **移除非删除类反越狱 `force_ask`**：放行动态 `subprocess.run(var)`、`getattr`、`eval`、`node -r dotenv/config`、`node --import tsx`、`python -m pip`、未解析变量命令名、裸 REPL、`git -c` 覆盖及 >64KB 的常规工作区脚本。
- **结构化 `deny` + 安全替代建议**：所有本地不可逆删除、非空文件清空及本地破坏性 Git 丢弃统一返回 `[DG-<CODE>] <reason> | Safe alternative: <cmd>`。
- **控制流安全的 `trashed_targets`**：仅在非 `||` 且非条件分支中记录，仅跨 `&&` 传播，放行 `safe-trash -- f && : > f` 同时拦截 `safe-trash -- f; : > f` 与 `true || safe-trash -- f && : > f`。
- **Git 规则增强**：新增 `-C` 目录解析、`checkout` 全部覆盖形态、`restore` 短参数簇、`switch` 短参数截断（修复 `-bfeat/test` / `-cfeat/x` 误报）、`push +refspec` / `--delete` 提示。
- **CLI v2.1.0**：`safe-restore --to` 改用 `check_restore_dir_protected()` 允许还原到 `/tmp`（仍拒绝 `~/.Trash` 与 `/etc`）；同步 `ImportError` fallback 至极简底线，支持对 `protected_paths.py` 本身的安全移入与还原。

## v2.0.0 / CLI v2.0.0 (2026-12-25)
- 初版 `PreToolUse` 全工具拦截（`run_command`、`write_file`/`edit_file`、`manage_task`、`run_workflow`）与 `renamex_np(RENAME_EXCL)` + `journal.jsonl` v1 安全删除/还原工具。
