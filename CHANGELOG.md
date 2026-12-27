# Changelog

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
