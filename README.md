# delete-guard

面向 macOS Antigravity 的**可撤销删除防护插件（v3.0.0）**与**原子废纸篓 CLI 工具（`safe-trash` / `safe-restore` v2.1.0）**。

## 核心理念

1. **零目录限制**：不再限制用户目录、配置目录或 dotfiles（如 `~/.gemini/config/**`、`~/.zshenv`、`~/.local/share/**` 等全部开放），仅在 `safe-trash`/`safe-restore` 保留防止误删系统核心目录与废纸篓循环的极简防手抖底线。
2. **结构化硬拦截 + 安全可撤销替代**：针对不可逆文件删除、清空已存在的非空文件、以及本地破坏性 Git 丢弃操作，直接返回 `deny` 与标准格式：
   `[DG-<CODE>] <拦截原因> | Safe alternative: <可直接执行的可撤销命令>`
   让 Agent 自动切换为安全做法，避免反复弹出 `force_ask` 打断开发流程。
3. **原子可撤销（零 `unlink`）**：`safe-trash` 基于 macOS 原生 `renamex_np(..., RENAME_EXCL)` 将文件/目录/软链接原子移入 `~/.Trash`，并维护带 `flock` + `fsync` 的 `journal.jsonl` 事务日志，随时通过 `safe-restore` 精确还原。
4. **零外部运行时依赖**：仅依赖 Python 3.12+ 标准库与 macOS `libc.dylib`。

## 目录结构

```text
delete-guard/
├── plugin.json              # Antigravity 插件元数据 (v3.0.0)
├── hooks.json               # PreToolUse Hook 配置 (run_command / write / send_input / workflow)
├── pyproject.toml           # Python 3.12+ 与 ruff 配置
├── rules/AGENTS.md          # Layer 0：随插件注入 Agent 的软规则
├── bin/
│   ├── run_guard.sh         # fail-closed Hook 包装脚本
│   ├── delete_guard.py      # Hook 入口（4 种模式 + SIGALRM 超时 + 审计日志）
│   ├── shell_parser.py      # POSIX/zsh 词法器、包装器穿透、截断与 Git 规则
│   ├── script_inspector.py  # Python AST 及 JS/Perl/Ruby/PHP/Swift/Awk/osascript/sqlite3 检查
│   └── protected_paths.py   # 极简防手抖路径底线（仅作用于 Layer 1）
├── cli/
│   ├── safe-trash           # 原子移入 macOS ~/.Trash 并记录日志
│   └── safe-restore         # 日志查询、精确还原与清理失效条目
├── scripts/
│   ├── install.sh           # 安全安装/同步脚本（自动备份，零 rm）
│   └── doctor.sh            # 自检、SHA256 漂移检测与 Hook 冒烟测试
├── docs/
│   ├── ARCHITECTURE.md      # 三层架构、控制流安全性与兼容设计
│   └── RULES.md             # 完整 [DG-*] 规则码、豁免边界与替代命令参考
└── tests/
    ├── test_delete_guard.py # Layer 1 & Layer 2 全量单元与性能测试
    └── test_install_doctor.py # 安装、备份、自检与漂移检测测试
```

## 快速开始

### 安装 / 同步到 Antigravity

```sh
# 预览将要执行的安装操作（不写文件）
./scripts/install.sh --dry-run

# 安装到默认位置（~/.gemini/config/plugins/delete-guard 与 ~/.local/bin）
# 若目标已存在，会先自动备份至 ~/.gemini/config-backups/delete-guard-install-<时间戳>
./scripts/install.sh
```

支持自定义目标路径：`--plugin-dir <dir>`、`--bin-dir <dir>`、`--backup-dir <dir>`、`--no-backup`。

### 自检与漂移检测

```sh
# 仅检查当前仓库完整性、JSON/AST 语法与可执行权限
./scripts/doctor.sh --repo-only

# 完整对比已安装插件/CLI 的 SHA256 漂移并执行 Hook 冒烟测试
./scripts/doctor.sh
```

### 运行测试与质量检查

```sh
python3 -B -m unittest discover -s tests -v
ruff check .
shellcheck bin/run_guard.sh scripts/install.sh scripts/doctor.sh
```

### 回滚

每次执行 `./scripts/install.sh`（未加 `--no-backup`）均会在备份目录完整保留旧版副本。回滚时将备份目录中的 `delete-guard/`、`safe-trash`、`safe-restore` 覆回原路径即可。

## 日常使用速查

### 安全删除与还原

```sh
# 移入 macOS 废纸篓（无需 -r/-f，支持文件、目录、软链接及以 - 开头的文件名）
safe-trash -- path/to/file path/to/dir

# 跨卷 (EXDEV) 无法原子 rename 时使用系统废纸篓命令
/usr/bin/trash path/on/other-volume

# 查看与还原
safe-restore --list
safe-restore --last
safe-restore <tx_id | batch_id>
safe-restore <tx_id> --to /tmp
safe-restore <tx_id> --backup-existing
safe-restore --prune-missing --dry-run
```

### 清空非空文件与 Git 可撤销操作

```sh
# 清空非空文件（先移入废纸篓，仅在 && 成功后重建空文件）
safe-trash -- app.log && : > app.log

# 丢弃未提交改动前先 stash 留备份
git stash push -u -m "pre-checkout-$(date +%Y%m%d-%H%M%S)"

# 未合并分支需释放分支名时改为归档重命名
git branch -m feat/old archive/feat/old-$(date +%Y%m%d-%H%M%S)
```

更多细节请参阅：
- [架构说明 (docs/ARCHITECTURE.md)](docs/ARCHITECTURE.md)
- [完整规则与替代命令手册 (docs/RULES.md)](docs/RULES.md)
- [变更日志 (CHANGELOG.md)](CHANGELOG.md)

## 环境变量

| 变量 | 用途 | 默认值 |
| --- | --- | --- |
| `DELETE_GUARD_BIN_DIR` | 覆盖 `safe-trash`/`safe-restore` 加载 `protected_paths.py` 的目录 | `~/.gemini/config/plugins/delete-guard/bin` |
| `SAFE_TRASH_STATE_DIR` | 覆盖 `journal.jsonl`、`journal.lock` 与 `guard.log` 的存放目录 | `~/.local/state/safe-trash` |
| `AG_DELETE_GUARD_PYTHON` | 覆盖 `run_guard.sh` 使用的 Python 3.12+ 解释器路径 | 自动探测 Homebrew Python 3.12 |

## License

[MIT](LICENSE)
