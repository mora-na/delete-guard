# Architecture

`delete-guard` 采用三层协同架构，在保障**零误删、100% 可撤销**的同时，最大限度消除与删除无关的授权打断。

## 三层架构

| 层级 | 文件 | 职责 |
| --- | --- | --- |
| **Layer 0：软规则** | `rules/AGENTS.md` | 随插件注入 Agent 上下文，约定优先使用 `safe-trash`、先备份再清空、可撤销 Git 操作。 |
| **Layer 1：原子可撤销 CLI** | `cli/safe-trash`、`cli/safe-restore`、`bin/protected_paths.py` | 零 `unlink` 实现原子移入 `~/.Trash` 与精确事务还原；维护极简防手抖路径底线。 |
| **Layer 2：硬拦截 Hook** | `hooks.json`、`bin/run_guard.sh`、`bin/delete_guard.py`、`bin/shell_parser.py`、`bin/script_inspector.py` | 通过 Antigravity `PreToolUse` 在 4 类工具上执行静态检查，对不可逆破坏返回结构化 `deny` 及安全替代命令。 |

## Layer 1：原子移动与事务日志

- **无覆盖原子移动**：直接调用 macOS `libc.dylib` 的 `renamex_np(src, dst, RENAME_EXCL)`；废纸篓存在同名项时自动追加 UTF-8 安全的 `.YYYYMMDD-HHMMSS.<tx_id>[.<attempt>]` 后缀（最多 16 次），避免任何文件覆盖。
- **跨卷兜底**：目标与 `~/.Trash` 不在同一设备（`st_dev` 不同）时拒绝并提示改用系统原生 `/usr/bin/trash`。
- **`journal.jsonl` Schema v1**：
  - 使用 `journal.lock` + `fcntl.flock(LOCK_EX)` 与 `os.fsync` 追加写入。
  - 若日志写入失败，立即执行反向 `_rename_excl(dst, src)` 回滚。
  - 还原前校验 `kind`、`st_dev`/`st_ino` 与文件 `sha256`（≤10MB，可用 `--ignore-checksum` 覆盖）。
- **极简防手抖底线（`protected_paths.py`）**：
  - 仅约束 Layer 1（不再用于 Layer 2 读写/命令拦截）：
    - 禁止删除/覆盖本身及祖先：`/`、`/Users`、`~`、`/private`、`/tmp`、`/private/tmp`、`/var`、`/private/var`、`/var/tmp`、`/private/var/tmp`、`/Applications`、`/Volumes` 及运行时 `cwd`。
    - 禁止删除/恢复写入的整棵子树：`/System`、`/usr`、`/bin`、`/sbin`、`/Library`、`/etc`、`/private/etc`、`/dev`、`~/.Trash`、`~/.local/state/safe-trash`（及 `SAFE_TRASH_STATE_DIR`）。
  - `safe-restore --to` 预检调用 `check_restore_dir_protected()`，仅检查 `subtrees`（允许 `--to /tmp`，拒绝 `--to ~/.Trash` 与 `--to /etc`）；最终目标 `dst` 仍执行完整底线校验。
  - `cli/safe-trash` 与 `cli/safe-restore` 的 `ImportError` fallback 与 `protected_paths.py` 保持一致，确保即使把 `protected_paths.py` 本身移入废纸篓也能正常还原。

## Layer 2：Hook 检查引擎

### 1. 工具挂载与 Fail-Closed
`hooks.json` 挂载 4 个 `PreToolUse` matcher：
- `run_command` → `cmd` 模式（3 秒 `SIGALRM` 超时）
- `write_file|edit_file` → `write` 模式（2 秒超时）
- `manage_task` → `send_input` 模式（2 秒超时，仅检查 `Action=send_input`）
- `run_workflow` → `workflow` 模式（2 秒超时）

任何解释器缺失、JSON 解析错误、超时或未捕获异常均通过 `run_guard.sh` / `delete_guard.py` 以 `exit 0` 输出 `{"decision":"force_ask",...}`，保持 fail-closed。

### 2. Shell 解析与包装器穿透（`shell_parser.py`）
- 单遍 POSIX/zsh 词法分析，支持引号、ANSI-C `$'...'` 解码、`$()`/反引号/进程替换递归、heredoc 与 here-string、`for`/`case`/`if` 控制流追踪。
- 自动剥离透明包装器：`rtk [bypass|proxy]`、`env`、`sudo`/`doas`、`command`、`exec`、`builtin`/`noglob`/`nocorrect`/`time`/`nohup`/`nice`/`caffeinate`/`arch`/`timeout`/`stdbuf`/`repeat`、`npx`/`pnpx`/`bunx`、`pnpm|npm|yarn exec/dlx`、`uv run`/`uvx`、`pipx`/`poetry`/`conda run`。
- 跟踪同命令内写入目标（`written_targets`），拦截先写临时脚本后执行（TOCTOU）的删除载荷。

### 3. `trashed_targets` 控制流安全性
- 仅在非 `||`（`_or_tainted == False`）且不在 `if`/`case` 条件分支中执行的 `safe-trash` 或 `/usr/bin/trash` 目标会被记入 `trashed_targets`。
- 仅跨 `&&` 传播，遇到 `;`、`\n`、`||`、`|`、`(`、`)` 立即清空。
- 因此 `safe-trash -- f && : > f` 放行，而 `safe-trash -- f; : > f` 与 `true || safe-trash -- f && : > f` 仍被拦截。

### 4. 多语言静态检查（`script_inspector.py`）
- **Python**：使用标准库 `ast.parse`（不误报字符串字面量），精确识别显式删除/截断 API、导入别名、`sys.modules` 访问、`ctypes` 删除及静态 `subprocess`/`os.system` 删除命令。
- **JS/TS**：跳过注释与简单字符串字面量，识别 `fs`/`fse`/`fsPromises`/`Deno` 删除与截断 API（裸 `.truncate(` 仅限 `fs` 别名，避免误伤 `str.truncate(80)`）、解构/计算属性调用及静态 `child_process`/`Bun` 删除命令。
- **其他语言**：支持 Perl、Ruby、PHP、Swift、awk、osascript、sqlite3 的显式删除/截断 API 及静态 Shell 删除命令。
- **大脚本豁免**：非临时且非 TOCTOU 的常规工作区脚本若超过 64KB 直接放行（仍保留 FIFO/设备文件 fail-closed）。

### 5. `rtk` 兼容性
`rtk` 插件会在 `PreToolUse` 中将命令改写为 `rtk <cmd>`；`shell_parser.py` 在分析首位透明剥离 `rtk` / `rtk bypass` / `rtk proxy`，确保改写前后拦截语义一致。
