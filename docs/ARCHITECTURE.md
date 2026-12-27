# Architecture (`delete-guard` v4.0.0)

`delete-guard` v4.0.0 采用 **三层纵深防护 + 纯 Rust 单二进制多路分发 + 三套真 AST 引擎 + APFS CoW 三副本部署** 架构，运行在 macOS（arm64）上，确保所有不可逆删除、非空文件清空与破坏性 Git 丢弃操作均被拦截或转为可撤销替代。

## 三层防护模型

| 层级 | 组件 | 作用机制 |
| --- | --- | --- |
| **Layer 0** | `rules/AGENTS.md` | 随插件注入 Agent 的软规则，引导优先使用 `safe-trash` / `safe-restore` 与可撤销 Git 命令 |
| **Layer 1** | `safe-trash` / `safe-restore` v2.1.0（`dg-trash`） | 基于 `renamex_np(..., RENAME_EXCL)` 的原子废纸篓移入与恢复，维护 Schema v1 日志与极简防手抖底线 |
| **Layer 2** | `delete-guard hook`（`dg-hook` + `dg-shell` + `dg-lang-*`） | `PreToolUse` 硬拦截，覆盖 4 种模式：`cmd`（`run_command`）、`write`（`write_file`/`edit_file`）、`send_input` / `send-input`（`manage_task`）、`workflow`（`run_workflow`） |

## Crate 分层

Rust workspace（`edition = "2024"`，`rust-version = "1.97"`，10 个成员 crate）：

| Crate | `unsafe` 策略 | 关键依赖 | 职责 |
| --- | --- | --- | --- |
| `dg-macos-fs` | 唯一允许 | `libc` | `renamex_np(RENAME_EXCL)`、`clonefile(CLONE_NOFOLLOW)`、`arc4random_buf`、`flock`、`O_NOFOLLOW` 暂存、`O_NONBLOCK` 限长读取、单线程信号外壳（64 KiB `sigaltstack` + `SA_ONSTACK` + `alarm` + 原子单次 stdout 输出） |
| `dg-core` | `#![forbid(unsafe_code)]` | `serde`, `serde_json` | 17 种 `RuleCode`、`Decision` 契约、`AnalysisBudget`、`ShellChecker` 与 `TruncationOracle` trait、括号深度 O(n) 预检 |
| `dg-paths` | `#![forbid(unsafe_code)]` | `dg-macos-fs`, `icu_normalizer`, `icu_casemap` | NFC + 全量 casefold、不解引用叶节点的路径规范化、极简防手抖底线（含 `(st_dev, st_ino)` inode 匹配）、双轨状态/日志目录 |
| `dg-trash` | `#![forbid(unsafe_code)]` | `dg-macos-fs`, `dg-paths`, `serde`, `serde_json`, `sha2` | `safe-trash` / `safe-restore` Schema v1 日志、零 `unlink` 的 `--prune-missing`、APFS CoW 原子二进制部署 |
| `dg-lang-py` | `#![forbid(unsafe_code)]` | `dg-core`, `phf`, `rustpython-parser` | `rustpython-parser 0.4.0`（支持 PEP 695/701）、词法作用域 `PyEnv`、`Path` 追踪、字符串变量传播、空 `writelines` 与 `open(..., 'w')` 隐式截断 |
| `dg-lang-js` | `#![forbid(unsafe_code)]` | `dg-core`, `oxc_allocator`, `oxc_ast`, `oxc_parser`, `oxc_span`, `phf` | `oxc_parser =0.158.0`（关闭 `regular_expression`）、TSX 解析失败回退 TS、动态 `import().then()`、`execFileSync` 数组、``Bun.$`...` ``、JS/TS 隐式截断 |
| `dg-lang-misc` | `#![forbid(unsafe_code)]` | `dg-core`, `dg-macos-fs`, `dg-paths`, `phf` | Perl/Ruby/PHP/Swift/Awk/osascript 词法级注释与纯字符串剥离检查；`sqlite3` 逐行 `.shell`/`.system` 扫描；共享系统二进制/构建包装器/受信任脚本豁免判定 |
| `dg-shell` | `#![forbid(unsafe_code)]` | `brush-parser`, `dg-core`, `dg-lang-*`, `dg-macos-fs`, `dg-paths`, `phf` | 引号感知 Zsh 预适配 + `brush-parser 0.5.0` 两阶段 lowering + 安全回退词法器、双格 `FlowState` 数据流、统一 `eval_static_printf`、逐节点包装器剥离、仅调用点展开的 Shell 函数分析、覆盖 8 类规则码（9 个子命令）的 Git 检查器 |
| `dg-hook` | `#![forbid(unsafe_code)]` | `dg-core`, `dg-lang-js`, `dg-lang-py`, `dg-macos-fs`, `dg-paths`, `dg-shell`, `serde_json` | 4 模式 Hook 分发（`send_input` 串联 Shell + Python + JS/TS 三引擎）与独立 `.guard.log.lock` + 1 MiB 轮转审计日志 |
| `dg-cli` | `#![forbid(unsafe_code)]` | `dg-core`, `dg-hook`, `dg-macos-fs`, `dg-paths`, `dg-shell`, `dg-trash`, `serde_json`, `sha2` | `argv[0]` 多路分发、`hook` / `trash` / `restore` / `install` / `doctor` / `version` 子命令、macOS 可执行文件 16 MiB 主线程栈（`build.rs`），以及 5 套纯 Rust 集成测试（`hook_e2e`、`layer1_parity`、`rule_matrix`、`fmea_e2e`、`install_doctor`） |

`oxc_parser` 固定为 `=0.158.0` 以适配本机 `rustc 1.97.1` 并保持低编译成本。

## 关键预算与资源上限

| 常量 | 数值 | 位置 | 用途 |
| --- | --- | --- | --- |
| `MAX_STDIN_BYTES` | `2 MiB` | `dg-cli/src/main.rs` | Hook stdin 读取上限（超出返回 `force_ask`） |
| `alarm(timeout_secs)` | `3 s`（`cmd`）/ `2 s`（其他） | `dg-cli/src/main.rs` | 挂起 stdin 或异常耗时超时兜底 |
| `ALT_STACK_BYTES` | `64 KiB` | `dg-macos-fs/src/lib.rs` | `SIGSEGV`/`SIGBUS`/`SIGALRM` 独立信号栈 |
| 主线程栈 | `16 MiB` | `dg-cli/build.rs` | 仅链接至 macOS `delete-guard` 可执行文件（`-Wl,-stack_size,0x1000000`） |
| `MAX_CMD_BYTES` | `64 KiB` | `dg-core/src/lib.rs` | Shell 命令与脚本文件读取分析上限 |
| `MAX_EDIT_BYTES` | `256 KiB` | `dg-core/src/lib.rs` | `edit_file` 空白化检测的文件读取上限 |
| `MAX_DEPTH` | `6` | `dg-core/src/lib.rs` | Shell/脚本递归嵌套深度上限 |
| `MAX_NODES` | `1,000` | `dg-core/src/lib.rs` | Shell AST 评估节点数预算 |
| `MAX_BRACKET_DEPTH` | `256` | `dg-core/src/lib.rs` | 进入递归解析器前的 O(n) 括号嵌套深度上限 |
| `MAX_PRINTF_ITERS` / `MAX_PRINTF_BYTES` | `1,024` / `64 KiB` | `dg-shell/src/printf_eval.rs` | 静态 `printf` 格式展开迭代与字节上限 |
| `LOG_MAX_BYTES` | `1 MiB` | `dg-hook/src/lib.rs` | `guard.log` 触发原子轮转（-> `guard.log.1`）阈值 |
| `MAX_HASH_BYTES` | `10 MiB` | `dg-trash/src/lib.rs` | `safe-trash` / `safe-restore` 计算与校验 SHA-256 的常规文件上限 |
| `MAX_NAME_BYTES` | `255` | `dg-trash/src/lib.rs` | 废纸篓文件名与碰撞后缀长度上限 |
| `JOURNAL_WARN_LINES` | `5,000` | `dg-trash/src/lib.rs` | `journal.jsonl` 超过该行数时提示执行 `safe-restore --prune-missing` |

## 核心不变量与机制

### 1. 零不可逆删除双门禁
- `clippy.toml` 禁用 `std::fs::remove_{file,dir,dir_all}` 与 `libc::{unlink,unlinkat,rmdir}`，工作区不使用 `tempfile` crate。
- **Gate A**：对全部 9 个库 crate 的 dev `.rlib`（`target/debug/deps/libdg_*.rlib`）执行 `nm -u`，确保 0 个 `_unlink` / `_unlinkat` / `_rmdir` / `_remove` 符号。
- **Gate B**：对 `target/release/delete-guard` 及已安装三副本二进制执行 `nm -u`（由 `scripts/doctor.sh` 自动校验），确保 0 个上述符号。

### 2. Antigravity Fail-Closed 契约
- **单次原子输出**：所有 Hook 退出路径经由 `emit_hook_stdout_once` 向 fd 1 原子写入一次合法 JSON；`allow` 严格省略 `reason`，`deny` 严格匹配 `^\[DG-[A-Z0-9-]+\] .+ \| Safe alternative: .+$`。
- **单线程信号外壳**：`install_hook_signal_shell` 在读取 stdin 前注册 `sigaltstack` + `SA_ONSTACK` + `alarm(3|2)`。
- **内联兜底**：`hooks.json` 在命令后内联 `|| printf '{"decision":"force_ask",...}\n'`，避免二进制缺失或崩溃时触发默认放行。

### 3. Shell 两阶段前端与 `FlowState` 数据流格
- **Stage 1（Zsh 预适配）**：单遍引号/注释感知扫描，不修改 `'...'`、`"..."` 与 `#` 注释内部；将未引号化的 `=(...)` 改写为 `<(...)`（保留数组赋值 `arr=(...)`）、`|&` 改写为 `2>&1 |`。
- **Stage 2（`brush-parser 0.5.0` Lowering）**：通过 `word::parse` 与 `word::parse_heredoc`（仅当 `requires_expansion` 为真，单引号 heredoc 不展开）提取命令替换、进程替换与 ANSI-C `$'...'` 解码。
- **回退词法器**：遇到特殊 Zsh 语法导致 `brush-parser` 报错时，切换到确定性引号感知分段器，确保不因解析失败而静默放行。
- **双格 `FlowState`**：
  - `must_trashed`（Must 分析）：仅在非 `||` 右侧且 `cond_depth == 0` 时由 `safe-trash` / `/usr/bin/trash` 写入，且仅跨 `&&` 传播；遇 `;`、`\n`、`||`、`!`、`|`、后台 `&` 或条件分支汇合立即清空。
  - **写/覆盖目标 KILL + `may_written`（TOCTOU）**：输出/追加/覆盖/读写重定向（`>`、`>|`、`>>`、`<>`、`&>`）、`tee`、`cp`/`gcp`、`mv`/`gmv`、`install`/`ginstall`、`dd of=` 既清除受影响的 `must_trashed`，也记录 `may_written`（动态覆盖目标清空整个 `must_trashed`）。
  - **仅 KILL `must_trashed`**：`ln`、`tar -x`/`--extract`、`unzip`、`touch`、`curl -o`/`--output`、`wget -O` 清除受影响的 `must_trashed` 或当前目录子树，但不写入 `may_written`。
  - 子 shell 隔离：`(...)` 克隆 `cwd`、`env_vars`、`loop_vars`、`funcs` 与 `must_trashed`，仅将文件系统级的 `may_written` / `may_links` 合并回父状态。
  - `CwdState::Unknown`：`cd` 到动态变量或 `-` 后置为 `Unknown`，此时相对路径清空目标一律视为存在数据丢失风险。
  - Shell 函数：`FuncDef` 仅存入 `state.funcs`，不在定义处拦截；仅在调用点展开分析并维护 `call_stack` 防止递归死循环。

### 4. 语言分析器与 `send_input` 三引擎串联
- **Python（`dg-lang-py`）**：词法作用域 `PyEnv` 隔离函数/类/推导式；追踪 `str_vars`、`Path` 构造与拼接及 `empty_iter_vars`；解析失败且启用 `allow_syntax_fallback` 时，对高危删除 token 降级为 `force_ask`。
- **JS/TS（`dg-lang-js`）**：平坦文件级 `JsEnv`，默认预置 `fs`/`fse`/`fsPromises`/`fsExtra`；优先按 TSX 解析，存在诊断时回退 TS；免疫正则、注释、普通字符串与 `{ remove: true, truncate: 80 }` 等对象字面量；支持隐式截断（排除 `"wx"` 独占创建）。
- **其他语言（`dg-lang-misc`）**：对 Perl、Ruby、PHP、Swift、Awk/`gawk`、osascript 进行注释/纯字符串剥离后检查删除 API 与静态子命令（其中 `swift` 检查 `removeItem()`，`awk`/`gawk` 仅处理内联/heredoc/管道）；对 `sqlite3` 逐行扫描 `.shell ` / `.system ` 前缀并委托 `ShellChecker`。
- **`send_input` 模式**：对 `manage_task(Action="send_input")` 的 `Input` 串联执行 Shell、Python 与（首 token 非 `echo`/`printf`/`rg`/`grep` 时）JS/TS 三套引擎，取最严格决策。

### 5. Layer 1 Journal Schema v1 与零 `unlink` 维护
- **Journal Schema v1**（`journal.jsonl`，与历史 Python v3.0.0 归档版双向兼容）：
  - `trash` 事件（17 字段）：`v`、`event`、`tx_id`、`batch_id`、`ts`、`ts_iso`、`orig_path`、`trash_path`、`kind`、`st_dev`、`st_ino`、`size`、`mtime_ns`、`mode`、`sha256`、`link_target`、`cwd`。
  - `restore` 事件（9 字段）：`v`、`event`、`tx_id`、`batch_id`、`ts`、`ts_iso`、`trash_path`、`restored_to`、`backup_path`。
- **零 `unlink` 清理（`--prune-missing`）**：仅移除已从废纸篓手动清空（`purged`）的 `trash` 记录及其对应 `restore` 记录；先将旧 `journal.jsonl.pre-prune.bak` 原子重命名为 `.bak.1`，再用 `clonefile_nofollow` 生成 APFS CoW 备份（非 APFS 上忽略 `ENOTSUP`/`EXDEV`），最后经 `O_CREAT|O_WRONLY|O_TRUNC|O_NOFOLLOW` + `fstat` 常规文件校验打开 `.journal.prune.staging`、`fsync` 后原子 `rename` 替换。
- **APFS CoW 三副本部署（`deploy_binary_atomic`）**：通过 `clonefile_nofollow` -> `chmod 0755`（跨卷/不支持时回退 `O_CREAT|O_EXCL|O_WRONLY` + 复制 + `sync_all` + `fchmod 0755`）-> 原子 `rename` + `fsync_dir` 部署至 `bin/delete-guard`、`~/.local/bin/safe-trash`、`~/.local/bin/safe-restore`，产生 3 个独立 inode，避免 Apple Silicon 代码签名失效与自删死锁。
- **审计日志并发隔离**：`guard.log` 使用独立 `.guard.log.lock` 非阻塞 `flock`，达 `1 MiB` 原子重命名为 `guard.log.1`，不与 Layer 1 `journal.lock` 竞争。
