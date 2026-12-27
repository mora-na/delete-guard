# Rules Reference (`delete-guard` v4.0.0)

所有 `deny` 决策的 `reason` 均严格符合以下格式契约：

```regex
^\[DG-[A-Z0-9-]+\] .+ \| Safe alternative: .+$
```

所有 `allow` 决策严格省略 `reason` 字段；`force_ask` 请求人工确认。

## 完整规则矩阵（17 个规则码）

| 规则码 | 拦截对象 | 决策 | 主要豁免 / 边界 | 建议的安全替代做法 |
| --- | --- | --- | --- | --- |
| `DG-DEL-CMD` | `rm`、`rmdir`、`unlink`、`shred`、`srm`、`grm`/`grmdir`/`gunlink`/`gshred`、`rimraf`、`del-cli`、`wipe`、`zf_rm`、`zf_rmdir`、`zmodload zsh/files`、`busybox`/`toybox`/`coreutils` 删除子命令、`shx rm/rmdir/unlink`、`mv`/`gmv ... /dev/null`、`npx`/`pnpx`/`bunx -p rimraf\|del-cli\|trash-empty`（穿透 `rtk`、`env -S/-P/-u/-C`、`sudo`/`doas`、`npx`/`pnpm`/`npm`/`yarn`/`uv run`/`uvx`/`pipx`/`poetry`/`conda run`、`repeat`、软链接、ANSI-C、已知变量、`eval`/`sh -c`/`trap`/`alias`/`xargs`/`gxargs`/`zargs`/`find -exec`/`-execdir`/`-ok`/`-okdir`/`fd -x`/`-X`/`--exec`/`--exec=`/`--exec-batch`/`--exec-batch=`/`parallel`；注：`env -S` 将原始字符串直接作为嵌套 Shell 分析，`xargs`/`gxargs` 将尾部参数加引号拼接后分析） | `deny` | `safe-trash`、`/usr/bin/trash`、`command -v`/`-V`、只读字符串（`rg "rm -rf"`）、单引号 heredoc、未调用的 Shell 函数定义（仅在调用点展开分析） | `safe-trash -- <path>...`（EXDEV 用 `/usr/bin/trash <path>`；还原用 `safe-restore --last`） |
| `DG-DEL-SYS` | 直接调用 `trash-empty`、`empty-trash`、`tmutil delete`、`diskutil eraseDisk/eraseVolume/apfs deleteVolume/deleteContainer`（含 ANSI-C 混淆） | `deny` | 无（注：`npx`/`pnpx`/`bunx -p trash-empty` 当前归类为 `DG-DEL-CMD`） | 由用户手动执行 |
| `DG-DEL-FLAG` | `find`/`gfind -delete`、`rsync --delete*/--del/--remove-source-files`、`tar --remove-files`、`zip -m/--move`、`python* -m venv --clear` | `deny` | 常规 `find`/`rsync`/`tar`/`zip`/`venv` | `find ... -print0 \| xargs -0 safe-trash --`；`rsync --backup --backup-dir=<bak_dir>`；归档后再 `safe-trash`；`safe-trash -- <venv> && python3 -m venv <venv>` |
| `DG-TRUNC-CMD` | `truncate`、`: > f`、`true > f`、裸 `> f`、`cat /dev/null > f`、`printf` 静态求值结果为空或纯空白（如 `''`、`'\n'`、`'%.0s'`、`'%.0b'`）、`echo` 仅含 `-n`/`-e`/`-E` 与空白参数（如 `echo ''`、`echo '   '`）、`tee f < /dev/null`（无 `-a`/`--append`）、`cp`/`gcp /dev/null f`（检查首个非选项位置参数是否为 `/dev/null`，不支持 `-t`）、`install`/`ginstall /dev/null f`（支持 `-t`/`--target-directory`）、`dd of=f` | `deny` | `/dev/null`、目标不存在（`ENOENT`/`ENOTDIR`）或已为 0 字节常规文件、`tee -a`、`safe-trash -- f && : > f`（后续写、`;`、`\n`、`\|\|`、`!`、`\|`、`&` 会清空 `must_trashed`） | `safe-trash -- <file> && : > <file>` |
| `DG-TRUNC-WRITE` | `write_file`（未设 `Append=true` 且 `Overwrite` 非 `false` 时默认覆盖）将已存在非空常规文件写空或纯空白；`edit_file`（目标为 `<= 256 KiB` UTF-8 常规文件）替换后为空或纯空白 | `deny` | 新建空文件、原文件为空/纯空白、`Overwrite=false`、`Append=true`；不限制目录 | 先 `safe-trash -- <path>`，再重建空文件或保留内容 |
| `DG-GIT-CLEAN` | `git clean`（无 `-n`/`--dry-run`） | `deny` | `git clean -n`/`--dry-run`/`-h`/`--help` | `git clean -n && git stash push -u -m "pre-clean-..."` 或 `safe-trash -- <untracked>` |
| `DG-GIT-RM` | `git rm`（无 `--cached`） | `deny` | `git rm --cached`、`git rm -h` | `safe-trash -- <path> && git rm --cached <path>` |
| `DG-GIT-RESET` | `git reset --hard`、`git reset --merge` | `deny` | `git reset --soft`/`--mixed`/默认 | `git branch backup/pre-reset-... && git reset --soft <ref> && git stash push -u -m "pre-reset"` |
| `DG-GIT-CHECKOUT` | `git checkout -f`/`--force`/`--`/`.`/`-B`/`--ours`/`--theirs`、`<ref> <path>`、单个已存在文件 `<path>`（按 `-C` 解析）；`git switch -f`/`--force`/`--discard-changes` | `deny` | `git checkout <branch>`、`-b <new>`、`-bfeat/x`、`--orphan`、`git switch -cfeat/x` | `git stash push -u -m "pre-checkout-..." [-- <path>]` |
| `DG-GIT-RESTORE` | `git restore` 作用于工作区（支持短参数簇 `-W`/`-S`/`-s`；无 `--staged`/`-S` 且带路径或 `--` 时默认影响工作区） | `deny` | `git restore --staged`、`git restore -S -s HEAD f` | `git stash push -u -m "pre-restore-..." -- <path>` |
| `DG-GIT-STASH` | `git stash drop`、`git stash clear` | `deny` | `push`/`save`/`list`/`show`/`apply`/`pop`/`branch` | `git stash branch backup/stash-... stash@{N}` 或导出补丁 |
| `DG-GIT-BRANCH` | `git branch -D`/`-d -f`/`--delete --force` | `deny` | `git branch -d` | `git branch -d <branch>` 或 `git branch -m <branch> archive/<branch>-...` |
| `DG-GIT-PUSH-FORCE` | `git push -f`/`--force`/`--force-with-lease*`/`--force-if-includes`/`--delete`/`-d`、短参数簇含 `f`/`d`、`+refspec`/`:branch` | `force_ask` | 普通 `git push` | 优先 `git revert <commit> && git push`，或先建备份分支并由用户确认 |
| `DG-PY-DEL` | `rustpython-parser` AST：显式 `os`/`posix`/`nt.{remove,unlink,rmdir,removedirs,truncate,ftruncate}`、`shutil.rmtree`、任意对象上的 `.unlink`/`.rmdir` 属性或调用、`ctypes` 删除/系统调用、`sys.modules` 间接获取；静态 Shell 委托（`os.{system,popen,exec*,spawn*,posix_spawn*}`、`subprocess.{run,call,check_call,check_output,Popen,getoutput,getstatusoutput}`、`asyncio.{create_subprocess_shell,create_subprocess_exec}`、`pty.spawn`）；隐式截断（`open`/`builtins.open`/`io.open`/`Path.open` 的 `'w'` 模式：裸调用、`.close()`、空 `with`、空白 `.write()`、空 `writelines()`、句柄 `.truncate()`、`Path.write_text(<blank>)`/`write_bytes(b"")`） | `deny`（语法错误兜底时 `force_ask`） | 动态 `subprocess.run(var)`、非空白写入（`json.dump`/`print(..., file=f)`）、跨函数作用域隔离、目标不存在或 0 字节、非内联脚本的动态 `open` 路径（注：`.truncate()` 当前对动态目标亦触发；`.write()` 仅识别字面量空白，解析失败且允许 fallback 时返回 `force_ask`） | `subprocess.run(["safe-trash", "--", path], check=True)` |
| `DG-JS-DEL` | `oxc_parser` AST：显式 `fs`/`fse`/`fsPromises`/`Deno` 删除与截断 API、`rimraf` 包、解构/别名/`Reflect.apply`/计算属性 `fs[expr]()`/动态 `import().then()`、`child_process`（含 `execFileSync("rm", ["-rf", "a"])` 数组参数）、`Bun.spawn`/`Bun.spawnSync`/静态 ``Bun.$`...` ``、`deno eval`；隐式截断（`fs.writeFileSync`/`fs.writeFile`/`fs.promises.writeFile` 写入空白字符串、`Buffer.alloc(0)` 或 `Buffer.from("")`；`fs.openSync(p, flags)` 中 `flags` 含 `'w'` 且不含 `'x'` 的裸调用/立即关闭/未写入且未逃逸句柄） | `deny` | 正则、注释、普通字符串、`{ remove: true, truncate: 80 }`、`str.truncate(80)`、`'wx'` 独占打开、非空写入、动态 `child_process`、带插值 ``Bun.$`...${x}` ``、逃逸/返回的 `fd`、目标不存在或 0 字节 | `execFileSync("safe-trash", ["--", path])` |
| `DG-LANG-DEL` | Perl（含 `-e`/`-E`/紧贴 `-ne'...'`、`.pl`）、Ruby（含 `.rb`）、PHP（含 `.php`）、Swift（含 `-e`、`.swift`，仅检查 `removeItem()` 不扫描子进程执行）、Awk/`gawk`（仅检查内联/heredoc/管道，不做 `.awk` 脚本文件分发）、osascript（含 `.scpt`/`.applescript`）、sqlite3（逐行 `.shell `/`.system `）的删除/截断 API 与静态 Shell 子命令 | `deny` | 注释与纯字符串（`sqlite3` 不做注释/字符串剥离）、`ShellChecker` 返回 `allow` 的外部命令 | 改为调用 `safe-trash -- <path>` |
| `DG-WS-SCRIPT-DEL` | 直接执行非临时、非 TOCTOU 工作区脚本且含删除逻辑（临时/scratch 目录、当前命令被写过的 TOCTOU 脚本或 `run_workflow(ScriptPath)` 则直接返回内部 `deny`） | `force_ask`（特定情况直传 `deny`） | 系统/原生二进制（`/bin/`、`/sbin/`、`/usr/bin/`、`/usr/sbin/`、`/opt/homebrew/bin/`、`/opt/homebrew/sbin/`、`/usr/local/bin/` 或 Mach-O/ELF 魔数）、`gradlew`/`mvnw`（非临时目录）、`/node_modules/.bin/`、`/.venv/bin/`、`/venv/bin/`、`~/.local/share/doc-tools/scripts/` 下的 5 个受信任脚本（`ooxml_tool.py`、`render_icon.cjs`、`soffice_convert.py`、`visual_qa.py`、`xlsx_recalc.py`）、`> 64 KiB` 的常规工作区脚本 | 人工确认或替换为 `safe-trash -- <path>` |

## Fail-Closed 兜底条件

以下情况以 `exit 0` 输出 `force_ask`（绝不静默放行）：

- **`hooks.json` 内联兜底**：二进制缺失、不可执行或意外非零退出。
- **输入与资源预算**：空 stdin、非法 JSON、非对象 payload、缺失或非字符串 `CommandLine`/`Path`/`Script`/`ScriptPath`、未知 Hook 模式、stdin `> 2 MiB`、命令 `> 64 KiB`、递归深度 `> 6`、AST 节点 `> 1,000`、括号嵌套深度 `> 256`（O(n) 预检）、`alarm(3)`（`cmd`）/ `alarm(2)`（其他模式）超时、信号崩溃或 panic。
- **脚本与特殊文件**：非临时 FIFO/设备/目录等非正则文件脚本（输出未带 `[DG-WS-SCRIPT-DEL]` 前缀的 `force_ask`）、`run_workflow` 的 `ScriptPath` 不存在、受污染/临时/工作流脚本读取失败。
- **Python 语法兜底**：启用 `allow_syntax_fallback` 且 `rustpython-parser` 解析失败但文本包含删除 token。

## Layer 1 极简防手抖底线

以下路径限制仅作用于 `safe-trash` / `safe-restore`（**不限制用户目录、配置目录或 dotfiles**）：

- **禁止作为目标或其祖先（`exact_and_ancestors`）**：`/`、`/Users`、`$HOME`、`/private`、`/tmp`、`/private/tmp`、`/var`、`/private/var`、`/var/tmp`、`/private/var/tmp`、`/Applications`、`/Volumes`。
- **禁止进入或其本身（`subtrees`）**：`/System`、`/usr`、`/bin`、`/sbin`、`/Library`、`/etc`、`/private/etc`、`/dev`、`~/.Trash`、`~/.local/state/safe-trash` 以及 `$SAFE_TRASH_STATE_DIR`（`safe-trash` 与默认 `safe-restore` 亦禁止删除/恢复其祖先；`safe-restore --to` 仅检查 `subtrees` 与软链接目标，因此允许 `--to /tmp` 但拒绝 `--to ~/.Trash` 与 `--to /etc`）。
- **其他底线**：`safe-trash` 拒绝 `cwd` 及其祖先、同一批处理内的父子重叠路径、以及与上述受保护路径或 `journal.lock`/`journal.jsonl` 具有相同 `(st_dev, st_ino)` 的目标。
