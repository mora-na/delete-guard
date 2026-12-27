# Rules Reference (`delete-guard` v3.0.0)

所有 `deny` 决策的 `reason` 均严格符合以下正则契约：

```regex
^\[DG-[A-Z0-9-]+\] .+ \| Safe alternative: .+$
```

## 完整规则矩阵

| 规则码 | 拦截对象 | 决策 | 主要豁免 / 边界 | 建议的安全替代做法 |
| --- | --- | --- | --- | --- |
| `DG-DEL-CMD` | `rm`、`rmdir`、`unlink`、`shred`、`srm`、`grm`/`grmdir`/`gunlink`/`gshred`、`rimraf`、`del-cli`、`wipe`、`zf_rm`、`zf_rmdir`、`zmodload zsh/files`、`busybox`/`toybox`/`coreutils` 删除子命令、`shx rm/rmdir/unlink`、`npx`/`pnpx`/`bunx`/`pnpm`/`yarn` 调用 `rimraf`/`del-cli`、`mv ... /dev/null`（穿透包装器、软链接、ANSI-C、已知字面变量、`eval`/`sh -c`/`trap`/`xargs`/`find -exec`/`fd -x`/`parallel`） | `deny` | `safe-trash`、`/usr/bin/trash`、只读字符串（如 `rg "rm -rf"`、`git commit -m "rm"`） | `safe-trash -- <path>...`（EXDEV 用 `/usr/bin/trash <path>`；还原用 `safe-restore --last`） |
| `DG-DEL-SYS` | `trash-empty`、`empty-trash`、`tmutil delete`、`diskutil eraseDisk/eraseVolume/apfs deleteVolume/deleteContainer` | `deny` | 无 | 由用户手动执行 |
| `DG-DEL-FLAG` | `find -delete`、`rsync --delete*/--del/--remove-source-files`、`tar --remove-files`、`zip -m/--move`、`python -m venv --clear` | `deny` | 常规 `find`/`rsync`/`tar`/`zip`/`venv` | `find ... -print0 \| xargs -0 safe-trash --`；`rsync --backup --backup-dir=<bak_dir>`；归档后再 `safe-trash`；`safe-trash -- <venv> && python3 -m venv <venv>` |
| `DG-TRUNC-CMD` | `truncate`（检查全部位置目标）、`: > f`、`true > f`、裸 `> f`、`cat /dev/null > f`、`cat < /dev/null > f`、`printf ''`/`printf '%s' ''`/`printf '%.0s' ...`、`echo ''`/`echo -n ''`/`echo -ne ''`、`tee f < /dev/null`（非 `-a`/`--append`）、`cp /dev/null f`、`install`/`ginstall /dev/null f`（非 `-d`）、`dd of=f` | `deny` | 目标不存在或已为 0 字节常规文件（`os.stat` 跟随软链接）、`of=/dev/null`、`tee -a`、`safe-trash -- f && : > f`（未解析变量/通配符强制 `deny`） | `safe-trash -- <file> && : > <file>`（`dd` 可选 `cp -p` 备份） |
| `DG-TRUNC-WRITE` | `write_file`（`Overwrite` 非显式 `false` 且非 `Append`）将已存在非空文件写空/纯空白；`edit_file` 将已存在非空文件替换为空/纯空白 | `deny` | 新建空文件、原文件为空、`Overwrite=false`、`Append=true`；不限制目录 | 先 `safe-trash -- <path>`，再创建空文件或写入新内容 |
| `DG-GIT-CLEAN` | `git clean`（无 `-n`/`--dry-run`） | `deny` | `git clean -n`/`--dry-run`/`-h` | `git clean -n && git stash push -u -m "pre-clean-..."` 或 `safe-trash -- <untracked>` |
| `DG-GIT-RM` | `git rm`（无 `--cached`） | `deny` | `git rm --cached`、`git rm -h` | `safe-trash -- <path> && git rm --cached <path>` |
| `DG-GIT-RESET` | `git reset --hard`、`git reset --merge` | `deny` | `git reset --soft`/`--mixed`/默认 | `git branch backup/pre-reset-... && git reset --soft <ref> && git stash push -u -m "pre-reset"` |
| `DG-GIT-CHECKOUT` | `git checkout -f`/`--`/`.`/`-B`/`--ours`/`--theirs`、`<ref> <path>`（非 `-b`/`--orphan`）、`<existing_file>`（按 `-C` 目录解析）；`git switch -f`/`--discard-changes` | `deny` | `git checkout <branch>`、`-b <new>`、`-bfeat/x`、`git switch <branch>`、`-cfeat/x` | `git stash push -u -m "pre-checkout-..." [-- <path>]` |
| `DG-GIT-RESTORE` | `git restore` 作用于工作区（支持短参数簇 `-S`/`-W`/`-s`） | `deny` | `git restore --staged`、`git restore -S -s HEAD f` | `git stash push -u -m "pre-restore-..." -- <path>`（仅暂存区用 `--staged`） |
| `DG-GIT-STASH` | `git stash drop`、`git stash clear` | `deny` | `push`/`save`/`list`/`show`/`apply`/`pop`/`branch` | `git stash branch backup/stash-... stash@{N}` 或导出补丁 |
| `DG-GIT-BRANCH` | `git branch -D`/`-df`/`--delete --force` | `deny` | `git branch -d` | `git branch -d <branch>` 或 `git branch -m <branch> archive/<branch>-...` |
| `DG-GIT-PUSH-FORCE` | `git push -f`/`--force`/`--force-with-lease*`/`--force-if-includes`/`--delete`/`-d`/`+refspec`/`:branch` | `force_ask` | 普通 `git push`、`git -c credential.helper=!gh ... push` | 优先 `git revert <commit> && git push`，或先建备份分支并由用户确认 |
| `DG-PY-DEL` | Python 显式 `os/posix/nt.{remove,unlink,rmdir,removedirs,truncate,ftruncate}`、`shutil.rmtree`、`Path.{unlink,rmdir}`、别名导入、`ctypes.{unlink,remove,rmdir}`、`sys.modules`、静态 `subprocess` 删除、`open(..., 'w')` 空截断（`.close()` / 空 `with` / 裸 `open` / 空 `.write("")`）、文件句柄 `.truncate()`、以及对已存在非空文件的 `Path(...).write_text("")`/`write_bytes(b"")` | `deny` | 动态 `subprocess.run(var)`、`getattr`、`eval`、`exec`、非 `venv --clear` 的 `python -m`、含非空写入的 `open(..., 'w')`（如 `json.dump`/`print(..., file=f)`） | `subprocess.run(["safe-trash", "--", path], check=True)` |
| `DG-JS-DEL` | JS/TS 显式 `fs`/`fse`/`fsPromises`/`Deno` 删除与截断 API（裸 `.truncate(` 限 `fs` 别名；`truncateSync`/`ftruncate*` 无条件）、静态 `child_process` 删除 | `deny` | `str.truncate(80)`、动态 `child_process`、`eval`/`Function`、`node -r dotenv/config`、`node --import tsx` | `execFileSync("safe-trash", ["--", path])` |
| `DG-LANG-DEL` | Perl (`unlink`/`rmdir`/`rmtree`/`remove_tree`/`truncate`)、Ruby (`File.delete/unlink/truncate`, `Dir.delete/rmdir/unlink`, `FileUtils.rm*`)、PHP (`unlink`/`rmdir`/`ftruncate`)、Swift (`removeItem`)、osascript (`delete` Finder/file/folder, `empty trash`, `removeItemAt*`)、awk/sqlite3 静态删除 | `deny` | `shell_checker` 返回 `ALLOW` 的外部命令调用 | 改为调用 `safe-trash -- <path>` |
| `DG-WS-SCRIPT-DEL` | 直接执行非临时、非 TOCTOU 工作区脚本且脚本含显式删除 API（排除 `gradlew`/`mvnw`/`node_modules/.bin`/`.venv/bin`/系统二进制/`doc-tools/scripts`） | `force_ask` | 不含显式删除逻辑的常规工作区脚本（含 >64KB） | 人工确认或将脚本内删除调用改为 `safe-trash -- <path>` |

## Fail-Closed 兜底

以下异常情况返回 `force_ask`（避免 Hook 静默失效）：
- `run_guard.sh` 未找到可用 Python 3.12+ 或子进程异常退出/空输出。
- `delete_guard.py` 收到非法 JSON、非对象 payload、缺失 `CommandLine`/写路径、`SIGALRM` 超时。
- 执行非临时目录里的 FIFO/设备文件脚本。
- `run_workflow` 的 `ScriptPath` 不存在或参数类型非法。
