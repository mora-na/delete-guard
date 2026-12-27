//! Safe Rust wrappers for macOS-specific atomic filesystem primitives.
//!
//! This is the ONLY crate in the workspace permitted to contain `unsafe` code.
//! Zero `unlink`, `unlinkat`, `rmdir`, or `remove` syscalls are declared or invoked.

use std::ffi::{CStr, CString, c_char, c_int, c_uint};
use std::fs::File;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

pub const RENAME_EXCL: u32 = 0x0000_0004;
pub const CLONE_NOFOLLOW: u32 = 0x0001;

const ALT_STACK_BYTES: usize = 65_536;
const SIGNAL_FALLBACK_LINE: &[u8] =
    b"{\"decision\":\"force_ask\",\"reason\":\"delete-guard fallback (signal/timeout): manual confirmation required\"}\n";

static HOOK_EMITTED: AtomicBool = AtomicBool::new(false);

#[repr(C, align(16))]
struct AlignedAltStack([u8; ALT_STACK_BYTES]);
static mut ALT_STACK: AlignedAltStack = AlignedAltStack([0u8; ALT_STACK_BYTES]);

extern "C" fn hook_signal_handler(_sig: c_int) {
    if !HOOK_EMITTED.swap(true, Ordering::SeqCst) {
        unsafe {
            let _ = libc::write(
                1,
                SIGNAL_FALLBACK_LINE.as_ptr().cast::<libc::c_void>(),
                SIGNAL_FALLBACK_LINE.len(),
            );
            libc::_exit(0);
        }
    }
    unsafe {
        libc::_exit(0);
    }
}

/// Register 64 KiB alternate signal stack (`SA_ONSTACK`) for `SIGSEGV`/`SIGBUS`/`SIGALRM`
/// and arm `alarm(timeout_secs)`. Must be called BEFORE reading stdin on the single main thread.
pub fn install_hook_signal_shell(timeout_secs: u32) {
    HOOK_EMITTED.store(false, Ordering::SeqCst);
    unsafe {
        let ss = libc::stack_t {
            ss_sp: (&raw mut ALT_STACK).cast::<libc::c_void>(),
            ss_size: ALT_STACK_BYTES,
            ss_flags: 0,
        };
        let _ = libc::sigaltstack(&ss, std::ptr::null_mut());

        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = hook_signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_ONSTACK;
        libc::sigemptyset(&mut sa.sa_mask);
        for sig in [libc::SIGSEGV, libc::SIGBUS, libc::SIGALRM] {
            let _ = libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
        libc::alarm(timeout_secs);
    }
}

/// Cancel pending hook alarm.
pub fn cancel_hook_alarm() {
    unsafe {
        libc::alarm(0);
    }
}

/// Atomically emit the single JSON hook decision line to stdout (fd 1).
/// Returns `true` if this call emitted, `false` if already emitted.
pub fn emit_hook_stdout_once(json_without_newline: &str) -> bool {
    if HOOK_EMITTED.swap(true, Ordering::SeqCst) {
        return false;
    }
    let mut line = Vec::with_capacity(json_without_newline.len() + 1);
    line.extend_from_slice(json_without_newline.as_bytes());
    line.push(b'\n');
    let mut written = 0usize;
    while written < line.len() {
        let n = unsafe {
            libc::write(
                1,
                line[written..].as_ptr().cast::<libc::c_void>(),
                line.len() - written,
            )
        };
        if n <= 0 {
            break;
        }
        written += n as usize;
    }
    true
}

/// Check if hook stdout has already been emitted in this process.
pub fn hook_was_emitted() -> bool {
    HOOK_EMITTED.load(Ordering::SeqCst)
}

unsafe extern "C" {
    fn renamex_np(from: *const c_char, to: *const c_char, flags: c_uint) -> c_int;
    fn clonefile(src: *const c_char, dst: *const c_char, flags: u32) -> c_int;
    fn arc4random_buf(buf: *mut libc::c_void, nbytes: usize);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsStat {
    pub dev: u64,
    pub ino: u64,
    pub mode: u32,
    pub size: u64,
    pub mtime_ns: i128,
}

impl FsStat {
    pub fn kind(&self) -> &'static str {
        let ft = self.mode & (libc::S_IFMT as u32);
        if ft == libc::S_IFLNK as u32 {
            "symlink"
        } else if ft == libc::S_IFDIR as u32 {
            "dir"
        } else if ft == libc::S_IFREG as u32 {
            "file"
        } else {
            "other"
        }
    }

    pub fn is_reg(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == libc::S_IFREG as u32
    }

    pub fn is_dir(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == libc::S_IFDIR as u32
    }

    pub fn is_symlink(&self) -> bool {
        (self.mode & (libc::S_IFMT as u32)) == libc::S_IFLNK as u32
    }

    pub fn perm_mode(&self) -> u32 {
        self.mode & 0o7777
    }
}

fn to_cstring(path: &Path) -> io::Result<CString> {
    CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })
}

fn convert_stat(st: libc::stat) -> FsStat {
    let mtime_ns = (st.st_mtime as i128) * 1_000_000_000 + (st.st_mtime_nsec as i128);
    FsStat {
        dev: st.st_dev as u64,
        ino: st.st_ino,
        mode: st.st_mode as u32,
        size: st.st_size.max(0) as u64,
        mtime_ns,
    }
}

/// Atomic non-overwriting rename on macOS (`renamex_np` with `RENAME_EXCL`).
pub fn rename_excl(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = to_cstring(src)?;
    let c_dst = to_cstring(dst)?;
    let rc = unsafe { renamex_np(c_src.as_ptr(), c_dst.as_ptr(), RENAME_EXCL as c_uint) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// APFS Copy-on-Write file clone without following source symlink (`CLONE_NOFOLLOW`).
pub fn clonefile_nofollow(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = to_cstring(src)?;
    let c_dst = to_cstring(dst)?;
    let rc = unsafe { clonefile(c_src.as_ptr(), c_dst.as_ptr(), CLONE_NOFOLLOW) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Atomic POSIX `rename(2)` replacing directory entry `dst` with `src`.
pub fn rename_atomic(src: &Path, dst: &Path) -> io::Result<()> {
    let c_src = to_cstring(src)?;
    let c_dst = to_cstring(dst)?;
    let rc = unsafe { libc::rename(c_src.as_ptr(), c_dst.as_ptr()) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `lstat(2)` returning metadata without dereferencing leaf symlink.
pub fn lstat_meta(path: &Path) -> io::Result<FsStat> {
    let c_path = to_cstring(path)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::lstat(c_path.as_ptr(), &mut st) };
    if rc == 0 {
        Ok(convert_stat(st))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `stat(2)` following symlinks.
pub fn stat_meta(path: &Path) -> io::Result<FsStat> {
    let c_path = to_cstring(path)?;
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::stat(c_path.as_ptr(), &mut st) };
    if rc == 0 {
        Ok(convert_stat(st))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `fstat(2)` on an open `File`.
pub fn fstat_file(file: &File) -> io::Result<FsStat> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    let rc = unsafe { libc::fstat(file.as_raw_fd(), &mut st) };
    if rc == 0 {
        Ok(convert_stat(st))
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Open or create a lock file (`O_CREAT | O_RDWR`, mode `0600`).
pub fn open_lock_file(path: &Path) -> io::Result<File> {
    let c_path = to_cstring(path)?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_RDWR,
            0o600 as c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Open or create an append-only file (`O_CREAT | O_WRONLY | O_APPEND`, mode `0600`).
pub fn open_append_0600(path: &Path) -> io::Result<File> {
    let c_path = to_cstring(path)?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_APPEND,
            0o600 as c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Open a staging file safely (`O_CREAT | O_WRONLY | O_TRUNC | O_NOFOLLOW`, mode `0600`),
/// verifying via `fstat` that it is a regular file (anti-symlink-hijack).
pub fn open_staging_nofollow_0600(path: &Path) -> io::Result<File> {
    let c_path = to_cstring(path)?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC | libc::O_NOFOLLOW,
            0o600 as c_uint,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_file(&file)?;
    if !st.is_reg() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "staging target is not a regular file",
        ));
    }
    Ok(file)
}

/// Create a brand-new inode with mode `0755` (`O_CREAT | O_EXCL | O_WRONLY`) for Apple Silicon-safe binary deploy.
pub fn open_excl_new_0755(path: &Path) -> io::Result<File> {
    let c_path = to_cstring(path)?;
    let fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_CREAT | libc::O_EXCL | libc::O_WRONLY,
            0o755 as c_uint,
        )
    };
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Blocking exclusive advisory lock (`flock(LOCK_EX)`).
pub fn flock_exclusive(file: &File) -> io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Non-blocking exclusive advisory lock (`flock(LOCK_EX | LOCK_NB)`).
pub fn flock_try_exclusive(file: &File) -> io::Result<bool> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EWOULDBLOCK) {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

/// Release advisory lock (`flock(LOCK_UN)`).
pub fn flock_unlock(file: &File) -> io::Result<()> {
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Flush directory metadata (`fsync` on directory fd).
pub fn fsync_dir(dir: &Path) -> io::Result<()> {
    let c_path = to_cstring(dir)?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let file = unsafe { File::from_raw_fd(fd) };
    file.sync_all()
}

/// Check `W_OK | X_OK` access on path via `access(2)`.
pub fn access_wx(path: &Path) -> bool {
    let Ok(c_path) = to_cstring(path) else {
        return false;
    };
    unsafe { libc::access(c_path.as_ptr(), libc::W_OK | libc::X_OK) == 0 }
}

/// `chmod(2)` on a path.
pub fn chmod_mode(path: &Path, mode: u32) -> io::Result<()> {
    let c_path = to_cstring(path)?;
    let rc = unsafe { libc::chmod(c_path.as_ptr(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// `fchmod(2)` on an open file descriptor.
pub fn fchmod_mode(file: &File, mode: u32) -> io::Result<()> {
    let rc = unsafe { libc::fchmod(file.as_raw_fd(), mode as libc::mode_t) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// Cryptographically secure random lowercase hex string via macOS `arc4random_buf`.
pub fn random_hex(nbytes: usize) -> String {
    let mut buf = vec![0u8; nbytes];
    if !buf.is_empty() {
        unsafe { arc4random_buf(buf.as_mut_ptr().cast::<libc::c_void>(), buf.len()) };
    }
    let mut out = String::with_capacity(nbytes * 2);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn format_local_time(epoch_secs: i64, fmt: &CStr) -> String {
    let t = epoch_secs as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    let res = unsafe { libc::localtime_r(&t, &mut tm) };
    if res.is_null() {
        return epoch_secs.to_string();
    }
    let mut buf = [0u8; 64];
    let n = unsafe {
        libc::strftime(
            buf.as_mut_ptr().cast::<c_char>(),
            buf.len(),
            fmt.as_ptr(),
            &tm,
        )
    };
    if n == 0 {
        epoch_secs.to_string()
    } else {
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

/// Local ISO-8601 timestamp matching Python `time.strftime("%Y-%m-%dT%H:%M:%S%z")`.
pub fn format_local_iso(epoch_secs: i64) -> String {
    format_local_time(epoch_secs, c"%Y-%m-%dT%H:%M:%S%z")
}

/// Local compact timestamp matching Python `time.strftime("%Y%m%d-%H%M%S")`.
pub fn format_local_compact(epoch_secs: i64) -> String {
    format_local_time(epoch_secs, c"%Y%m%d-%H%M%S")
}

/// Current Unix epoch seconds.
pub fn now_epoch_secs() -> i64 {
    unsafe { libc::time(std::ptr::null_mut()) as i64 }
}

/// Open a regular file non-blockingly (`O_RDONLY | O_NONBLOCK`) and read up to `max_bytes`.
/// Returns `Ok(None)` if the file exceeds `max_bytes` (OVERSIZE), `Err(msg)` if not a regular file or unreadable.
pub fn read_regular_file_bounded(path: &Path, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
    let c_path = to_cstring(path).map_err(|e| e.to_string())?;
    let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK) };
    if fd < 0 {
        return Err(format!("cannot open file ({})", io::Error::last_os_error()));
    }
    let mut file = unsafe { File::from_raw_fd(fd) };
    let st = fstat_file(&file).map_err(|e| format!("cannot fstat file ({e})"))?;
    if !st.is_reg() {
        return Err("target is not a regular file (FIFO/device/directory)".to_string());
    }
    if st.size > max_bytes as u64 {
        return Ok(None);
    }
    let mut buf = Vec::with_capacity((st.size as usize).min(max_bytes));
    let mut limited = (&mut file).take((max_bytes as u64) + 1);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("cannot read file ({e})"))?;
    if buf.len() > max_bytes {
        return Ok(None);
    }
    Ok(Some(buf))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_hex_length_and_charset() {
        let s = random_hex(8);
        assert_eq!(s.len(), 16);
        assert!(s.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn local_time_formats_non_empty() {
        let iso = format_local_iso(1_798_166_676);
        assert!(iso.len() >= 24, "unexpected iso: {iso}");
        assert!(iso.contains('T'));
        let compact = format_local_compact(1_798_166_676);
        assert_eq!(compact.len(), 15, "unexpected compact: {compact}");
        assert!(compact.contains('-'));
    }

    #[test]
    fn interior_nul_rejected() {
        use std::ffi::OsStr;
        let p = Path::new(OsStr::from_bytes(b"/tmp/bad\0name"));
        assert!(rename_excl(p, Path::new("/tmp/ok")).is_err());
        assert!(lstat_meta(p).is_err());
    }
}
