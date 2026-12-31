use std::fmt;
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::ptr::{self, NonNull};
use std::sync::atomic::{Ordering, compiler_fence};

const KEY_LEN: usize = 32;
pub(crate) const MAX_STATUS_BYTES: usize = 64 * 1024;
const MAX_GETRANDOM_EINTR: usize = 64;
const CLOSE_RANGE_CLOEXEC: libc::c_uint = 1 << 2;

//32-byte CG key isolated in a dedicated mmap page with 'PROT_NONE' guard pages
//excluded from core dumps
//wiped on fork, and locked in Physical RAM
//readonly after initialization
//also, volatile and unmapped on Drop

pub struct SecureKey {
    base_ptr: NonNull<u8>,
    total_len: usize,
    page_size: usize,
    key_page_active: bool,
}

impl SecureKey {
    pub fn generate() -> io::Result<Self> {
        //sysconf must accept a constant selector without any preconditions
        let page_size_raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        let page_size = usize::try_from(page_size_raw)
            .ok()
            .filter(|&n| n >= KEY_LEN && n.is_power_of_two())
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "invalid system page size"))?;

        let total_len = page_size
            .checked_mul(3)
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "guard mapping size overlow"))?;

        //anonymous private mapping
        let raw = unsafe {
            libc::mmap(
                ptr::null_mut(),
                total_len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if raw == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }

        let base_ptr = NonNull::new(raw.cast::<u8>())
            .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "mmap returned null pointer"))?;

        //wrap immendiately so any later error psth will cleanly unmap
        let mut key = Self {
            base_ptr,
            total_len,
            page_size,
            key_page_active: false,
        };

        let key_ptr = unsafe { key.base_ptr.as_ptr().add(page_size) };

        if unsafe {
            libc::mprotect(
                key_ptr.cast::<libc::c_void>(),
                page_size,
                libc::PROT_READ | libc::PROT_WRITE,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        key.key_page_active = true;

        //exclude from core dumps
        if unsafe { libc::madvise(key_ptr.cast::<libc::c_void>(), page_size, libc::MADV_DONTDUMP) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }
        //Wipe page on any forked child
        if unsafe {
            libc::madvise(
                key_ptr.cast::<libc::c_void>(),
                page_size,
                libc::MADV_WIPEONFORK,
            )
        } != 0
        {
            return Err(io::Error::last_os_error());
        }
        //fail if mlock is disabled
        if unsafe { libc::mlock(key_ptr.cast_const().cast::<libc::c_void>(), page_size) } != 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                err.kind(),
                format!("mlock failed (check RLIMIT_MEMLOCK / uliit -l): {err}"),
            ));
        }

        let buf = unsafe { std::slice::from_raw_parts_mut(key_ptr, KEY_LEN) };
        fill_getrandom(buf)?;

        if unsafe { libc::mprotect(key_ptr.cast::<libc::c_void>(), page_size, libc::PROT_READ) }
            != 0
        {
            return Err(io::Error::last_os_error());
        }

        Ok(key)
    }

    pub fn as_bytes(&self) -> &[u8; KEY_LEN] {
        //mapping of minimum 'KEY_LEN' bytes that is unmutated post initialization.
        unsafe { &*self.base_ptr.as_ptr().add(self.page_size).cast::<[u8; KEY_LEN]>() }
    }
}

impl fmt::Debug for SecureKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecureKey([REDACTED])")
    }
}

impl Drop for SecureKey {
    fn drop(&mut self) {
        unsafe {
            if self.key_page_active {
                let key_ptr = self.base_ptr.as_ptr().add(self.page_size);
                //only write if restoring RW perms succeeed to avoid SIGSEGV
                if libc::mprotect(
                    key_ptr.cast::<libc::c_void>(),
                    self.page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                ) == 0
                {
                    for i in 0..self.page_size {
                        ptr::write_volatile(key_ptr.add(i), 0);
                    }
                    compiler_fence(Ordering::SeqCst);
                }
            }
            //munmap to release mlock on unmapped region
            let _ = libc::munmap(self.base_ptr.as_ptr().cast::<libc::c_void>(), self.total_len);
        }
    }
}

///Call getrandom directly
///guard from EINTR, 0 returns, and invalid lengths
fn fill_getrandom(buf: &mut [u8]) -> io::Result<()> {
    let mut filled= 0;
    let mut eintr_count = 0;

    while filled < buf.len() {
        let remaining = &mut buf[filled..];
        let ret = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                remaining.as_mut_ptr().cast::<libc::c_void>(),
                remaining.len(),
                0 as libc::c_uint,
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                eintr_count += 1;
                if eintr_count > MAX_GETRANDOM_EINTR {
                    return Err(io::Error::new(
                        io::ErrorKind::Interrupted,
                        "getrandom interrupted too many times",
                    ));
                }
                continue;
            }
            return Err(err);
        }
        if ret == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "getrandom returned 0 bytes",
            ));
        }

        let n = usize::try_from(ret)
            .ok()
            .filter(|&n| n <= remaining.len())
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "getrandom returned invalid length")
            })?;
        
            filled += n;
            eintr_count = 0;
    }

    Ok(())
}

///extremely strict policy for the ASCII decimal parser
pub(crate) fn parse_ascii_u32(bytes: &[u8]) -> Option<u32> {
    if bytes.is_empty() {
        return None;
    }
    let mut acc: u32 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(acc)
}

fn open_nofollow(path: &str) -> io::Result<fs::File> {
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
}

///reads the war bytes without heap allocation, and fails closed instead of silently truncating when file exeeds 'buf.len()'
pub(crate) fn read_bounded_bytes_into(path: &str, buf: &mut [u8]) -> io::Result<usize> {
    let mut file = open_nofollow(path)?;
    let mut filled = 0;

    while filled < buf.len() {
        match file.read(&mut buf[filled..]) {
            Ok(0) => return Ok(filled),
            Ok(n) => filled += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }

    let mut probe = [0u8; 1];
    loop {
        match file.read(&mut probe) {
            Ok(0) => return Ok(filled),
            Ok(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{path} exceeded {}-byte limit", buf.len()),
                ));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

///read capped at 'max_bytes'
pub(crate) fn read_bounded_file(path: &str, max_bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; max_bytes];
    let n = read_bounded_bytes_into(path, &mut buf)?;
    buf.truncate(n);
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

//func to mark any inherited file descriptors >= 3 as 'FD_CLOEXEC'
fn mark_extra_fds_cloexec() -> io::Result<()> {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            u32::MAX as libc::c_uint,
            CLOSE_RANGE_CLOEXEC,
        )
    };
    if ret == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOSYS) | Some(libc::EINVAL) => Ok(()),
        _ => Err(err),
    }
}

///applying kernel self defense

pub fn harden_process() -> io::Result<()> {
    unsafe {
        libc::umask(0o077);
    }

    //prevent inherited parent FDs from leaking
    mark_extra_fds_cloexec()?;

    //disable core dumps
    let zero_rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };

    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim) } != 0 {
        return Err(io::Error::last_os_error());
    }

    //block non-root ptrace under certain circumstances
    if unsafe {
        libc::prctl(
            libc::PR_SET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if unsafe {
        libc::prctl(
            libc::PR_GET_DUMPABLE,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "PR_SET_DUMPABLE verification failed",
        ));
    }

    //forbid privilege escalation across execve
    if unsafe {
        libc::prctl(
            libc::PR_SET_NO_NEW_PRIVS,
            1 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
            0 as libc::c_ulong,
        )
    } != 0
    {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "PR_RETURN_NO_NEW_PRIVS verification failed",
        ));
    }

    check_not_traced()?;

    Ok(())
}

pub fn check_not_traced() -> io::Result<()> {
    if let Some(tracer_pid) = detect_tracer_pid()? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("active tracer detected (TracerPid={tracer_pid})"),
        ));
    }
    Ok(())
}

pub fn detect_tracer_pid() -> io::Result<Option<u32>> {
    let mut buf = vec![0u8; MAX_STATUS_BYTES];
    let n = read_bounded_bytes_into("/proc/self/status", &mut buf)?;
    parse_tracer_pid_bytes(&buf[..n])
}

fn trim_ascii_whitespace(mut bytes: &[u8]) -> &[u8]  {
    while let Some((&first, rest)) = bytes.split_first() {
        if first.is_ascii_whitespace() {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn parse_tracer_pid_bytes(status: &[u8]) -> io::Result<Option<u32>> {
    let mut found: Option<u32> = None;

    for line in status.split(|&b| b == b'\n') {
        if let Some(val) = line.strip_prefix(b"TracerPid:") {
            if found.is_some() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "duplicate TracerPid line in /proc/self/status",
                ));
            }
            let pid = parse_ascii_u32(trim_ascii_whitespace(val)).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "invalid TracerPid vale")
            })?;
            found = Some(pid);
        }
    }

    match found {
        Some(0) => Ok(None),
        Some(pid) => Ok(Some(pid)),
        None => Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Missing TracerPid line in /proc/self/status",
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_key_is_nonzero_unique_and_redacted() {
        let k1 = SecureKey::generate().expect("SecureKey::generate failed");
        let k2 = SecureKey::generate().expect("SecureKey::generate failed");
        assert_ne!(k1.as_bytes(), &[0u8; 32]);
        assert_ne!(k1.as_bytes(), k2.as_bytes());
        assert_eq!(format!("{k1:?}"), "SecureKey([REDACTED])");
    }

    #[test]
    fn parse_tracer_pid_handles_binary_name_and_malformed_lines() {
        assert_eq!(
            parse_tracer_pid_bytes(b"Name:\t\xff\xfe\nTracerPid:\t0\n").unwrap(),
            None
        );
        assert_eq!(
            parse_tracer_pid_bytes(b"TracerPid:\t3742\n").unwrap(),
            Some(3742)
        );
        assert!(parse_tracer_pid_bytes(b"Name:\tvader\n").is_err());
        assert!(parse_tracer_pid_bytes(b"TracerPid:\t+0\n").is_err());
        assert!(parse_tracer_pid_bytes(b"TracerPid:\tabc\n").is_err());
        assert!(parse_tracer_pid_bytes(b"TracerPid:\t0\nTracerPid:\t1\n").is_err());
    }
}