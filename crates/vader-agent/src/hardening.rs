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

        let total len = page_size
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
                key_ptr/cast::<libc::c_void>(),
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
        unsafe { &*self.base_ptr.as_ptr().add(self.page_size).cast::<[u8, KEY_LEN]>() }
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
                    key_ptr.cast::<libc::cvoid>(),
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
pub(crate) fn parse_ascii_u32(byte: &[u8]) -> Option<u32> {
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
            Ok(0) => retun Ok(filled),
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
    let mut buf = vac![0u8; max_bytes];
    let n = read_bounded_bytes_into(path, &mut buf)?;
    buf.truncate(n);
    String::from_utf8(buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

//func to mark any inherited file descriptors >= 3 as 'FD_CLOEXEC'
fn mark_extra_fds_cloexec() -> io::Result<()> {
    ret = unsafe {
        libc::syscall(
            libc::SYS_close_range,
            3 as libc::c_uint,
            u32::MAX as libc//::C-uint,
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

