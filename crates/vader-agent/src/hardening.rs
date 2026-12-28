use std::fs;
use std::io;
use std::ptr;
use std::sync::atomic::{Ordering, compiler_fence};

/// get a 32-byte CG key locked in RAM
pub struct SecureKey {
    bytes: Box<[u8;32]>,
    locked: bool,
}

impl SecureKey {
    /// Generates teh bytes directly with the getrandom syscall and locks to Physcial RAM with mlock
    pub fn generate() -> io::Result<Self> {
        let mut bytes = Box::new([0u8; 32]);

        //lock mem b4 writing entropy to stay the hell away from swap
        let locked = unsafe {
            libc::mlock(bytes.as_ptr() as *const libc::c_void, bytes.len()) == 0
        };
        if !locked {
            eprintln!("[vader-agent] WARN: mlock() failed (check RLIMIT_MEMLOCK); key may be swappable")
        }

        fill_getrandom(&mut *bytes)?;
        Ok(Self { bytes, locked })
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }
}

impl Drop for SecureKey {
    fn drop(&mut self) {
        //Volatile writes will prevent the compiler from optimizing
        for byte in self.bytes.iter_mut() {
            unsafe { ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);

        if self.locked {
            unsafe {
                libc::munlock(self.bytes.as_ptr() as *const libc::c_void, self.bytes.len());
            }
        }
    }
}

/// Calls the linux getrandom call, will handle EINTR and partial reads
fn fill_getrandom(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let remaining = &mut buf[filled..];
        let ret = unsafe {
            libc::syscall(
                libc::SYS_getrandom,
                remaining.as_mut_ptr() as *mut libc::c_void,
                remaining.len(),
                0u32,
            )
        };

        if ret < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        filled += ret as usize;
    }
    Ok(())
}

/// Apply kernel-level self-defense for this agent
pub fn harden_process() -> io::Result<()> {
    //refuse to boot silently under debug
    if let Some(tracer_pid) = detect_tracer_pid() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("active tracer detected (TracerPid={tracer_pid})"),
        ));
    }

    //disable core dumps
    let zero_rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero_rlim) } != 0 {
        return Err(io::Error::last_os_error());
    }

    //block all non-root ptrace reads
    if unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    //prevent privilege escalation
    if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }

    Ok(())
}

///parse TracerPid and returns Some(pid) if traced.
pub fn detect_tracer_pid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(val) = line.strip_prefix("TracerPid:") {
            let pid = val.trim().parse::<u32>().ok()?;
            if pid != 0 {
                return Some(pid);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secure_key_is_nonzero_and_unique() {
        let k1 = SecureKey::generate().expect("getrandom failed");
        let k2 = SecureKey::generate().expect("getrandom failed");
        assert_ne!(k1.as_bytes(), &[0u8; 32]);
        assert_ne!(k1.as_bytes(), k2.as_bytes());
    }

    #[test]
    fn not_traced_during_normal_test() {
        assert_eq!(detect_tracer_pid(), None);
    }
}