use std::fmt;
use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const MAC_DOMAIN: &[u8] = b"VADER-LOG-MAC-V1";
const RATCHET_CONTEXT: &str = "VADER-EPOCH-RATCHET-V1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("weak key rejected: key must not be all zeros")]
    WeakKey,
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("sequence counter exhausted")]
    SequenceExhausted,
    #[error("chain tamper detected at sequence {0}")]
    TamperDetected(u64),
    #[error("key memory protection failed: {0}")]
    MemoryProtectionFailed(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecord {
    pub sequence: u64,
    pub payload_hash: [u8; 32],
    pub mac: [u8; 32],
}

#[cfg(target_os = "linux")]
mod locked {
    use super::{CryptoError, KEY_LEN};
    use std::ptr::{self, NonNull};
    use std::sync::atomic::{Ordering, compiler_fence};
    use zeroize::Zeroize;

    ///stores a 32-byte key in a dedicated page
    ///pages: `MADV_DONTDUMP`, `MADV_WIPEONFORK`, `mlock`, and `PROT_READ` at rest
    pub(super) struct LockedKey {
        base_ptr: NonNull<u8>,
        total_len: usize,
        page_size: usize,
        key_page_active: bool,
    }

    //`LockedKey` uniquely owns its anonymous mapping with no aliases
    unsafe impl Send for LockedKey {}
    //Shared references only read from immutable `PROT_READ` memory
    //mutation requires `&mut self`
    unsafe impl Sync for LockedKey {}

    impl LockedKey {
        pub(super) fn from_bytes(src: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
            //Constant selector with no preconditions.
            let page_size_raw = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
            let page_size = usize::try_from(page_size_raw)
                .ok()
                .filter(|&n| n >= KEY_LEN && n.is_power_of_two())
                .ok_or_else(|| {
                    CryptoError::MemoryProtectionFailed("invalid system page size".into())
                })?;

            let total_len = page_size.checked_mul(3).ok_or_else(|| {
                CryptoError::MemoryProtectionFailed("guard mapping size overflow".into())
            })?;

            //anonymous 3-page `PROT_NONE` mapping isolates `[guard][key][guard]`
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
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }

            let base_ptr = NonNull::new(raw.cast::<u8>()).ok_or_else(|| {
                CryptoError::MemoryProtectionFailed("mmap returned null pointer".into())
            })?;

            let mut key = Self {
                base_ptr,
                total_len,
                page_size,
                key_page_active: false,
            };

            //`base_ptr` owns `3 * page_size` bytes 
            // offset `page_size` is aligned
            let key_ptr = unsafe { key.base_ptr.as_ptr().add(page_size) };

            //valid mapped page within `key`'s owned region.
            if unsafe {
                libc::mprotect(
                    key_ptr.cast::<libc::c_void>(),
                    page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            } != 0
            {
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            key.key_page_active = true;

            //exclusion from core dumps
            if unsafe {
                libc::madvise(
                    key_ptr.cast::<libc::c_void>(),
                    page_size,
                    libc::MADV_DONTDUMP,
                )
            } != 0
            {
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            // wipe page in any forked child
            if unsafe {
                libc::madvise(
                    key_ptr.cast::<libc::c_void>(),
                    page_size,
                    libc::MADV_WIPEONFORK,
                )
            } != 0
            {
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }
            // fail closed if `mlock` is disallowed
            if unsafe { libc::mlock(key_ptr.cast_const().cast::<libc::c_void>(), page_size) } != 0 {
                return Err(CryptoError::MemoryProtectionFailed(format!(
                    "mlock failed (check RLIMIT_MEMLOCK / ulimit -l): {}",
                    std::io::Error::last_os_error()
                )));
            }

            // copy directly from `src` into the locked page with no stack copies
            unsafe {
                ptr::copy_nonoverlapping(src.as_ptr(), key_ptr, KEY_LEN);
                compiler_fence(Ordering::SeqCst);
            }

            //freeze key page read-only between ratchet steps
            if unsafe {
                libc::mprotect(key_ptr.cast::<libc::c_void>(), page_size, libc::PROT_READ)
            } != 0
            {
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }

            Ok(key)
        }

        pub(super) fn as_bytes(&self) -> &[u8; KEY_LEN] {
            //middle page is readable, initialized, and immutable via `&self`
            unsafe { &*self.base_ptr.as_ptr().add(self.page_size).cast::<[u8; KEY_LEN]>() }
        }

        pub(super) fn replace_and_zeroize(
            &mut self,
            next: &mut [u8; KEY_LEN],
        ) -> Result<(), CryptoError> {
            //offset `self.page_size` is the aligned middle key page
            let key_ptr = unsafe { self.base_ptr.as_ptr().add(self.page_size) };

            //valid mapped page uniquely owned by `&mut self`.
            if unsafe {
                libc::mprotect(
                    key_ptr.cast::<libc::c_void>(),
                    self.page_size,
                    libc::PROT_READ | libc::PROT_WRITE,
                )
            } != 0
            {
                next.zeroize();
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }

            //page is writable for `KEY_LEN` bytes
            // volatile wipes then replaces
            unsafe {
                for i in 0..KEY_LEN {
                    ptr::write_volatile(key_ptr.add(i), 0);
                }
                compiler_fence(Ordering::SeqCst);
                ptr::copy_nonoverlapping(next.as_ptr(), key_ptr, KEY_LEN);
                compiler_fence(Ordering::SeqCst);
            }
            next.zeroize();

            // re-freeze the key page read-only
            if unsafe {
                libc::mprotect(
                    key_ptr.cast::<libc::c_void>(),
                    self.page_size,
                    libc::PROT_READ,
                )
            } != 0
            {
                return Err(CryptoError::MemoryProtectionFailed(
                    std::io::Error::last_os_error().to_string(),
                ));
            }

            Ok(())
        }
    }

    impl Drop for LockedKey {
        fn drop(&mut self) {
            //`self.base_ptr` uniquely owns `self.total_len` bytes
            unsafe {
                if self.key_page_active {
                    let key_ptr = self.base_ptr.as_ptr().add(self.page_size);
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
                let _ = libc::munmap(self.base_ptr.as_ptr().cast::<libc::c_void>(), self.total_len);
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
mod locked {
    use super::{CryptoError, KEY_LEN};
    use zeroize::{Zeroize, Zeroizing};

    pub(super) struct LockedKey(Zeroizing<[u8; KEY_LEN]>);

    impl LockedKey {
        pub(super) fn from_bytes(src: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
            Ok(Self(Zeroizing::new(*src)))
        }

        pub(super) fn as_bytes(&self) -> &[u8; KEY_LEN] {
            &self.0
        }

        pub(super) fn replace_and_zeroize(
            &mut self,
            next: &mut [u8; KEY_LEN],
        ) -> Result<(), CryptoError> {
            self.0.zeroize();
            *self.0 = *next;
            next.zeroize();
            Ok(())
        }
    }
}

fn is_all_zero(key: &[u8; KEY_LEN]) -> bool {
    key.ct_eq(&[0u8; KEY_LEN]).into()
}

///BLAKE3 ratchet
/// keys stay in a guarded, locked, read-only page on Linux and are wiped after every batch and on `Drop`.
pub struct LogRatchet {
    epoch_key: locked::LockedKey,
    last_mac: [u8; 32],
    sequence: u64,
}

impl fmt::Debug for LogRatchet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LogRatchet")
            .field("sequence", &self.sequence)
            .field("epoch_key", &"[REDACTED]")
            .field("last_mac", &"[REDACTED]")
            .finish()
    }
}

impl Drop for LogRatchet {
    fn drop(&mut self) {
        self.last_mac.zeroize();
        self.sequence = 0;
    }
}

impl LogRatchet {
    /// Initializes from a key reference to avoid copying key material onto the stack.
    pub fn try_new(initial_key: &[u8; KEY_LEN]) -> Result<Self, CryptoError> {
        if is_all_zero(initial_key) {
            return Err(CryptoError::WeakKey);
        }
        Ok(Self {
            epoch_key: locked::LockedKey::from_bytes(initial_key)?,
            last_mac: [0u8; 32],
            sequence: 0,
        })
    }

    /// seals `batch_bytes`, advances the key, and wipes the prior key.
    /// Checks sequence bounds before mutating the ratchet state.
    pub fn seal_batch(&mut self, batch_bytes: &[u8]) -> Result<SealedRecord, CryptoError> {
        let next_seq = self
            .sequence
            .checked_add(1)
            .ok_or(CryptoError::SequenceExhausted)?;

        let payload_hash = *blake3::hash(batch_bytes).as_bytes();
        let mac = compute_mac(
            self.epoch_key.as_bytes(),
            self.sequence,
            &self.last_mac,
            &payload_hash,
        );

        let mut next_key =
            Zeroizing::new(blake3::derive_key(RATCHET_CONTEXT, self.epoch_key.as_bytes()));
        self.epoch_key.replace_and_zeroize(&mut next_key)?;

        let seq = self.sequence;
        self.last_mac = mac;
        self.sequence = next_seq;

        Ok(SealedRecord {
            sequence: seq,
            payload_hash,
            mac,
        })
    }
}

/// Note: callers detecting tail truncation must pin the latest `(sequence, mac)` externally.
pub fn verify_chain(
    initial_key: &[u8; KEY_LEN],
    records: &[(SealedRecord, &[u8])],
) -> Result<(), CryptoError> {
    if is_all_zero(initial_key) {
        return Err(CryptoError::WeakKey);
    }
    let mut key = Zeroizing::new(*initial_key);
    let mut last_mac = [0u8; 32];

    for (idx, (record, payload)) in records.iter().enumerate() {
        let expected_seq = u64::try_from(idx).map_err(|_| CryptoError::SequenceExhausted)?;
        if record.sequence != expected_seq {
            return Err(CryptoError::SequenceMismatch {
                expected: expected_seq,
                got: record.sequence,
            });
        }

        let actual_hash = *blake3::hash(payload).as_bytes();
        let expected_mac = compute_mac(&key, expected_seq, &last_mac, &actual_hash);

        let ok: bool = (actual_hash.ct_eq(&record.payload_hash)
            & expected_mac.ct_eq(&record.mac))
        .into();
        if !ok {
            return Err(CryptoError::TamperDetected(expected_seq));
        }

        let mut next_key = Zeroizing::new(blake3::derive_key(RATCHET_CONTEXT, &*key));
        *key = *next_key;
        next_key.zeroize();
        last_mac = record.mac;
    }

    Ok(())
}

fn compute_mac(
    key: &[u8; KEY_LEN],
    seq: u64,
    prev_mac: &[u8; 32],
    payload_hash: &[u8; 32],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(MAC_DOMAIN);
    hasher.update(&seq.to_le_bytes());
    hasher.update(prev_mac);
    hasher.update(payload_hash);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_all_zero_key() {
        assert!(matches!(
            LogRatchet::try_new(&[0u8; 32]),
            Err(CryptoError::WeakKey)
        ));
        assert!(matches!(
            verify_chain(&[0u8; 32], &[]),
            Err(CryptoError::WeakKey)
        ));
    }

    #[test]
    fn verifier_catches_payload_mac_and_sequence_tampering() {
        let root_key = [0xAB; 32];
        let mut ratchet = LogRatchet::try_new(&root_key).expect("ratchet init failed");

        let b0 = b"proc_exec:/usr/bin/bash";
        let b1 = b"net_connect:1.1.1.1:443";
        let r0 = ratchet.seal_batch(b0).expect("seal b0 failed");
        let r1 = ratchet.seal_batch(b1).expect("seal b1 failed");

        assert!(verify_chain(&root_key, &[(r0.clone(), b0), (r1.clone(), b1)]).is_ok());

        let err =
            verify_chain(&root_key, &[(r0.clone(), b"proc_exec:/usr/bin/true"), (r1.clone(), b1)])
                .unwrap_err();
        assert!(matches!(err, CryptoError::TamperDetected(0)));

        let mut bad_mac = r1.clone();
        bad_mac.mac[0] ^= 0x01;
        let err = verify_chain(&root_key, &[(r0.clone(), b0), (bad_mac, b1)]).unwrap_err();
        assert!(matches!(err, CryptoError::TamperDetected(1)));

        let err = verify_chain(&root_key, &[(r1, b1), (r0, b0)]).unwrap_err();
        assert!(matches!(
            err,
            CryptoError::SequenceMismatch { expected: 0, got: 1 }
        ));
    }

    #[test]
    fn debug_is_redacted() {
        let root_key = [0xCD; 32];
        let ratchet = LogRatchet::try_new(&root_key).expect("ratchet init failed");
        let dbg = format!("{ratchet:?}");
        assert!(dbg.contains("[REDACTED]"));
        assert!(!dbg.contains("205"));
    }
}