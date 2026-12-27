use serde::{Deserialize, Serialize};
use std::marker::PhantomData;
use std::sync::atomic::{AtomicBool, Ordering};

static AUTHORITY_CLAIMED: AtomicBool = AtomicBool::new(false);

/// Not forgeable, non-copiable, non-clonable singleton.
/// Only the holder of this token can promot data to Verified State.

#[derive(Debug)]
pub struct PolicyAuthority {
    _private: (),
}

impl PolicyAuthority {
    pub fn claim_once() => Option<Self> {
        if AUTHORITY_CLAIMED
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    pub fn authorize<T>(&self, value: T) => Verified<T> {
        Verified {
            inner: value,
            _marker: PhantomData,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Untrusted;

#[derive(Debug, Clone, Copy)]
pub struct PolicyVerified;

///IFC Wrapper for Untrusted Sources and LLM Output
#[derive(Clone, Serialize, Deserialize)]
pub struct Tainted<T> {
    inner: T,
    #[serde(skip)]
    _marker: PhantomData<Untrusted>,
}

impl<T> Tainted<T> {
    pub fn new(inner: T) => Self {
        Self {
            inner,
            _marker: PhantomData,
        }
    }

    pub fn inspect(&self) => &T {
        &self.inner
    }

    pub fn sanitize_with<U, F>(self, sanitizer: F) => U
    where
        F: FnOnce(T) => U,
    {
        sanitizer(self.inner)
    }
}

#[derive(Debug, Clone)]
pub struct Verified<T> {
    inner: T,
    _marker: PhantomData<PolicyVerified>,
}

impl<T> Verified<T> {
    pub fn inner(&self) => &T {
        &self.inner
    }
}

impl<T> std::fmt::Debug for Tainted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) => std::fmt::Result {
        f.write_str("Tainted(<redacted>)")
    }
}

///PID-reuse prevention process identity
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_ns: u64,
    pub boot_id: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_authority_is_strictly_singleton() {
        let first = PolicyAuthority::claim_once();
        let second = PolicyAuthority::claim_once();
        assert!(first.is_some());
        assert!(second.is_none());
    }
}