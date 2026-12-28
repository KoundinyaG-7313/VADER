#![forbid(unsafe_code)]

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
    #[must_use]
    pub fn claim_once() -> Option<Self> {
        if AUTHORITY_CLAIMED
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            Some(Self { _private: () })
        } else {
            None
        }
    }

    #[must_use]
    pub fn authorize<T>(&self, value: T) -> Verified<T> {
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
#[serde(deny_unknown_fields)]
pub struct Tainted<T> {
    inner: T,
    #[serde(skip)]
    _marker: PhantomData<Untrusted>,
}

impl<T> Tainted<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner,
            _marker: PhantomData,
        }
    }

    /// Read-only, raw untrusted text shouldn't be written to logs and terminals

    pub fn inspect(&self) -> &T {
        &self.inner
    }

    pub fn sanitize_with<U, F>(self, sanitizer: F) -> U
    where
        F: FnOnce(T) -> U,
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
    pub fn inner(&self) -> &T {
        &self.inner
    }
}

impl<T> std::fmt::Debug for Tainted<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Tainted(<redacted>)")
    }
}

///Escapes control chars and Unicode, caps output len
pub fn sanitize_display_text(input: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let mut out = String::new();
    let mut count = 0usize;

    for ch in input.chars() {
        if count >= max_chars {
            out.push_str("...");
            break;
        }
        let is_bidi_or_format = matches!(
            ch,
            '\u{061C}'
                | '\u{200E}'
                | '\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2066}'..='\u{2069}'
        );
        if ch.is_control() || is_bidi_or_format {
            let esc = format!("\\u{{{:x}}}", ch as u32);
            let esc_len = esc.chars().count();
            if count.saturating_add(esc_len) > max_chars {
                out.push_str("...");
                break;
            }
            out.push_str(&esc);
            count += esc_len;
        } else {
            out.push(ch);
            count += 1;
        }
    }
    out
}

///PID-reuse prevention process identity
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessIdentity {
    pub pid: u32,
    pub start_time_ticks: u64,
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

    #[test]
    fn sanitize_display_text_neutralizes_escape_and_truncates() {
        let dirty = "ok\\u{1b}[31m\\u{a}\\u{d}\\u{202e}evil";
        assert_eq!(
            sanitize_display_text(dirty, 64),
            "ok\\u{1b}[31m\\u{a}\\u{d}\\u{202e}evil"
        );
        assert_eq!(sanitize_display_text("abcdef", 3), "abc...");
        assert_eq!(sanitize_display_text("abcdef", 0), "");
    }
}