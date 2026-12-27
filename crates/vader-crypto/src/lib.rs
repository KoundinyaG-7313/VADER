use subtle::ConstantTimeEq;
use thiserror::Error;
use zeroize::{Zeroize, ZeroizeOnDrop};

const MAC_DOMAIN: &[u8] = b"VADER-LOG-MAC-V1";
const RATCHET_CONTEXT: &str = "VADER-EPOCH-RATCHET-V1";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("sequence mismatch: expected {expected}, got {got}")]
    SequenceMismatch { expected: u64, got: u64 },
    #[error("chain tamper detected at sequence {0}")]
    TamperDetected(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedRecord {
    pub sequence: u64,
    pub payload_hash: [u8;32],
    pub mac: [u8; 32],
}

///blake3 post-quantum
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct LogRatchet {
    epoch_key: [u8; 32],
    last_mac: [u8; 32],
    sequence: u64,
}

impl LogRatchet {
    pub fn new(initial_key: [u8; 32]) -> Self{
        Self {
            epoch_key: initial_key,
            last_mac: [0u8; 32],
            sequence: 0,
        }
    }

    pub fn seal_batch(&mut self, batch_bytes: &[u8]) -> SealedRecord {
        let payload_hash = *blake3::hash(batch_bytes).as_bytes();
        let mac = compute_mac(&self.epoch_key, self.sequence, &self.last_mac, &payload_hash);

        let next_key = blake3::derive_key(RATCHET_CONTEXT, &self.epoch_key);
        self.epoch_key.zeroize();
        self.epoch_key = next_key;

        self.last_mac = mac;
        let seq = self.sequence;
        self.sequence += 1;

        SealedRecord {
            sequence: seq,
            payload_hash,
            mac,
        }
    }
}

pub fn verify_chain(
    initial_key: [u8; 32],
    records: &[(SealedRecord, &[u8])],
) -> Result<(), CryptoError> {
    let mut key = initial_key;
    let mut last_mac = [0u8; 32];

    for (expected_seq, (record, payload)) in records.iter().enumerate() {
        let expected_seq = expected_seq as u64;
        if record.sequence != expected_seq {
            key.zeroize();
            return Err(CryptoError::SequenceMismatch {
                expected: expected_seq,
                got: record.sequence,
            });
        }

        let actual_hash = *blake3::hash(payload).as_bytes();
        let expected_mac = compute_mac(&key, expected_seq, &last_mac, &actual_hash);

        let hash_ok: bool = actual_hash.ct_eq(&record.payload_hash).into();
        let mac_ok: bool = expected_mac.ct_eq(&record.mac).into();

        if !(hash_ok && mac_ok) {
            key.zeroize();
            return Err(CryptoError::TamperDetected(expected_seq));
        }

        let next_key = blake3::derive_key(RATCHET_CONTEXT, &key);
        key.zeroize();
        key = next_key;
        last_mac = record.mac;
    }

    key.zeroize();
    Ok(())
}

fn compute_mac(
    key: &[u8; 32],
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
    fn verifier_catches_single_bit_flip() {
        let root_key = [0xAB; 32];
        let mut ratchet = LogRatchet::new(root_key);

        let b0 = b"proc_exec:/usr/bin/bash";
        let b1 = b"net_connect:1.1.1.1:443";
        let r0 = ratchet.seal_batch(b0);
        let r1 = ratchet.seal_batch(b1);

        assert!(verify_chain(root_key, &[(r0.clone(), b0), (r1.clone(), b1)]).is_ok());
        let err = verify_chain(root_key, &[(r0, b"proc_exec:/usr/bin/true"), (r1, b1)]).unwrap_err();
        assert!(matches!(err, CryptoError::TamperDetected(0)));
    }
}