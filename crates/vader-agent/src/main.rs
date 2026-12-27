use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use vader_core::PolicyAuthority;
use vader_crypto::LogRatchet;
use vader_events::{EventCategory, SecurityEvent, Severity};

#[tokio::main]
async fn main() {
    let _authority = PolicyAuthority::claim_once()
        .expect("FATAL: PolicyAuthority already claimed");

    let (tx, mut rx) = mpsc::channel::<SecurityEvent>(1024);
    let dropped_events = AtomicU64::new(0);

    //Simulation
    let event = SecurityEvent::new(EventCategory::Process, Severity::Info, 1);
    if tx.try_send(event).is_err() {
        dropped_events.fetch_add(1, Ordering::Relaxed);
    }
    drop(tx);

    let mut ratchet = LogRatchet::new([0x42; 32]);
    while let Some(ev) = rx.recv().await {
        let bytes = serde_json::to_vec(&ev).expect("event serialization failed");
        let sealed = ratchet.seal_batch(&bytes);
        println!(
            "[vader-agent] sealed seq={} event_id={} dropped={}",
            sealed.sequence,
            ev.event_id,
            dropped_events.load(Ordering::Relaxed)
        );
    }
}