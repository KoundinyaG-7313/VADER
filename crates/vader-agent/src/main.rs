use std::sync::atomic::{AtomicU64, Ordering};
use tokio::sync::mpsc;
use vader_core::PolicyAuthority;
use vader_crypto::LogRatchet;
use vader_events::{SecurityEvent};

mod proc_collector;
use std::sync::Arc;
use std::sync::Duration;

#[tokio::main]
async fn main() {
    let _authority = PolicyAuthority::claim_once()
        .expect("FATAL: PolicyAuthority already claimed");

    let (tx, mut rx) = mpsc::channel::<SecurityEvent>(1024);
    let dropped_events = Arc::new(AtomicU64::new(0));

    //Simulation
    let event = SecurityEvent::new(EventCategory::Process, Severity::Info, 1);
    let collectore_dropped = Arc::clone(&dropped_events);
    tokio::spawn(async move {
        proc_collector::run_proc_collector(tx, collector_dropped, Duration::from_millis(250)).await;
    })

    let mut ratchet = LogRatchet::new([0x42; 32]);
    println!("[vader-agent] watching for new processes... (press Ctrl+C to stop)");

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_C => {
                println!("\n[vader-agent] shutdown signal received.");
                break;
            }
            Some(ev) = rx.recv() => {
                let bytes = serde_json::to_vec(&ev).expect("event serialization failure");
                let sealed = ratchet.seal_batch(&bytes);

                let (pid, ppid, uid) = ev.process.as_ref().map_or((0,0,0), |p| {
                    (p.identity.pid, p.ppid, p.uid)
                });

                println!(
                    "[vader-agent] sealed seq={} pid={} uid={} dropped={}",
                    sealed.sequence,
                    pid,
                    ppid,
                    uid,
                    dropped_events.load(Ordering::Relaxed)
                );
            }
        }
    }
}