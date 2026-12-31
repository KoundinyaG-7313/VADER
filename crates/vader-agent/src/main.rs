use tokio::sync::mpsc;
use vader_core::PolicyAuthority;
use vader_crypto::LogRatchet;
use vader_events::{SecurityEvent};
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

mod hardening;

mod proc_collector;
use std::sync::Arc;
use std::time::Duration;

///generate CG keys
fn generate_boot_key() -> [u8; 32] {
    let mut key = [0u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut key))
        .expect("FATAL: failed to read entropy from /dev/urandom");
    key
}

#[tokio::main(flavor = "current_thread")]
async fn main() {
    hardening::harden_process().expect("FATAL: process hardening failed");

    let _authority = PolicyAuthority::claim_once()
        .expect("FATAL: PolicyAuthority already claimed");

    let (tx, mut rx) = mpsc::channel::<SecurityEvent>(1024);
    let dropped_events = Arc::new(AtomicU64::new(0));

    let shutdown = Arc::new(AtomicBool::new(false));

    //Simulation
    let collector_dropped = Arc::clone(&dropped_events);
    let collector_shutdown = Arc::clone(&shutdown);
    let collector_handle = std::thread::spawn(move || {
        proc_collector::run_proc_collector(
            tx,
            collector_dropped,
            collector_shutdown,
            Duration::from_millis(250),
        );
    });

    //use generated keys instead of hardcoded keys
    let boot_key = hardening::SecureKey::generate().expect("FATAL: CSPRNG failed");
    let mut ratchet = LogRatchet::try_new(boot_key.as_bytes())
        .expect("LogRatchet initialization failed");
    drop(boot_key); //immedieately zeroize to unlock temporary seed copy

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                println!("\n[vader-agent] shutdown signal received, draining queue...");
                shutdown.store(true, Ordering::Relaxed);
                break;
            }
            Some(ev) = rx.recv() => {
                let bytes = serde_json::to_vec(&ev).expect("event serialization failure");
                let sealed = ratchet.seal_batch(&bytes).expect("ratchet seal_batch failed");
                let (pid, ppid, euid) = ev.process.as_ref().map_or((0,0,0), |p| {
                    (p.identity.pid, p.ppid, p.euid)
                });

                println!(
                    "[vader-agent] sealed seq={} pid={} ppid={} uid={} dropped={}",
                    sealed.sequence,
                    pid,
                    ppid,
                    euid,
                    dropped_events.load(Ordering::Relaxed)
                );
            }
        }
    }

    while let Ok(ev) = rx.try_recv() {
        let bytes = serde_json::to_vec(&ev).expect("event serialization failed");
        let sealed = ratchet.seal_batch(&bytes).expect("ratchet seal_batch failed");        let (pid, ppid, euid) = ev.process.as_ref().map_or((0,0,0), |p| {
            (p.identity.pid, p.ppid, p.euid)
        });
        println!(
            "[vader-agent] sealed seq={} pid={} ppid={} uid={} dropped={}",
            sealed.sequence, pid, ppid, euid, dropped_events.load(Ordering::Relaxed)
        );
    }

    let _ = collector_handle.join();
    println!("[vader-agent] clean shutdown complete.");
}