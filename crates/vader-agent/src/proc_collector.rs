use std::collections::HashSet;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::{Duration, Instant};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use tokio::sync::mpsc;
use vader_core::{ProcessIdentity, Tainted};
use vader_events::{EventCategory, ProcessContext, SecurityEvent, Severity};

///Reads the Kernel's boot UUID.
///Will fall back to "unknown-boot" if unreadable UUIDs exist.
pub fn read_boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown-boot".to_string())
}

///parses the pid stat safely by appending the ")", will return (ppid, start_time_ticks)
fn parse_stat(stat_contents: &str) -> Option<(u32, u64)> {
    let close_paren = stat_contents.rfind(')')?;
    let after_comm = stat_contents.get(close_paren + 2..)?;
    let fields: Vec<&str> = after_comm.split_whitespace().collect();

    /// after comm (field 2), index0 is state (field 3)
    /// index 1 -> field 4 (ppid)
    /// index 19 -> field 22 (starttime in clock ticks)
    let ppid = fields.get(1)?.parse::<u32>().ok()?;
    let start_ticks = fields.get(19)?.parse::<u64>().ok()?;
    Some((ppid, start_ticks))
}

/// reads single process snapshots from /proc/<pid>
fn read_process(pid: u32, boot_id: &str) -> Option<ProcessContext> {
    let proc_dir = format!("/proc/{pid}");
    let meta = fs::metadata(&proc_dir).ok()?;
    let uid = meta.uid();

    let stat_str = fs::read_to_string(format!("{proc_dir}/stat")).ok()?;
    let (ppid, start_ticks) = parse_stat(&stat_str)?;

    ///disable unprivileged runs to read the /proc/<pid>/exe and treat it as "None" rather than failing the read
    let executable = fs::read_link(format!("{proc_dir}/exe"))
        .ok()
        .map(|p| Tainted::new(p.to_string_lossy().into_owned()));

    Some(ProcessContext {
        identity: ProcessIdentity {
            pid,
            start_time_ticks: start_ticks,
            boot_id: boot_id.to_string(),
        },
        ppid,
        ruid: uid,
        euid: uid,
        suid: uid,
        fsuid:uid,
        executable,
    })
}

//scan /proc to return all visible processes
pub fn snapshot_processes(boot_id: &str) -> Vec<ProcessContext> {
    let Ok(entries) = fs::read_dir(Path::new("/proc")) else {
        return Vec::new();
    };

    let mut procs = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            return Vec::new();
        };
        let Ok(pid) = name_str.parse::<u32>() else {
            continue;
        };
        if let Some(ctx) = read_process(pid, boot_id) {
            procs.push(ctx);
        }
    }
    procs
}

///poll procs on fixed interval and emit Security Events for new processes
pub fn run_proc_collector(
    tx: mpsc::Sender<SecurityEvent>,
    dropped_events: std::sync::Arc<std::sync::atomic::AtomicU64>,
    shutdown: Arc<AtomicBool>,
    poll_interval: Duration,
) {
    let boot_id = read_boot_id();
    let start_instant = Instant::now();

    //fit baseline with already existing processes so we only send new ones
    let  mut seen: HashSet<ProcessIdentity> = snapshot_processes(&boot_id)
        .into_iter()
        .map(|p| p.identity)
        .collect();

    println!(
        "[vader-agent] /proc collector active (boot_id={}, baseline_procs=={})",
        boot_id,
        seen.len()
    );

   while !shutdown.load(Ordering::Relaxed) {
        std::thread::sleep(poll_interval);
        if shutdown.load(Ordering::Relaxed) {
            break;
        }
        
        let current_procs = snapshot_processes(&boot_id);
        let mut current_ids = HashSet::with_capacity(current_procs.len());

        for proc_ctx in current_procs {
            let id = proc_ctx.identity.clone();
            current_ids.insert(id.clone());

            if !seen.contains(&id) {
                let monotonic_ns = start_instant.elapsed().as_nanos() as u64;
                let mut ev = SecurityEvent::new(EventCategory::Process, Severity::Info, monotonic_ns);
                ev.process = Some(proc_ctx);

                if tx.try_send(ev).is_err() {
                    dropped_events.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        //Replacing seen with current IDs so that there are no deadahh memory leaks
        seen = current_ids;
   }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stat_handles_spaces_and_parens_in_comm() {
        // Fake /proc/pid/stat where comms contain spaces and parentheses
        let sample = "6969 hehe (evil ) (proc) S 1000 4242 4242 0 -1 4194304 1 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
        let (ppid, start_ticks) = parse_stat(sample).expect("failed to parse stat");
        assert_eq!(ppid, 1000);
        assert_eq!(start_ticks, 987654);
    }
}