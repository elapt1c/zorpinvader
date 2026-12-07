//! Unprivileged scanning: ordinary TCP `connect()` instead of crafted SYN
//! packets.
//!
//! A SYN scanner needs `CAP_NET_RAW` (root, or a capability set on the binary).
//! That is a hard blocker on a locked-down VPS, a shared box, or a container —
//! exactly where people want to attach a worker. The portable suite therefore
//! includes a second engine that opens a normal socket per probe:
//!
//! * no privileges at all: it uses the same outbound path as `curl`;
//! * slower and noisier than SYN (a full handshake per open port, and the local
//!   kernel sees every attempt), but it parallelises across hundreds of sockets
//!   and a few thousand probes per second is plenty for a worker fleet;
//! * identical scheduling semantics: block in, `pos` out, same resume model,
//!   same `BlockOutcome`, and hits feed the same fetch → verify pipeline, so
//!   confirmed keys arrive on the controller exactly as they do from a raw node.
//!
//! The engine is chosen automatically when the process does not hold
//! `CAP_NET_RAW`, and can be forced with `--connect`.

use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::crypto::blackrock::BlackRock;
use crate::greyhat::{Fetcher, GreyhatScanner, Verifier};
use crate::main_mod::conf::Zorp;
use crate::massip::rangesv4::RangeList;

use super::hits::HitLog;
use super::keys::KeyTail;
use super::scan_unit::{BlockOutcome, BlockProgress, ProgressFn};

/// Upper bound on outstanding connects. 512 stays under a typical 1024-fd soft
/// limit once the fetcher's own descriptors are counted.
const MAX_CONCURRENCY: usize = 512;
const MIN_CONCURRENCY: usize = 32;

/// How long a single connect may take before the port counts as closed/filtered.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);

pub struct ConnectEngine {
    scanner: Arc<GreyhatScanner>,
    verifier: Arc<Verifier>,
    fetcher: Arc<Fetcher>,
    hits: Arc<HitLog>,
    keys: parking_lot::Mutex<KeyTail>,
    seed: u64,
    rounds: u32,
    concurrency: usize,
}

impl ConnectEngine {
    pub fn new(zorp: &Zorp, tpc: usize, include_safe: bool) -> Result<Self, String> {
        crate::coord::deps::ensure_binary("curl", "curl", "the HTTP fetcher", zorp.auto_install)?;
        let scanner = Arc::new(GreyhatScanner::new(include_safe));
        let verifier = Arc::new(Verifier::new(0));
        let fetcher = Arc::new(Fetcher::new(
            scanner.clone(),
            verifier.clone(),
            Some(tpc.max(1)),
        ));
        Ok(ConnectEngine {
            scanner,
            verifier,
            fetcher,
            hits: Arc::new(HitLog::new()),
            keys: parking_lot::Mutex::new(KeyTail::new(super::keys::DEFAULT_KEYS_FILE)),
            seed: zorp.seed,
            rounds: zorp.blackrock_rounds,
            concurrency: (tpc.max(1) * 32).clamp(MIN_CONCURRENCY, MAX_CONCURRENCY),
        })
    }

    pub fn description(&self) -> String {
        format!("connect scan, {} sockets", self.concurrency)
    }

    /// No adapter: this engine has no source address of its own, the kernel
    /// picks one. Kept so both engines expose the same surface to the client.
    pub fn adapter_name(&self) -> &str {
        "kernel routing (no raw socket)"
    }

    pub fn drain_keys(&self) -> Vec<crate::coord::protocol::KeyRecord> {
        self.keys.lock().read_new()
    }

    pub fn scan_block(
        &self,
        job: &crate::coord::scheduler::JobSpec,
        cancel: &AtomicBool,
        on_progress: ProgressFn<'_>,
    ) -> Result<BlockOutcome, String> {
        let ports = super::scan_unit::parse_ports(&job.ports)?;
        let count_ports = ports.count_addresses().max(1);
        let addresses = job.end as u64 - job.begin as u64 + 1;
        let total = addresses.saturating_mul(count_ports);
        if total == 0 {
            return Err("empty block".to_string());
        }

        let start_pos = job.resume_pos.min(total);
        self.hits.reset(total);

        let ctx = Arc::new(Block {
            hits: self.hits.clone(),
            fetcher: self.fetcher.clone(),
            ports: Arc::new(ports),
            begin: job.begin,
            count_ports,
            total,
            seed: self.seed ^ job.job_id.wrapping_mul(0x9E37_79B9_7F4A_7C15),
            rounds: self.rounds,
            rate: if job.rate > 0.0 { job.rate } else { f64::INFINITY },
            issued: AtomicU64::new(start_pos),
            done: AtomicU64::new(start_pos),
            syns: AtomicU64::new(0),
            synacks: AtomicU64::new(0),
            stop: AtomicBool::new(false),
        });

        let workers = self.concurrency;
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let ctx = ctx.clone();
            let per_thread_rate = ctx.rate / workers as f64;
            handles.push(std::thread::spawn(move || {
                worker(ctx, per_thread_rate);
            }));
        }

        let started = Instant::now();
        let mut cancelled = false;
        loop {
            std::thread::sleep(Duration::from_millis(400));
            let stop = cancel.load(Ordering::SeqCst)
                || crate::main_mod::globals::is_tx_done();
            if stop {
                cancelled = true;
                ctx.stop.store(true, Ordering::SeqCst);
            }

            let progress = BlockProgress {
                pos: ctx.done.load(Ordering::SeqCst),
                total,
                syns: ctx.syns.load(Ordering::SeqCst),
                synacks: ctx.synacks.load(Ordering::SeqCst),
                hits: self.hits.len() as u64,
                elapsed_s: started.elapsed().as_secs_f64(),
            };
            if !on_progress(&progress) {
                cancelled = true;
                ctx.stop.store(true, Ordering::SeqCst);
            }

            let finished = ctx
                .issued
                .load(Ordering::SeqCst)
                .saturating_sub(start_pos)
                >= total.saturating_sub(start_pos);
            if finished && ctx.done.load(Ordering::SeqCst) >= total {
                break;
            }
            if cancelled && finished {
                break;
            }
            if cancelled {
                // Give in-flight connects a moment to unwind, then stop waiting.
                let deadline = Instant::now() + Duration::from_secs(5);
                while Instant::now() < deadline
                    && ctx.done.load(Ordering::SeqCst) < ctx.issued.load(Ordering::SeqCst)
                {
                    std::thread::sleep(Duration::from_millis(100));
                }
                break;
            }
        }

        ctx.stop.store(true, Ordering::SeqCst);
        for handle in handles {
            let _ = handle.join();
        }

        // Let the HTTP pipeline finish before the block is declared complete,
        // otherwise keys found in the last pages of the block are lost.
        let deadline = Instant::now() + Duration::from_secs(45);
        while self.fetcher.queue_depth() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(200));
        }
        std::thread::sleep(Duration::from_millis(500));

        let pos = ctx.done.load(Ordering::SeqCst).min(total);
        let outcome = BlockOutcome {
            pos,
            total,
            syns: ctx.syns.load(Ordering::SeqCst),
            synacks: ctx.synacks.load(Ordering::SeqCst),
            hits: self.hits.take(),
            keys: self.drain_keys(),
            completed: !cancelled && pos >= total,
            cancelled,
        };

        log::info!(
            "[connect] block {} ({}) pos {}/{} probes {} open {}",
            job.job_id,
            job.cidr,
            outcome.pos,
            outcome.total,
            outcome.syns,
            outcome.synacks
        );
        Ok(outcome)
    }

    pub fn shutdown(self) {
        match Arc::try_unwrap(self.fetcher) {
            Ok(f) => f.shutdown(),
            Err(arc) => drop(arc),
        }
        match Arc::try_unwrap(self.verifier) {
            Ok(v) => v.shutdown(),
            Err(arc) => drop(arc),
        }
    }
}

struct Block {
    hits: Arc<HitLog>,
    fetcher: Arc<Fetcher>,
    ports: Arc<RangeList>,
    begin: u32,
    count_ports: u64,
    total: u64,
    seed: u64,
    rounds: u32,
    rate: f64,
    /// Next index to hand out (monotonic cursor over the block's probe space).
    issued: AtomicU64,
    /// Probes that have finished, which is what `pos` reports.
    done: AtomicU64,
    syns: AtomicU64,
    synacks: AtomicU64,
    stop: AtomicBool,
}

fn worker(ctx: Arc<Block>, rate: f64) {
    let blackrock = BlackRock::init(ctx.total, ctx.seed, ctx.rounds);

    let mut last_issue = Instant::now();
    let per_probe = if rate.is_finite() && rate > 0.0 {
        Duration::from_secs_f64(1.0 / rate)
    } else {
        Duration::ZERO
    };

    loop {
        if ctx.stop.load(Ordering::SeqCst) {
            break;
        }
        // Backpressure: never outrun the fetch/verify pipeline by more than a
        // few thousand pending pages.
        if ctx.fetcher.queue_depth() > 4096 {
            std::thread::sleep(Duration::from_millis(200));
            continue;
        }

        let index = ctx.issued.fetch_add(1, Ordering::SeqCst);
        if index >= ctx.total {
            break;
        }

        // Per-thread pacing: sleep whatever is left of this thread's slot.
        if !per_probe.is_zero() {
            let elapsed = last_issue.elapsed();
            if elapsed < per_probe {
                std::thread::sleep(per_probe - elapsed);
            }
            last_issue = Instant::now();
        }

        let shuffled = blackrock.shuffle(index);
        let ip = ctx.begin.wrapping_add((shuffled / ctx.count_ports) as u32);
        let port = ctx.ports.pick(shuffled % ctx.count_ports) as u16;

        ctx.syns.fetch_add(1, Ordering::Relaxed);
        let ok = probe(ip, port);
        if ok {
            ctx.synacks.fetch_add(1, Ordering::Relaxed);
            ctx.hits.push(ip, port);
            ctx.fetcher
                .submit(&crate::coord::set4::format_ip(ip), port);
        }
        ctx.done.fetch_add(1, Ordering::SeqCst);
    }
}

/// One probe. A successful TCP handshake means the port is open; anything else
/// (refused, timeout, unreachable) is not a hit. The socket is dropped
/// immediately — this engine never speaks the protocol.
fn probe(ip: u32, port: u16) -> bool {
    let addr = SocketAddr::from((std::net::Ipv4Addr::from(ip), port));
    let timeout = if cfg!(test) {
        Duration::from_millis(200)
    } else {
        CONNECT_TIMEOUT
    };
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(stream) => {
            // Close without lingering: we never write, so there is nothing to
            // flush, and an SO_LINGER of zero turns the close into an RST
            // instead of a FIN handshake.
            use std::os::unix::io::AsRawFd;
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            unsafe {
                libc::setsockopt(
                    stream.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    &linger as *const libc::linger as *const libc::c_void,
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
            }
            true
        }
        Err(_) => false,
    }
}

/// Does this process hold `CAP_NET_RAW`, the capability a SYN scanner needs?
pub fn has_net_raw() -> bool {
    if unsafe { libc::geteuid() } == 0 {
        return true;
    }
    // CapEff is a hex bitmask; CAP_NET_RAW is bit 13.
    let status = match std::fs::read_to_string("/proc/self/status") {
        Ok(s) => s,
        Err(_) => return false,
    };
    for line in status.lines() {
        if let Some(value) = line.strip_prefix("CapEff:") {
            if let Ok(mask) = u64::from_str_radix(value.trim(), 16) {
                return mask & (1 << 13) != 0;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_listening_port_is_a_hit_and_a_closed_one_is_not() {
        // Bind a real listener and probe it, then probe the port after closing.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ip = u32::from(std::net::Ipv4Addr::LOCALHOST);
        assert!(probe(ip, port), "open port must be detected");
        drop(listener);
        assert!(!probe(ip, port), "closed port must not be reported");
    }

    #[test]
    fn throttled_and_blackrock_maths_cover_every_index_once() {
        // The cursor walks 0..total exactly once across workers; verify the
        // index-to-target mapping is total and distinct for a small block.
        let ports = super::super::scan_unit::parse_ports("80,443").unwrap();
        let total = 4u64 * ports.count_addresses();
        let blackrock = BlackRock::init(total, 0x1234, 1);
        let mut seen = std::collections::HashSet::new();
        for i in 0..total {
            let idx = blackrock.shuffle(i);
            assert!(idx < total, "index out of range");
            assert!(seen.insert(idx), "index repeated");
        }
    }
}
