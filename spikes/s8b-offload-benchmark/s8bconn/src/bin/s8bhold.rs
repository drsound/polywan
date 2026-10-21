//! S8b Q4–Q7 workload: many long-lived paced flows and their echo server.
//!
//!   s8bhold serve ADDR:PORT
//!       TCP: every connection echoes what it reads until the peer closes.
//!       UDP: one socket on the same port echoes every datagram to its sender.
//!   s8bhold client ADDR:PORT --tcp N --udp M --rate R --duration SECS --size BYTES [--open-rate CPS] [--flows FILE]
//!       opens N TCP connections and M connected UDP sockets (CPS per second,
//!       default 500, so the server's accept queue never overflows), then every
//!       flow sends one message of BYTES (at least 8) R times per second on its
//!       own fixed schedule (phases spread over the period) and waits for its
//!       echo, until SECS after the start. TCP: a failed or timed-out (5 s) read
//!       or write ends the flow as failed. UDP: every message carries a sequence
//!       number; an echo not received within 1 s counts as lost, a late or
//!       duplicate echo is discarded. Prints one JSON line: TCP flows, failed
//!       flows and exchanges; UDP flows, sent, received, lost; the exchange
//!       latency (p50, p99, max, in ms) over every completed exchange; the time
//!       at which every flow was open (open_s). A send whose time has passed by
//!       more than one period is skipped, never caught up (counted as late), and
//!       no exchange starts at or after the end. --burst N: the first N
//!       messages 100 ms apart (from 100 ms after the opens), then the
//!       schedule (S8b Q7: a sparse flow accelerated before it goes quiet).
//!       --flows FILE: one line per
//!       flow, "PROTO LOCAL_ADDR LOCAL_PORT", written once every flow is open.
//!       --seconds FILE: per wall-clock second (realtime, floor of the epoch),
//!       "EPOCH TCP_EXCH UDP_SENT UDP_RECV UDP_LOST LATE", each event counted
//!       in the second it happened (an exchange when its echo arrived, a UDP
//!       datagram when sent, a loss at its timeout), so that a measurement
//!       window counts only the seconds wholly inside it.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const STACK: usize = 128 * 1024;

fn usage() -> ! {
    eprintln!(
        "usage: s8bhold serve ADDR:PORT\n       s8bhold client ADDR:PORT --tcp N --udp M --rate R --duration SECS --size BYTES [--open-rate CPS] [--burst N] [--flows FILE] [--seconds FILE]"
    );
    std::process::exit(2)
}

fn spawn<F: FnOnce() -> T + Send + 'static, T: Send + 'static>(f: F) -> thread::JoinHandle<T> {
    thread::Builder::new().stack_size(STACK).spawn(f).unwrap_or_else(|e| {
        eprintln!("spawn: {e}");
        std::process::exit(1)
    })
}

fn serve(addr: SocketAddr) {
    let udp = UdpSocket::bind(addr).unwrap_or_else(|e| {
        eprintln!("bind udp {addr}: {e}");
        std::process::exit(1)
    });
    spawn(move || {
        let mut buf = [0u8; 65536];
        loop {
            if let Ok((n, peer)) = udp.recv_from(&mut buf) {
                let _ = udp.send_to(&buf[..n], peer);
            }
        }
    });
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("bind tcp {addr}: {e}");
        std::process::exit(1)
    });
    for stream in listener.incoming() {
        let Ok(mut s) = stream else { continue };
        spawn(move || {
            let _ = s.set_nodelay(true);
            let mut buf = [0u8; 4096];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 || s.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }
}

#[derive(Default)]
struct Stats {
    udp: bool,
    failed: bool,
    exch: u64,
    sent: u64,
    recv: u64,
    lost: u64,
    late: u64,
    lat: Vec<f32>,
}

/// Per-second event counts, indexed by whole realtime seconds since `epoch0`.
struct Bins {
    epoch0: u64,
    t0: Instant,
    sys0: f64,
    v: Vec<[AtomicU64; 5]>,
}

const TCP_EXCH: usize = 0;
const UDP_SENT: usize = 1;
const UDP_RECV: usize = 2;
const UDP_LOST: usize = 3;
const LATE: usize = 4;

impl Bins {
    fn new(t0: Instant, secs: f64) -> Bins {
        let sys0 = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
        let n = secs.ceil() as usize + 3;
        Bins { epoch0: sys0.floor() as u64, t0, sys0, v: (0..n).map(|_| Default::default()).collect() }
    }
    fn add(&self, k: usize, n: u64) {
        let now = self.sys0 + self.t0.elapsed().as_secs_f64();
        let i = (now.floor() as u64).saturating_sub(self.epoch0) as usize;
        if let Some(b) = self.v.get(i) {
            b[k].fetch_add(n, Ordering::Relaxed);
        }
    }
    fn dump(&self) -> String {
        let mut out = String::new();
        for (i, b) in self.v.iter().enumerate() {
            let c: Vec<u64> = b.iter().map(|x| x.load(Ordering::Relaxed)).collect();
            out.push_str(&format!("{} {} {} {} {} {}\n", self.epoch0 + i as u64, c[0], c[1], c[2], c[3], c[4]));
        }
        out
    }
}

enum Flow {
    Tcp(TcpStream),
    Udp(UdpSocket),
}

fn open(addr: SocketAddr, tcp: bool) -> std::io::Result<Flow> {
    if tcp {
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(5)))?;
        Ok(Flow::Tcp(s))
    } else {
        let local: SocketAddr = if addr.is_ipv4() { "0.0.0.0:0" } else { "[::]:0" }.parse().unwrap();
        let s = UdpSocket::bind(local)?;
        s.connect(addr)?;
        s.set_read_timeout(Some(Duration::from_secs(1)))?;
        Ok(Flow::Udp(s))
    }
}

/// One flow's schedule: a message every `period`, first at `first`, none at or after `end`.
fn run(flow: Flow, first: Instant, period: Duration, end: Instant, size: usize, burst: u32, bins: &Bins) -> Stats {
    let mut st = Stats { udp: matches!(flow, Flow::Udp(_)), ..Stats::default() };
    let mut msg = vec![0x5au8; size];
    let mut buf = vec![0u8; size.max(65536)];
    let mut due = first;
    let mut seq: u64 = 0;
    while due < end {
        let now = Instant::now();
        if due > now {
            thread::sleep(due - now);
        }
        let t0 = Instant::now();
        if t0 >= end {
            break;
        }
        seq += 1;
        msg[..8].copy_from_slice(&seq.to_be_bytes());
        match &flow {
            Flow::Tcp(s) => {
                let mut s = s;
                if s.write_all(&msg).is_err() || s.read_exact(&mut buf[..size]).is_err() {
                    st.failed = true;
                    return st;
                }
                st.exch += 1;
                bins.add(TCP_EXCH, 1);
                st.lat.push(t0.elapsed().as_secs_f32() * 1000.0);
            }
            Flow::Udp(s) => {
                st.sent += 1;
                bins.add(UDP_SENT, 1);
                if s.send(&msg).is_ok() {
                    // Wait for this message's echo; discard late echoes of earlier ones.
                    let deadline = t0 + Duration::from_secs(1);
                    loop {
                        match s.recv(&mut buf) {
                            Ok(n) if n >= 8 && buf[..8] == seq.to_be_bytes() => {
                                st.recv += 1;
                                st.exch += 1;
                                bins.add(UDP_RECV, 1);
                                st.lat.push(t0.elapsed().as_secs_f32() * 1000.0);
                                break;
                            }
                            Ok(_) if Instant::now() < deadline => continue,
                            _ => {
                                st.lost += 1;
                                bins.add(UDP_LOST, 1);
                                break;
                            }
                        }
                    }
                } else {
                    st.lost += 1;
                    bins.add(UDP_LOST, 1);
                }
            }
        }
        // the first `burst` messages 100 ms apart, then the schedule's period
        due += if seq < u64::from(burst) { Duration::from_millis(100) } else { period };
        // A missed slot is skipped, never caught up.
        let now = Instant::now();
        if now > due + period {
            let missed = ((now - due).as_secs_f64() / period.as_secs_f64()).floor() as u32;
            due += period * missed;
            st.late += u64::from(missed);
            bins.add(LATE, u64::from(missed));
        }
    }
    if let Flow::Tcp(s) = &flow {
        let _ = s.shutdown(Shutdown::Write);
        let mut rest = [0u8; 1];
        let mut s = s;
        let _ = s.read(&mut rest);
    }
    st
}

#[allow(clippy::too_many_arguments)]
fn client(addr: SocketAddr, ntcp: u32, nudp: u32, rate: f64, duration: f64, size: usize, open_rate: f64, burst: u32, flows: Option<&str>, seconds: Option<&str>) {
    let start = Instant::now();
    let bins = Arc::new(Bins::new(start, duration));
    let end = start + Duration::from_secs_f64(duration);
    let period = Duration::from_secs_f64(1.0 / rate);
    let total = ntcp + nudp;
    let gap = Duration::from_secs_f64(1.0 / open_rate);
    let mut opened = Vec::with_capacity(total as usize);
    let mut list = String::new();
    for i in 0..total {
        let due = start + gap * i;
        let now = Instant::now();
        if due > now {
            thread::sleep(due - now);
        }
        let tcp = i < ntcp;
        match open(addr, tcp) {
            Ok(f) => {
                let local = match &f {
                    Flow::Tcp(s) => s.local_addr(),
                    Flow::Udp(s) => s.local_addr(),
                };
                if let Ok(l) = local {
                    list.push_str(&format!("{} {} {}\n", if tcp { "tcp" } else { "udp" }, l.ip(), l.port()));
                }
                opened.push(Some(f));
            }
            Err(e) => {
                eprintln!("open {}: {e}", if tcp { "tcp" } else { "udp" });
                opened.push(None);
            }
        }
    }
    let open_s = start.elapsed().as_secs_f64();
    if let Some(path) = flows
        && let Err(e) = std::fs::write(path, &list)
    {
        eprintln!("write {path}: {e}");
    }
    // Phases spread evenly over one period, starting one period after the last open.
    let base = Instant::now() + if burst > 0 { Duration::from_millis(100) } else { period };
    let mut handles = Vec::with_capacity(total as usize);
    let mut open_failed = (0u64, 0u64);
    for (i, f) in opened.into_iter().enumerate() {
        let Some(f) = f else {
            if (i as u32) < ntcp { open_failed.0 += 1 } else { open_failed.1 += 1 }
            continue;
        };
        let first = base + period.mul_f64(i as f64 / total as f64);
        let bins = Arc::clone(&bins);
        handles.push(spawn(move || run(f, first, period, end, size, burst, &bins)));
    }
    let (mut tcp_failed, mut tcp_exch, mut sent, mut recv, mut lost, mut late) = (open_failed.0, 0u64, 0u64, 0u64, 0u64, 0u64);
    let mut lat: Vec<f32> = Vec::new();
    for h in handles {
        let st = h.join().unwrap_or_else(|_| Stats { failed: true, ..Stats::default() });
        tcp_failed += u64::from(st.failed);
        if !st.udp {
            tcp_exch += st.exch;
        }
        sent += st.sent;
        recv += st.recv;
        lost += st.lost;
        late += st.late;
        lat.extend(st.lat);
    }
    if let Some(path) = seconds
        && let Err(e) = std::fs::write(path, bins.dump())
    {
        eprintln!("write {path}: {e}");
    }
    lat.sort_by(f32::total_cmp);
    let q = |p: f64| -> f32 {
        if lat.is_empty() {
            return 0.0;
        }
        lat[((p * (lat.len() - 1) as f64).round() as usize).min(lat.len() - 1)]
    };
    println!(
        "{{\"tcp\":{{\"flows\":{ntcp},\"failed\":{tcp_failed},\"exch\":{tcp_exch}}},\"udp\":{{\"flows\":{nudp},\"open_failed\":{},\"sent\":{sent},\"recv\":{recv},\"lost\":{lost}}},\"late\":{late},\"lat_ms\":{{\"p50\":{:.3},\"p99\":{:.3},\"max\":{:.3}}},\"open_s\":{open_s:.3},\"elapsed_s\":{:.3}}}",
        open_failed.1,
        q(0.5),
        q(0.99),
        q(1.0),
        start.elapsed().as_secs_f64()
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(mode), Some(addr)) = (args.first(), args.get(1)) else { usage() };
    let addr: SocketAddr = addr.parse().unwrap_or_else(|_| usage());
    let opt = |name: &str| -> Option<&str> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
    };
    let num = |n: &str| -> f64 { opt(n).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()) };
    match mode.as_str() {
        "serve" => serve(addr),
        "client" => {
            let size = num("--size") as usize;
            if size < 8 {
                usage();
            }
            let open_rate = opt("--open-rate").map_or(500.0, |v| v.parse().unwrap_or_else(|_| usage()));
            let burst = opt("--burst").map_or(0, |v| v.parse().unwrap_or_else(|_| usage()));
            client(addr, num("--tcp") as u32, num("--udp") as u32, num("--rate"), num("--duration"), size, open_rate, burst, opt("--flows"), opt("--seconds"));
        }
        _ => usage(),
    }
}
