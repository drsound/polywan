//! S8b workload (c): short TCP connections opened at a fixed rate.
//!
//!   s8bconn serve ADDR:PORT
//!       for every connection: read EXCH requests of SIZE bytes (the client
//!       announces EXCH, SIZE and RESP in a 12-byte header), answer each with
//!       RESP bytes, then close.
//!   s8bconn client ADDR:PORT --rate CPS --duration SECS --size BYTES [--resp BYTES] [--exch N]
//!       opens CPS connections per second on a fixed schedule (open loop: a
//!       late connection does not delay the next one), each: connect, N
//!       request/response exchanges (requests of --size bytes, responses of
//!       --resp bytes, default --size), close. Prints one JSON line:
//!       scheduled, completed, failed, the exchanges completed, and the
//!       connect-to-close latency (mean, p50, p99, max, in ms).
//!       --times FILE: one line per connection, "END_EPOCH_S EXCHANGES OK",
//!       so that a measurement window can count what completed inside it.
#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

fn usage() -> ! {
    eprintln!(
        "usage: s8bconn serve ADDR:PORT\n       s8bconn client ADDR:PORT --rate CPS --duration SECS --size BYTES [--resp BYTES] [--exch N]"
    );
    std::process::exit(2)
}

fn serve(addr: SocketAddr) {
    let listener = TcpListener::bind(addr).unwrap_or_else(|e| {
        eprintln!("bind {addr}: {e}");
        std::process::exit(1)
    });
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        thread::spawn(move || {
            let _ = answer(stream);
        });
    }
}

fn answer(mut s: TcpStream) -> std::io::Result<()> {
    s.set_nodelay(true)?;
    s.set_read_timeout(Some(Duration::from_secs(10)))?;
    let mut hdr = [0u8; 12];
    s.read_exact(&mut hdr)?;
    let field = |i: usize| u32::from_be_bytes([hdr[i], hdr[i + 1], hdr[i + 2], hdr[i + 3]]);
    let (exch, size, resp) = (field(0), field(4) as usize, field(8) as usize);
    if exch > 64 || size > 1 << 20 || resp > 1 << 20 {
        return Ok(());
    }
    let mut buf = vec![0u8; size];
    let out = vec![0xa5u8; resp];
    for _ in 0..exch {
        s.read_exact(&mut buf)?;
        s.write_all(&out)?;
    }
    // Wait for the client's close, so that the client closes first.
    let mut rest = [0u8; 1];
    let _ = s.read(&mut rest);
    Ok(())
}

struct Outcome {
    ok: bool,
    exchanges: u32,
    latency: Duration,
    end: f64,
}

fn one(addr: SocketAddr, size: usize, resp_size: usize, exch: u32) -> Outcome {
    let t0 = Instant::now();
    let mut done = 0;
    let ok = (|| -> std::io::Result<()> {
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5))?;
        s.set_nodelay(true)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut hdr = [0u8; 12];
        hdr[..4].copy_from_slice(&exch.to_be_bytes());
        hdr[4..8].copy_from_slice(&(size as u32).to_be_bytes());
        hdr[8..].copy_from_slice(&(resp_size as u32).to_be_bytes());
        s.write_all(&hdr)?;
        let req = vec![0x5au8; size];
        let mut resp = vec![0u8; resp_size];
        for _ in 0..exch {
            s.write_all(&req)?;
            s.read_exact(&mut resp)?;
            done += 1;
        }
        s.shutdown(Shutdown::Both)?;
        Ok(())
    })()
    .is_ok();
    let end = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64());
    Outcome { ok, exchanges: done, latency: t0.elapsed(), end }
}

fn client(addr: SocketAddr, rate: f64, duration: f64, size: usize, resp: usize, exch: u32, times: Option<&str>) {
    let total = (rate * duration).round() as u64;
    let period = Duration::from_secs_f64(1.0 / rate);
    let (tx, rx) = mpsc::channel::<Outcome>();
    let start = Instant::now();
    for i in 0..total {
        let due = start + period * i as u32;
        let now = Instant::now();
        if due > now {
            thread::sleep(due - now);
        }
        let tx = tx.clone();
        thread::spawn(move || {
            let _ = tx.send(one(addr, size, resp, exch));
        });
    }
    drop(tx);
    let mut lat: Vec<f64> = Vec::new();
    let (mut completed, mut failed, mut exchanges) = (0u64, 0u64, 0u64);
    let mut log = String::new();
    for o in rx {
        if times.is_some() {
            log.push_str(&format!("{:.6} {} {}\n", o.end, o.exchanges, u8::from(o.ok)));
        }
        exchanges += u64::from(o.exchanges);
        if o.ok {
            completed += 1;
            lat.push(o.latency.as_secs_f64() * 1000.0);
        } else {
            failed += 1;
        }
    }
    if let Some(path) = times
        && let Err(e) = std::fs::write(path, log)
    {
        eprintln!("write {path}: {e}");
    }
    lat.sort_by(f64::total_cmp);
    let q = |p: f64| -> f64 {
        if lat.is_empty() {
            return 0.0;
        }
        lat[((p * (lat.len() - 1) as f64).round() as usize).min(lat.len() - 1)]
    };
    let mean = if lat.is_empty() { 0.0 } else { lat.iter().sum::<f64>() / lat.len() as f64 };
    println!(
        "{{\"scheduled\":{total},\"completed\":{completed},\"failed\":{failed},\"exchanges\":{exchanges},\"elapsed_s\":{:.3},\"lat_ms\":{{\"mean\":{mean:.3},\"p50\":{:.3},\"p99\":{:.3},\"max\":{:.3}}}}}",
        start.elapsed().as_secs_f64(),
        q(0.5),
        q(0.99),
        q(1.0)
    );
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some(mode), Some(addr)) = (args.first(), args.get(1)) else { usage() };
    let addr: SocketAddr = addr.parse().unwrap_or_else(|_| usage());
    let opt = |name: &str| -> Option<&str> {
        args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
    };
    match mode.as_str() {
        "serve" => serve(addr),
        "client" => {
            let num = |n: &str| -> f64 { opt(n).and_then(|v| v.parse().ok()).unwrap_or_else(|| usage()) };
            let exch = opt("--exch").map_or(4, |v| v.parse().unwrap_or_else(|_| usage()));
            let size = num("--size") as usize;
            let resp = opt("--resp").map_or(size, |v| v.parse().unwrap_or_else(|_| usage()));
            client(addr, num("--rate"), num("--duration"), size, resp, exch, opt("--times"));
        }
        _ => usage(),
    }
}
