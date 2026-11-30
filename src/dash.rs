//! `smx dash` — a live status page for one SMX host.
//!
//! Two pollers keep an SMX session open to the daemon, one over SXT (UDP) and
//! one over TCP, and send `StatusReq` every 2 s. Each poller measures the
//! round trip of its link. A small hand-written HTTP/1.1 server on 127.0.0.1
//! serves the page (`dash.html`) and the latest state as JSON at `/api/status`.
//! It is read-only: the page can look at the daemon, not control it.

use crate::client::{connect_to, next_msg, Transport};
use crate::identity::Host;
use crate::proto::{DaemonStatus, C2S, S2C};
use anyhow::{bail, Context, Result};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PAGE: &str = include_str!("dash.html");
const POLL: Duration = Duration::from_secs(2);
const RETRY: Duration = Duration::from_secs(3);

#[derive(Default, Clone)]
struct Link {
    up: bool,
    rtt_ms: Option<f64>,
    error: String,
    /// Unix ms when `up` last changed.
    since_ms: u64,
    ok: u64,
    failed: u64,
}

struct State {
    host: String,
    addr: String,
    links: [Link; 2], // udp, tcp
    status: Option<(DaemonStatus, &'static str, u64)>,
}

fn unix_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// `addr` replaces the host's saved address (the pinned key stays the same).
pub async fn serve(host: Option<String>, addr: Option<String>, port: u16, open_browser: bool) -> Result<()> {
    let mut h = crate::identity::find_host(host.as_deref())?;
    if let Some(a) = addr {
        h.addr = if a.contains(':') { a } else { format!("{a}:{}", crate::DEFAULT_PORT) };
    }
    let state = Arc::new(Mutex::new(State {
        host: h.name.clone(),
        addr: h.addr.clone(),
        links: Default::default(),
        status: None,
    }));
    for (i, tr) in [Transport::Udp, Transport::Tcp].into_iter().enumerate() {
        tokio::spawn(poller(h.clone(), tr, i, state.clone()));
    }

    let l = TcpListener::bind(("127.0.0.1", port)).await.with_context(|| format!("bind 127.0.0.1:{port} (try --port)"))?;
    let url = format!("http://127.0.0.1:{}/", l.local_addr()?.port());
    eprintln!("[smx] dashboard for {} ({}) at {url}  — Ctrl-C to stop", h.name, h.addr);
    if open_browser {
        #[cfg(windows)]
        let _ = std::process::Command::new("explorer").arg(&url).spawn();
        #[cfg(not(windows))]
        let _ = std::process::Command::new("xdg-open").arg(&url).spawn();
    }
    loop {
        let (sock, _) = l.accept().await?;
        let state = state.clone();
        tokio::spawn(async move {
            let _ = http(sock, &state).await;
        });
    }
}

// ---------------------------------------------------------------- pollers

async fn poller(host: Host, tr: Transport, idx: usize, state: Arc<Mutex<State>>) {
    loop {
        let err = match poll_session(&host, tr, idx, &state).await {
            Ok(()) => "connection closed".to_string(),
            Err(e) => format!("{e:#}"),
        };
        {
            let mut s = state.lock().unwrap();
            let l = &mut s.links[idx];
            if l.up || l.since_ms == 0 {
                l.since_ms = unix_ms();
            }
            l.up = false;
            l.rtt_ms = None;
            l.failed += 1;
            l.error = err;
        }
        tokio::time::sleep(RETRY).await;
    }
}

async fn poll_session(host: &Host, tr: Transport, idx: usize, state: &Mutex<State>) -> Result<()> {
    let mut c = tokio::time::timeout(Duration::from_secs(15), connect_to(host.clone(), tr)).await.context("connect timed out")??;
    loop {
        let t = Instant::now();
        c.tx.send_msg(&C2S::StatusReq).await?;
        let st = match tokio::time::timeout(Duration::from_secs(6), next_msg(&mut c.rx)).await.context("no reply in 6 s")?? {
            S2C::DaemonStatus(st) => st,
            S2C::Error { message } => bail!("host: {message}"),
            other => bail!("unexpected {other:?}"),
        };
        // smxd answers from cached state (GPU sampled every 2 s in the
        // background), so this is close to the real request/reply latency.
        let rtt = t.elapsed().as_secs_f64() * 1000.0;
        {
            let mut s = state.lock().unwrap();
            let l = &mut s.links[idx];
            if !l.up {
                l.since_ms = unix_ms();
            }
            l.up = true;
            l.rtt_ms = Some(rtt);
            l.ok += 1;
            l.error.clear();
            s.status = Some((st, tr.name(), unix_ms()));
        }
        tokio::time::sleep(POLL).await;
    }
}

// ---------------------------------------------------------------- HTTP

async fn http(mut sock: TcpStream, state: &Mutex<State>) -> Result<()> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let n = tokio::time::timeout(Duration::from_secs(5), sock.read(&mut chunk)).await??;
        if n == 0 || buf.len() > 16 * 1024 {
            return Ok(());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let req = String::from_utf8_lossy(&buf);
    let mut lines = req.split("\r\n");
    let mut parts = lines.next().unwrap_or("").split(' ');
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    // Refuse other Host names so a web page can't read this via DNS rebinding.
    let host_ok = lines.filter_map(|l| l.split_once(':')).any(|(k, v)| {
        let v = v.trim();
        k.eq_ignore_ascii_case("host") && (v.starts_with("127.0.0.1") || v.starts_with("localhost"))
    });

    let (code, ctype, body) = if !host_ok {
        ("403 Forbidden", "text/plain", "forbidden".to_string())
    } else if method != "GET" {
        ("405 Method Not Allowed", "text/plain", "GET only".to_string())
    } else {
        match path.split('?').next().unwrap_or("") {
            "/" => ("200 OK", "text/html; charset=utf-8", PAGE.to_string()),
            "/api/status" => ("200 OK", "application/json", to_json(&state.lock().unwrap())),
            _ => ("404 Not Found", "text/plain", "not found".to_string()),
        }
    };
    let head = format!(
        "HTTP/1.1 {code}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\n",
        body.len()
    );
    sock.write_all(head.as_bytes()).await?;
    sock.write_all(body.as_bytes()).await?;
    sock.shutdown().await?;
    Ok(())
}

// ---------------------------------------------------------------- JSON (hand-written)

fn js(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            // `<` escaped too, so the text can never close a tag if inlined.
            c if (c as u32) < 0x20 || c == '<' => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

fn jn(out: &mut String, v: Option<f64>) {
    match v {
        Some(x) if x.is_finite() => {
            let _ = write!(out, "{x}");
        }
        _ => out.push_str("null"),
    }
}

fn to_json(s: &State) -> String {
    let mut o = String::with_capacity(4096);
    o.push_str("{\"now\":");
    let _ = write!(o, "{}", unix_ms());
    o.push_str(",\"host\":");
    js(&mut o, &s.host);
    o.push_str(",\"addr\":");
    js(&mut o, &s.addr);
    o.push_str(",\"links\":{");
    for (i, (name, l)) in ["udp", "tcp"].iter().zip(&s.links).enumerate() {
        if i > 0 {
            o.push(',');
        }
        let _ = write!(o, "\"{name}\":{{\"up\":{},\"rtt_ms\":", l.up);
        jn(&mut o, l.rtt_ms);
        let _ = write!(o, ",\"since\":{},\"ok\":{},\"failed\":{},\"error\":", l.since_ms, l.ok, l.failed);
        js(&mut o, &l.error);
        o.push('}');
    }
    o.push_str("},\"daemon\":");
    match &s.status {
        None => o.push_str("null"),
        Some((d, via, at)) => {
            o.push_str("{\"via\":");
            js(&mut o, via);
            let _ = write!(o, ",\"at\":{at},\"version\":");
            js(&mut o, &d.daemon_version);
            o.push_str(",\"host\":");
            js(&mut o, &d.host);
            let _ = write!(o, ",\"uptime_s\":{},\"jobs_done\":{},\"store_blobs\":{},\"store_bytes\":{}", d.uptime_s, d.jobs_done, d.store_blobs, d.store_bytes);
            o.push_str(",\"gpus\":[");
            for (i, g) in d.gpus.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                js(&mut o, g);
            }
            o.push_str("],\"transports\":[");
            for (i, t) in d.transports.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                js(&mut o, t);
            }
            o.push_str("],\"gpu\":");
            match &d.gpu {
                None => o.push_str("null"),
                Some(g) => {
                    let _ = write!(o, "{{\"util\":{},\"mem_used_mb\":{},\"mem_total_mb\":{},\"temp_c\":{}}}", g.util, g.mem_used_mb, g.mem_total_mb, g.temp_c);
                }
            }
            o.push_str(",\"active\":[");
            for (i, j) in d.active.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push_str("{\"id\":");
                js(&mut o, &j.id);
                o.push_str(",\"client\":");
                js(&mut o, &j.client);
                o.push_str(",\"via\":");
                js(&mut o, &j.via);
                o.push_str(",\"cmd\":");
                js(&mut o, &j.cmd);
                o.push_str(",\"state\":");
                js(&mut o, &j.state);
                let _ = write!(o, ",\"since\":{}}}", j.since);
            }
            o.push_str("],\"recent\":[");
            for (i, j) in d.recent.iter().enumerate() {
                if i > 0 {
                    o.push(',');
                }
                o.push_str("{\"id\":");
                js(&mut o, &j.id);
                o.push_str(",\"client\":");
                js(&mut o, &j.client);
                o.push_str(",\"via\":");
                js(&mut o, &j.via);
                o.push_str(",\"cmd\":");
                js(&mut o, &j.cmd);
                let _ = write!(o, ",\"finished\":{},\"seconds\":", j.finished);
                jn(&mut o, Some(j.seconds));
                o.push_str(",\"code\":");
                match j.code {
                    Some(c) => {
                        let _ = write!(o, "{c}");
                    }
                    None => o.push_str("null"),
                }
                let _ = write!(o, ",\"cancelled\":{},\"peak_mem_mb\":{}}}", j.cancelled, j.peak_mem_mb);
            }
            o.push_str("]}");
        }
    }
    o.push('}');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_escapes() {
        let mut o = String::new();
        js(&mut o, "a\"b\\c\n\u{1}<");
        let bs = char::from(92u8);
        let want = format!("\"a{bs}\"b{bs}{bs}c{bs}n{bs}u0001{bs}u003c\"");
        assert_eq!(o, want);
        let s = State { host: "laptop".into(), addr: "1.2.3.4:7443".into(), links: Default::default(), status: None };
        let j = to_json(&s);
        assert!(j.contains("\"daemon\":null") && j.contains("\"udp\":{\"up\":false,\"rtt_ms\":null"));
    }
}
