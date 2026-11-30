//! SXT — SMX Transport: our reliable, ordered byte stream over UDP.
//!
//! * [`packet`] — datagram format
//! * [`conn`]   — protocol state machine (pure, simulation-tested)
//! * this file  — tokio driver: sockets, timers, connection demux
//!
//! Each connection appears to the layers above as a [`DuplexStream`]
//! (`AsyncRead + AsyncWrite`), exactly like a TCP socket, so the encrypted
//! channel and the multiplexer run on top of it unchanged.

pub mod conn;
pub mod packet;

use anyhow::{bail, Context, Result};
use conn::{Config, Conn, State};
use packet::{encode, peek, Packet, MAX_DATAGRAM, T_RST, T_SYN};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::net::UdpSocket;
use tokio::sync::{mpsc, oneshot, Notify};

const APP_PIPE: usize = 256 * 1024;
const MAX_CONNS: usize = 64;

fn udp_socket(addr: SocketAddr) -> Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let s = Socket::new(Domain::for_address(addr), Type::DGRAM, Some(Protocol::UDP))?;
    // Big kernel buffers absorb bursts of a full congestion window.
    let _ = s.set_recv_buffer_size(8 << 20);
    let _ = s.set_send_buffer_size(8 << 20);
    s.set_nonblocking(true)?;
    s.bind(&addr.into()).with_context(|| format!("bind UDP {addr}"))?;
    Ok(UdpSocket::from_std(s.into())?)
}

fn random_id() -> Result<u64> {
    let mut b = [0u8; 8];
    getrandom::getrandom(&mut b).map_err(|e| anyhow::anyhow!("RNG: {e}"))?;
    Ok(u64::from_be_bytes(b))
}

/// Runs one connection until it is closed. `app` is our end of the pipe.
async fn drive(
    mut conn: Conn,
    sock: Arc<UdpSocket>,
    peer: SocketAddr,
    mut pkts: mpsc::Receiver<Vec<u8>>,
    app: DuplexStream,
    mut ready: Option<oneshot::Sender<Result<()>>>,
) -> State {
    let (mut app_r, mut app_w) = tokio::io::split(app);
    let backlog = Arc::new(AtomicUsize::new(0));
    let consumed = Arc::new(Notify::new());
    let (dtx, mut drx) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
    {
        // Delivery task: writes in-order bytes into the app pipe. Slow apps
        // only slow this task; the driver keeps ACKing and shrinks the window.
        let (backlog, consumed) = (backlog.clone(), consumed.clone());
        tokio::spawn(async move {
            while let Some(item) = drx.recv().await {
                match item {
                    Some(d) => {
                        if app_w.write_all(&d).await.is_err() {
                            break;
                        }
                        backlog.fetch_sub(d.len(), Ordering::Relaxed);
                        consumed.notify_one();
                    }
                    None => {
                        let _ = app_w.shutdown().await;
                        break;
                    }
                }
            }
        });
    }

    let mut buf = vec![0u8; 64 * 1024];
    let (mut app_eof, mut eof_sent) = (false, false);
    let mut linger: Option<Instant> = None;
    loop {
        let now = Instant::now();
        conn.set_app_backlog(backlog.load(Ordering::Relaxed));
        for p in conn.poll_transmit(now) {
            let _ = sock.send_to(&p, peer).await;
        }
        if let Some(tx) = ready.take() {
            match conn.state() {
                State::SynSent => ready = Some(tx),
                State::Established => {
                    let _ = tx.send(Ok(()));
                }
                State::Closed(r) => {
                    let _ = tx.send(Err(anyhow::anyhow!(r.clone().unwrap_or_else(|| "closed".into()))));
                }
            }
        }
        while let Some(d) = conn.take_deliverable() {
            backlog.fetch_add(d.len(), Ordering::Relaxed);
            let _ = dtx.send(Some(d));
        }
        if conn.recv_finished() && !eof_sent {
            eof_sent = true;
            let _ = dtx.send(None);
        }
        if matches!(conn.state(), State::Closed(_)) {
            break;
        }
        if conn.is_done() {
            // Stay a moment to re-ACK a retransmitted FIN from the peer.
            let l = *linger.get_or_insert(now + Duration::from_millis(500));
            if now >= l {
                break;
            }
        }

        let mut deadline = conn.next_deadline(now);
        if let Some(l) = linger {
            deadline = deadline.min(l);
        }
        let can_read_app = !app_eof && conn.is_established() && conn.send_space() >= buf.len();
        tokio::select! {
            p = pkts.recv() => match p {
                Some(p) => {
                    let now = Instant::now();
                    conn.on_packet(&p, now);
                    // Drain whatever else already arrived, then ACK once.
                    while let Ok(p) = pkts.try_recv() {
                        conn.on_packet(&p, now);
                    }
                }
                None => break,
            },
            r = app_r.read(&mut buf), if can_read_app => match r {
                Ok(0) | Err(_) => {
                    app_eof = true;
                    conn.finish();
                }
                Ok(n) => conn.write(&buf[..n]),
            },
            _ = consumed.notified() => {}
            _ = tokio::time::sleep_until(deadline.into()) => conn.on_timeout(Instant::now()),
        }
    }
    if let Some(tx) = ready {
        let _ = tx.send(Err(anyhow::anyhow!("connection closed during handshake")));
    }
    conn.state().clone()
}

/// Server endpoint: one UDP socket, many connections.
pub struct UdpListener {
    incoming: mpsc::Receiver<(DuplexStream, SocketAddr)>,
    local: SocketAddr,
}

impl UdpListener {
    pub async fn bind(addr: &str) -> Result<Self> {
        let addr: SocketAddr = tokio::net::lookup_host(addr).await?.next().context("bad listen address")?;
        let sock = Arc::new(udp_socket(addr)?);
        let local = sock.local_addr()?;
        let (in_tx, incoming) = mpsc::channel(16);
        tokio::spawn(listener_loop(sock, in_tx));
        Ok(Self { incoming, local })
    }
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }
    pub async fn accept(&mut self) -> Result<(DuplexStream, SocketAddr)> {
        self.incoming.recv().await.context("UDP listener stopped")
    }
}

async fn listener_loop(sock: Arc<UdpSocket>, in_tx: mpsc::Sender<(DuplexStream, SocketAddr)>) {
    let mut conns: HashMap<(SocketAddr, u64), mpsc::Sender<Vec<u8>>> = HashMap::new();
    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<(SocketAddr, u64)>();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        tokio::select! {
            r = sock.recv_from(&mut buf) => {
                // Windows reports ICMP "port unreachable" as a recv error; ignore.
                let Ok((n, from)) = r else { continue };
                if n > MAX_DATAGRAM { continue }
                let pkt = &buf[..n];
                let Some((id, ty)) = peek(pkt) else { continue };
                let key = (from, id);
                if let Some(tx) = conns.get(&key) {
                    let _ = tx.try_send(pkt.to_vec()); // full queue = packet loss
                    continue;
                }
                if ty == T_SYN {
                    if conns.len() >= MAX_CONNS { continue }
                    let (app_end, our_end) = tokio::io::duplex(APP_PIPE);
                    let (ptx, prx) = mpsc::channel(4096);
                    let _ = ptx.try_send(pkt.to_vec());
                    conns.insert(key, ptx);
                    let conn = Conn::server(id, Config::default(), Instant::now());
                    let (sock, done_tx) = (sock.clone(), done_tx.clone());
                    tokio::spawn(async move {
                        drive(conn, sock, from, prx, our_end, None).await;
                        let _ = done_tx.send(key);
                    });
                    if in_tx.send((app_end, from)).await.is_err() { return }
                } else if ty != T_RST {
                    // Unknown connection (e.g. daemon restarted): fail fast.
                    let _ = sock.send_to(&encode(id, &Packet::Rst), from).await;
                }
            }
            Some(key) = done_rx.recv() => { conns.remove(&key); }
        }
    }
}

/// Client: opens an SXT connection and waits for the handshake.
pub async fn connect(addr: &str) -> Result<DuplexStream> {
    let peer: SocketAddr = tokio::net::lookup_host(addr).await?.next().with_context(|| format!("cannot resolve {addr}"))?;
    let local: SocketAddr = if peer.is_ipv4() { "0.0.0.0:0".parse()? } else { "[::]:0".parse()? };
    let sock = Arc::new(udp_socket(local)?);
    let (app_end, our_end) = tokio::io::duplex(APP_PIPE);
    let (ptx, prx) = mpsc::channel(4096);
    let (ready_tx, ready_rx) = oneshot::channel();
    let conn = Conn::client(random_id()?, Config::default(), Instant::now());

    let rsock = sock.clone();
    let reader = tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            tokio::select! {
                r = rsock.recv_from(&mut buf) => {
                    let Ok((n, from)) = r else { continue };
                    if from == peer && ptx.send(buf[..n].to_vec()).await.is_err() { break }
                }
                _ = ptx.closed() => break,
            }
        }
    });
    tokio::spawn(async move {
        drive(conn, sock, peer, prx, our_end, Some(ready_tx)).await;
        reader.abort();
    });
    match ready_rx.await {
        Ok(Ok(())) => Ok(app_end),
        Ok(Err(e)) => bail!("UDP connect to {addr} failed: {e}"),
        Err(_) => bail!("UDP connect to {addr} failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Real sockets on localhost: echo 5 MB both ways through SXT.
    #[tokio::test]
    async fn localhost_echo() {
        let mut l = UdpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().to_string();
        tokio::spawn(async move {
            let (s, _) = l.accept().await.unwrap();
            let (mut r, mut w) = tokio::io::split(s);
            tokio::io::copy(&mut r, &mut w).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let s = connect(&addr).await.unwrap();
        let (mut r, mut w) = tokio::io::split(s);
        let data: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        let d2 = data.clone();
        let wr = tokio::spawn(async move {
            w.write_all(&d2).await.unwrap();
            w.shutdown().await.unwrap();
        });
        let mut back = Vec::new();
        r.read_to_end(&mut back).await.unwrap();
        wr.await.unwrap();
        assert!(back == data, "echo mismatch: {} vs {} bytes", back.len(), data.len());
    }

    #[tokio::test]
    async fn connect_to_nothing_fails() {
        let r = tokio::time::timeout(Duration::from_secs(30), connect("127.0.0.1:9")).await.unwrap();
        assert!(r.is_err());
    }
}
