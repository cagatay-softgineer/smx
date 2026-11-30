//! Client side of an SMX connection: transport + handshake + Hello/Welcome.
//! Shared by `smx run`, `smx info` and `smx dash`.

use crate::channel::{SecureReader, SecureWriter};
use crate::mux::{self, Event, MuxSender};
use crate::proto::{C2S, S2C, VERSION};
use crate::wire::Decode;
use crate::{identity, noise};
use anyhow::{bail, Context, Result};
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

#[derive(Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    pub fn name(self) -> &'static str {
        match self {
            Transport::Udp => "udp",
            Transport::Tcp => "tcp",
        }
    }
}

pub struct Conn {
    pub name: String,
    pub addr: String,
    pub gpus: Vec<String>,
    pub tx: MuxSender,
    pub rx: mpsc::Receiver<Result<Event>>,
    pub writer: JoinHandle<Result<()>>,
}

impl Conn {
    pub async fn close(self) {
        drop(self.tx);
        let _ = self.writer.await;
    }
}

pub async fn connect(host: Option<&str>, transport: Transport) -> Result<Conn> {
    connect_to(identity::find_host(host)?, transport).await
}

/// Connects to an already-resolved host entry (address may be overridden).
pub async fn connect_to(h: identity::Host, transport: Transport) -> Result<Conn> {
    match transport {
        Transport::Tcp => {
            let sock = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(&h.addr))
                .await
                .with_context(|| format!("timed out connecting to {}", h.addr))?
                .with_context(|| format!("cannot connect to {}", h.addr))?;
            sock.set_nodelay(true)?;
            secure(sock, h, "tcp").await
        }
        Transport::Udp => {
            let sock = crate::udp::connect(&h.addr).await?;
            secure(sock, h, "udp").await
        }
    }
}

/// Noise handshake + multiplexer on top of any byte stream.
pub async fn secure<S>(mut sock: S, h: identity::Host, via: &'static str) -> Result<Conn>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let me = identity::load_or_create()?;
    let pinned = h.key;
    let t = tokio::time::timeout(
        Duration::from_secs(10),
        noise::initiator(&mut sock, &me, |k| {
            if *k == pinned {
                Ok(())
            } else {
                bail!("HOST KEY MISMATCH for {} — got {}, expected {}. Refusing to connect.", h.name, hex::encode(k), hex::encode(pinned))
            }
        }),
    )
    .await
    .context("handshake timed out")?
    .context("handshake failed (is this client authorized on the host? run `smx id`, then `smxd authorize <key>` there)")?;

    let (r, w) = tokio::io::split(sock);
    let (tx, mut rx, writer) = mux::start(SecureReader::new(r, t.recv), SecureWriter::new(w, t.send));
    let client = std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "smx".into());
    tx.send_msg(&C2S::Hello { version: VERSION, client }).await?;
    let gpus = match next_msg(&mut rx).await? {
        S2C::Welcome { gpus, .. } => gpus,
        S2C::Error { message } => bail!("host: {message}"),
        other => bail!("expected Welcome, got {other:?}"),
    };
    Ok(Conn { name: h.name, addr: format!("{via}/{}", h.addr), gpus, tx, rx, writer })
}

pub async fn next_msg(rx: &mut mpsc::Receiver<Result<Event>>) -> Result<S2C> {
    match rx.recv().await.context("host closed the connection")?? {
        Event::Msg(b) => S2C::from_bytes(&b),
        other => bail!("expected a message, got {other:?}"),
    }
}

