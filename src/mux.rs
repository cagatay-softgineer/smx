//! Multiplexer: carries protocol messages and many file blobs over one
//! encrypted channel, with control messages taking priority over bulk data.
//!
//! Frame = one record plaintext, first byte is the kind:
//!
//! | kind | name       | body                                   |
//! |------|------------|----------------------------------------|
//! | 1    | MSG        | final (or only) fragment of a message  |
//! | 2    | MSG_MORE   | non-final fragment of a message        |
//! | 3    | BLOB_BEGIN | `u32 id` + [`BlobHeader`]              |
//! | 4    | BLOB_DATA  | `u32 id` + raw bytes (≤ 60 KiB)        |
//! | 5    | BLOB_END   | `u32 id`                               |
//!
//! The writer task drains the control queue first, so a Cancel or log line is
//! never stuck behind a multi-GB upload. Blob frames from several files may
//! interleave; the id tells them apart.

use crate::channel::{SecureReader, SecureWriter, MAX_PLAINTEXT};
use crate::proto::BlobHeader;
use crate::wire::{Decode, Encode, Reader, Writer};
use anyhow::{anyhow, bail, Context, Result};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;

const K_MSG: u8 = 1;
const K_MSG_MORE: u8 = 2;
const K_BEGIN: u8 = 3;
const K_DATA: u8 = 4;
const K_END: u8 = 5;

pub const CHUNK: usize = 60 * 1024;
const MAX_MSG: usize = 16 * 1024 * 1024;

#[derive(Debug)]
pub enum Event {
    Msg(Vec<u8>),
    BlobBegin { id: u32, header: BlobHeader },
    BlobData { id: u32, data: Vec<u8> },
    BlobEnd { id: u32 },
}

fn closed<T>(_: T) -> anyhow::Error {
    anyhow!("connection closed")
}

#[derive(Clone)]
pub struct MuxSender {
    /// Each item is all fragments of one message, written back-to-back.
    ctl: mpsc::Sender<Vec<Vec<u8>>>,
    bulk: mpsc::Sender<Vec<u8>>,
    next_id: Arc<AtomicU32>,
}

impl MuxSender {
    pub async fn send_msg<T: Encode>(&self, msg: &T) -> Result<()> {
        let body = msg.to_bytes();
        if body.len() > MAX_MSG {
            bail!("message too large ({} bytes)", body.len());
        }
        let part = MAX_PLAINTEXT - 1;
        let n = body.len().div_ceil(part).max(1);
        let frames = (0..n)
            .map(|i| {
                let c = &body[(i * part).min(body.len())..((i + 1) * part).min(body.len())];
                let mut f = Vec::with_capacity(1 + c.len());
                f.push(if i + 1 < n { K_MSG_MORE } else { K_MSG });
                f.extend_from_slice(c);
                f
            })
            .collect();
        self.ctl.send(frames).await.map_err(closed)
    }

    /// Streams `src` as one blob. Returns once every chunk is queued.
    pub async fn send_file(&self, src: &Path, header: &BlobHeader) -> Result<()> {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut w = Writer::new();
        w.u8(K_BEGIN);
        w.u32(id);
        header.encode(&mut w);
        self.bulk.send(w.into_bytes()).await.map_err(closed)?;

        let mut f = tokio::fs::File::open(src)
            .await
            .with_context(|| format!("open {}", src.display()))?;
        let mut sent = 0u64;
        loop {
            let mut buf = vec![0u8; 5 + CHUNK];
            buf[0] = K_DATA;
            buf[1..5].copy_from_slice(&id.to_be_bytes());
            let n = f.read(&mut buf[5..]).await?;
            if n == 0 {
                break;
            }
            buf.truncate(5 + n);
            sent += n as u64;
            self.bulk.send(buf).await.map_err(closed)?;
        }
        if sent != header.size {
            bail!("{} changed size while sending", src.display());
        }
        let mut end = vec![K_END];
        end.extend_from_slice(&id.to_be_bytes());
        self.bulk.send(end).await.map_err(closed)
    }
}

fn decode_frame(rec: Vec<u8>, partial: &mut Vec<u8>) -> Result<Option<Event>> {
    let (&kind, body) = rec.split_first().context("empty frame")?;
    let id_of = |b: &[u8]| -> Result<u32> {
        Ok(u32::from_be_bytes(b.get(..4).context("frame missing blob id")?.try_into()?))
    };
    Ok(Some(match kind {
        K_MSG_MORE => {
            partial.extend_from_slice(body);
            if partial.len() > MAX_MSG {
                bail!("peer message exceeds {MAX_MSG} bytes");
            }
            return Ok(None);
        }
        K_MSG => {
            let mut m = std::mem::take(partial);
            m.extend_from_slice(body);
            Event::Msg(m)
        }
        K_BEGIN => {
            let mut r = Reader::new(body);
            let id = r.u32()?;
            let header = BlobHeader::decode(&mut r)?;
            r.finish()?;
            Event::BlobBegin { id, header }
        }
        K_DATA => Event::BlobData { id: id_of(body)?, data: body[4..].to_vec() },
        K_END => Event::BlobEnd { id: id_of(body)? },
        k => bail!("unknown frame kind {k}"),
    }))
}

/// Starts the reader and writer tasks for one connection.
///
/// The writer task finishes (and half-closes the stream) once every
/// `MuxSender` clone is dropped and the queues are drained.
pub fn start<R, W>(
    mut reader: SecureReader<R>,
    mut writer: SecureWriter<W>,
) -> (MuxSender, mpsc::Receiver<Result<Event>>, JoinHandle<Result<()>>)
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (ctl_tx, mut ctl_rx) = mpsc::channel::<Vec<Vec<u8>>>(256);
    let (bulk_tx, mut bulk_rx) = mpsc::channel::<Vec<u8>>(32);
    let writer_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                biased;
                Some(frames) = ctl_rx.recv() => {
                    for f in frames {
                        writer.send(&f).await?;
                    }
                }
                Some(f) = bulk_rx.recv() => writer.send(&f).await?,
                else => break,
            }
        }
        writer.shutdown().await?;
        Ok::<(), anyhow::Error>(())
    });

    let (ev_tx, ev_rx) = mpsc::channel(64);
    tokio::spawn(async move {
        let mut partial = Vec::new();
        loop {
            let rec = match reader.recv().await {
                Ok(Some(r)) => r,
                Ok(None) => break,
                Err(e) => {
                    let _ = ev_tx.send(Err(e)).await;
                    break;
                }
            };
            match decode_frame(rec, &mut partial) {
                Ok(Some(ev)) => {
                    if ev_tx.send(Ok(ev)).await.is_err() {
                        break;
                    }
                }
                Ok(None) => {}
                Err(e) => {
                    let _ = ev_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let tx = MuxSender { ctl: ctl_tx, bulk: bulk_tx, next_id: Arc::new(AtomicU32::new(1)) };
    (tx, ev_rx, writer_task)
}
