//! Encrypted record layer on top of any byte stream.
//!
//! Record: `[len: u16 BE][ChaCha20-Poly1305 ciphertext of len bytes]`.
//! Nonces are implicit counters (one per direction), so records cannot be
//! reordered, replayed or dropped without decryption failing.

use crate::noise::CipherState;
use anyhow::{bail, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const MAX_RECORD: usize = u16::MAX as usize;
/// Largest plaintext that fits in one record (16-byte AEAD tag).
pub const MAX_PLAINTEXT: usize = MAX_RECORD - 16;

pub struct SecureWriter<W> {
    io: W,
    cs: CipherState,
}

impl<W: AsyncWrite + Unpin> SecureWriter<W> {
    pub fn new(io: W, cs: CipherState) -> Self {
        Self { io, cs }
    }
    pub async fn send(&mut self, pt: &[u8]) -> Result<()> {
        if pt.len() > MAX_PLAINTEXT {
            bail!("record too large ({} bytes)", pt.len());
        }
        let ct = self.cs.encrypt(&[], pt)?;
        let mut buf = Vec::with_capacity(2 + ct.len());
        buf.extend_from_slice(&(ct.len() as u16).to_be_bytes());
        buf.extend_from_slice(&ct);
        self.io.write_all(&buf).await?;
        Ok(())
    }
    pub async fn shutdown(&mut self) -> Result<()> {
        self.io.flush().await?;
        self.io.shutdown().await?;
        Ok(())
    }
}

pub struct SecureReader<R> {
    io: R,
    cs: CipherState,
}

impl<R: AsyncRead + Unpin> SecureReader<R> {
    pub fn new(io: R, cs: CipherState) -> Self {
        Self { io, cs }
    }
    /// `Ok(None)` when the peer closed the stream between records.
    pub async fn recv(&mut self) -> Result<Option<Vec<u8>>> {
        let mut len = [0u8; 2];
        match self.io.read_exact(&mut len).await {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
            Err(e) => return Err(e.into()),
        }
        let mut ct = vec![0u8; u16::from_be_bytes(len) as usize];
        self.io.read_exact(&mut ct).await?;
        self.cs.decrypt(&[], &ct).map(Some)
    }
}
