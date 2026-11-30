//! Handshake: our implementation of the Noise Protocol Framework pattern
//! `Noise_XX_25519_ChaChaPoly_SHA256` (https://noiseprotocol.org/noise.html).
//!
//! ```text
//!   -> e
//!   <- e, ee, s, es
//!   -> s, se
//! ```
//!
//! Both sides prove possession of a long-term X25519 key. The client checks
//! the server's key against its pinned value *before* revealing its own
//! identity in message 3. Only the primitives (X25519, ChaCha20-Poly1305,
//! SHA-256, HMAC) come from vetted crates; the state machine is ours.

use anyhow::{anyhow, bail, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use x25519_dalek::{PublicKey, StaticSecret};

const PROTOCOL_NAME: &[u8; 32] = b"Noise_XX_25519_ChaChaPoly_SHA256";
/// Mixed into the handshake hash: peers speaking another SMX version fail here.
pub const PROLOGUE: &[u8] = b"SMX/0";
const TAG: usize = 16;
const DHLEN: usize = 32;
const MAX_HANDSHAKE_MSG: usize = 1024;

type HmacSha256 = Hmac<Sha256>;

// ---------------------------------------------------------------- keys

pub struct Keypair {
    secret: StaticSecret,
    public: PublicKey,
}

impl Keypair {
    pub fn generate() -> Result<Self> {
        let mut b = [0u8; 32];
        getrandom::getrandom(&mut b).map_err(|e| anyhow!("OS RNG failed: {e}"))?;
        Ok(Self::from_secret_bytes(b))
    }
    pub fn from_secret_bytes(b: [u8; 32]) -> Self {
        let secret = StaticSecret::from(b);
        let public = PublicKey::from(&secret);
        Self { secret, public }
    }
    pub fn secret_bytes(&self) -> [u8; 32] {
        self.secret.to_bytes()
    }
    pub fn public_bytes(&self) -> [u8; 32] {
        self.public.to_bytes()
    }
}

fn dh(local: &StaticSecret, remote: &[u8; 32]) -> Result<[u8; 32]> {
    let shared = local.diffie_hellman(&PublicKey::from(*remote));
    if !shared.was_contributory() {
        bail!("peer sent a low-order X25519 key");
    }
    Ok(shared.to_bytes())
}

// ---------------------------------------------------------------- cipher

/// One direction of an AEAD channel: key + 64-bit message counter as nonce.
pub struct CipherState {
    aead: ChaCha20Poly1305,
    n: u64,
}

impl CipherState {
    fn new(k: [u8; 32]) -> Self {
        Self { aead: <ChaCha20Poly1305 as KeyInit>::new(Key::from_slice(&k)), n: 0 }
    }
    fn nonce(&self) -> Result<[u8; 12]> {
        if self.n == u64::MAX {
            bail!("nonce space exhausted; reconnect");
        }
        let mut x = [0u8; 12];
        x[4..].copy_from_slice(&self.n.to_le_bytes());
        Ok(x)
    }
    pub fn encrypt(&mut self, ad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce()?;
        let ct = self
            .aead
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: pt, aad: ad })
            .map_err(|_| anyhow!("encryption failed"))?;
        self.n += 1;
        Ok(ct)
    }
    pub fn decrypt(&mut self, ad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
        let nonce = self.nonce()?;
        let pt = self
            .aead
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: ct, aad: ad })
            .map_err(|_| anyhow!("decryption failed (tampered data or wrong key)"))?;
        self.n += 1;
        Ok(pt)
    }
}

// ---------------------------------------------------------------- symmetric state

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <HmacSha256 as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    for p in parts {
        Mac::update(&mut m, p);
    }
    m.finalize().into_bytes().into()
}

fn hkdf2(ck: &[u8; 32], ikm: &[u8]) -> ([u8; 32], [u8; 32]) {
    let temp = hmac(ck, &[ikm]);
    let o1 = hmac(&temp, &[&[0x01]]);
    let o2 = hmac(&temp, &[&o1, &[0x02]]);
    (o1, o2)
}

struct SymmetricState {
    ck: [u8; 32],
    h: [u8; 32],
    cs: Option<CipherState>,
}

impl SymmetricState {
    fn new() -> Self {
        // Protocol name is exactly HASHLEN bytes, so h = name (no hashing).
        let mut s = Self { ck: *PROTOCOL_NAME, h: *PROTOCOL_NAME, cs: None };
        s.mix_hash(PROLOGUE);
        s
    }
    fn mix_hash(&mut self, data: &[u8]) {
        let mut d = <Sha256 as Digest>::new();
        Digest::update(&mut d, self.h);
        Digest::update(&mut d, data);
        self.h = d.finalize().into();
    }
    fn mix_key(&mut self, ikm: &[u8]) {
        let (ck, k) = hkdf2(&self.ck, ikm);
        self.ck = ck;
        self.cs = Some(CipherState::new(k));
    }
    fn encrypt_and_hash(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        let out = match &mut self.cs {
            Some(cs) => cs.encrypt(&self.h, pt)?,
            None => pt.to_vec(),
        };
        self.mix_hash(&out);
        Ok(out)
    }
    fn decrypt_and_hash(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        let out = match &mut self.cs {
            Some(cs) => cs.decrypt(&self.h, ct)?,
            None => ct.to_vec(),
        };
        self.mix_hash(ct);
        Ok(out)
    }
    fn split(&self) -> (CipherState, CipherState) {
        let (k1, k2) = hkdf2(&self.ck, &[]);
        (CipherState::new(k1), CipherState::new(k2))
    }
}

// ---------------------------------------------------------------- handshake

pub struct Transport {
    pub send: CipherState,
    pub recv: CipherState,
    /// The peer's authenticated long-term public key.
    pub remote_static: [u8; 32],
}

async fn write_hs<S: AsyncWrite + Unpin>(io: &mut S, msg: &[u8]) -> Result<()> {
    let mut b = (msg.len() as u16).to_be_bytes().to_vec();
    b.extend_from_slice(msg);
    io.write_all(&b).await?;
    io.flush().await?;
    Ok(())
}

async fn read_hs<S: AsyncRead + Unpin>(io: &mut S) -> Result<Vec<u8>> {
    let mut len = [0u8; 2];
    io.read_exact(&mut len).await?;
    let len = u16::from_be_bytes(len) as usize;
    if len > MAX_HANDSHAKE_MSG {
        bail!("handshake message too large");
    }
    let mut b = vec![0u8; len];
    io.read_exact(&mut b).await?;
    Ok(b)
}

fn key32(b: &[u8]) -> Result<[u8; 32]> {
    b.try_into().map_err(|_| anyhow!("bad key length"))
}

/// Client side. `check_server` must reject unknown keys (pinning).
pub async fn initiator<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    local: &Keypair,
    check_server: impl FnOnce(&[u8; 32]) -> Result<()>,
) -> Result<Transport> {
    let mut ss = SymmetricState::new();
    let e = Keypair::generate()?;

    // -> e
    let mut m1 = e.public_bytes().to_vec();
    ss.mix_hash(&m1);
    m1.extend(ss.encrypt_and_hash(&[])?);
    write_hs(io, &m1).await?;

    // <- e, ee, s, es
    let m2 = read_hs(io).await?;
    if m2.len() < DHLEN + DHLEN + TAG + TAG {
        bail!("handshake message 2 too short");
    }
    let re = key32(&m2[..DHLEN])?;
    ss.mix_hash(&re);
    ss.mix_key(&dh(&e.secret, &re)?);
    let rs = key32(&ss.decrypt_and_hash(&m2[DHLEN..DHLEN * 2 + TAG])?)?;
    check_server(&rs)?;
    ss.mix_key(&dh(&e.secret, &rs)?);
    ss.decrypt_and_hash(&m2[DHLEN * 2 + TAG..])?;

    // -> s, se
    let mut m3 = ss.encrypt_and_hash(&local.public_bytes())?;
    ss.mix_key(&dh(&local.secret, &re)?);
    m3.extend(ss.encrypt_and_hash(&[])?);
    write_hs(io, &m3).await?;

    let (c1, c2) = ss.split();
    Ok(Transport { send: c1, recv: c2, remote_static: rs })
}

/// Server side. `check_client` decides whether the client key is authorized.
pub async fn responder<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    local: &Keypair,
    check_client: impl FnOnce(&[u8; 32]) -> Result<()>,
) -> Result<Transport> {
    let mut ss = SymmetricState::new();

    // -> e
    let m1 = read_hs(io).await?;
    if m1.len() < DHLEN {
        bail!("handshake message 1 too short");
    }
    let re = key32(&m1[..DHLEN])?;
    ss.mix_hash(&re);
    ss.decrypt_and_hash(&m1[DHLEN..])?;

    // <- e, ee, s, es
    let e = Keypair::generate()?;
    let mut m2 = e.public_bytes().to_vec();
    ss.mix_hash(&m2);
    ss.mix_key(&dh(&e.secret, &re)?);
    m2.extend(ss.encrypt_and_hash(&local.public_bytes())?);
    ss.mix_key(&dh(&local.secret, &re)?);
    m2.extend(ss.encrypt_and_hash(&[])?);
    write_hs(io, &m2).await?;

    // -> s, se
    let m3 = read_hs(io).await?;
    if m3.len() < DHLEN + TAG + TAG {
        bail!("handshake message 3 too short");
    }
    let rs = key32(&ss.decrypt_and_hash(&m3[..DHLEN + TAG])?)?;
    ss.mix_key(&dh(&e.secret, &rs)?);
    ss.decrypt_and_hash(&m3[DHLEN + TAG..])?;
    check_client(&rs)?;

    let (c1, c2) = ss.split();
    Ok(Transport { send: c2, recv: c1, remote_static: rs })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn handshake_and_transport() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let client = Keypair::generate().unwrap();
        let server = Keypair::generate().unwrap();
        let (spub, cpub) = (server.public_bytes(), client.public_bytes());

        let srv = tokio::spawn(async move {
            responder(&mut b, &server, |k| if *k == cpub { Ok(()) } else { bail!("unauthorized") }).await
        });
        let mut ct = initiator(&mut a, &client, |k| if *k == spub { Ok(()) } else { bail!("pin") })
            .await
            .unwrap();
        let mut st = srv.await.unwrap().unwrap();
        assert_eq!(ct.remote_static, spub);
        assert_eq!(st.remote_static, cpub);

        for msg in [&b"hello gpu"[..], b"", &[7u8; 5000]] {
            let c = ct.send.encrypt(&[], msg).unwrap();
            assert_eq!(st.recv.decrypt(&[], &c).unwrap(), msg);
            let c = st.send.encrypt(&[], msg).unwrap();
            assert_eq!(ct.recv.decrypt(&[], &c).unwrap(), msg);
        }
        let mut c = ct.send.encrypt(&[], b"tamper me").unwrap();
        c[0] ^= 1;
        assert!(st.recv.decrypt(&[], &c).is_err());
    }

    #[tokio::test]
    async fn wrong_pin_is_rejected() {
        let (mut a, mut b) = tokio::io::duplex(4096);
        let server = Keypair::generate().unwrap();
        tokio::spawn(async move {
            let _ = responder(&mut b, &server, |_| Ok(())).await;
        });
        let client = Keypair::generate().unwrap();
        let r = initiator(&mut a, &client, |_| bail!("not the pinned key")).await;
        assert!(r.is_err());
    }
}
