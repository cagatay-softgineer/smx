//! SXT packet format. One UDP datagram = one packet.
//!
//! ```text
//! header (12 B): magic "SX" | version u8 | type u8 | conn_id u64
//! SYN     1: window u32
//! SYNACK  2: window u32
//! DATA    3: offset u64 | fin u8 | payload (rest of datagram)
//! ACK     4: cum u64 | window u32 | n u8 | n × (start u64, end u64)
//! PING    5: (empty)
//! RST     6: (empty)
//! ```
//!
//! Offsets count stream bytes; a FIN occupies one virtual byte after the
//! data, so `cum = final_size + 1` acknowledges the FIN. Headers are not
//! authenticated — the encrypted channel above detects any tampering with
//! payload bytes.

use crate::wire::{Reader, Writer};
use anyhow::{bail, Result};

pub const MAGIC: [u8; 2] = *b"SX";
pub const VERSION: u8 = 1;
pub const HEADER_LEN: usize = 12;
/// Payload bytes per DATA packet. 1400 + 21 header + 28 IP/UDP fits a 1500 MTU
/// with room for VPN/PPPoE overhead.
pub const MSS: usize = 1400;
pub const MAX_DATAGRAM: usize = 1500;
pub const MAX_SACKS: usize = 16;

pub const T_SYN: u8 = 1;
pub const T_SYNACK: u8 = 2;
pub const T_DATA: u8 = 3;
pub const T_ACK: u8 = 4;
pub const T_PING: u8 = 5;
pub const T_RST: u8 = 6;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Packet {
    Syn { window: u32 },
    SynAck { window: u32 },
    Data { offset: u64, fin: bool, payload: Vec<u8> },
    Ack { cum: u64, window: u32, sacks: Vec<(u64, u64)> },
    Ping,
    Rst,
}

pub fn encode(conn_id: u64, p: &Packet) -> Vec<u8> {
    let mut w = Writer::new();
    w.raw(&MAGIC);
    w.u8(VERSION);
    w.u8(match p {
        Packet::Syn { .. } => T_SYN,
        Packet::SynAck { .. } => T_SYNACK,
        Packet::Data { .. } => T_DATA,
        Packet::Ack { .. } => T_ACK,
        Packet::Ping => T_PING,
        Packet::Rst => T_RST,
    });
    w.u64(conn_id);
    match p {
        Packet::Syn { window } | Packet::SynAck { window } => w.u32(*window),
        Packet::Data { offset, fin, payload } => {
            w.u64(*offset);
            w.bool(*fin);
            w.raw(payload);
        }
        Packet::Ack { cum, window, sacks } => {
            w.u64(*cum);
            w.u32(*window);
            let n = sacks.len().min(MAX_SACKS);
            w.u8(n as u8);
            for (s, e) in &sacks[..n] {
                w.u64(*s);
                w.u64(*e);
            }
        }
        Packet::Ping | Packet::Rst => {}
    }
    w.into_bytes()
}

/// Cheap header check used by the endpoint to route datagrams.
pub fn peek(b: &[u8]) -> Option<(u64, u8)> {
    if b.len() < HEADER_LEN || b[..2] != MAGIC || b[2] != VERSION {
        return None;
    }
    Some((u64::from_be_bytes(b[4..12].try_into().ok()?), b[3]))
}

pub fn decode(b: &[u8]) -> Result<(u64, Packet)> {
    let Some((id, ty)) = peek(b) else { bail!("not an SXT packet") };
    let mut r = Reader::new(&b[HEADER_LEN..]);
    let p = match ty {
        T_SYN => Packet::Syn { window: r.u32()? },
        T_SYNACK => Packet::SynAck { window: r.u32()? },
        T_DATA => Packet::Data { offset: r.u64()?, fin: r.bool()?, payload: r.rest().to_vec() },
        T_ACK => {
            let cum = r.u64()?;
            let window = r.u32()?;
            let n = r.u8()? as usize;
            if n > MAX_SACKS {
                bail!("too many SACK ranges");
            }
            let mut sacks = Vec::with_capacity(n);
            for _ in 0..n {
                let (s, e) = (r.u64()?, r.u64()?);
                if s >= e {
                    bail!("empty SACK range");
                }
                sacks.push((s, e));
            }
            Packet::Ack { cum, window, sacks }
        }
        T_PING => Packet::Ping,
        T_RST => Packet::Rst,
        t => bail!("unknown packet type {t}"),
    };
    r.finish()?;
    Ok((id, p))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        for p in [
            Packet::Syn { window: 7 },
            Packet::SynAck { window: u32::MAX },
            Packet::Data { offset: 1 << 40, fin: true, payload: vec![1, 2, 3] },
            Packet::Data { offset: 0, fin: false, payload: vec![] },
            Packet::Ack { cum: 99, window: 5, sacks: vec![(100, 200), (300, 301)] },
            Packet::Ping,
            Packet::Rst,
        ] {
            let b = encode(0xdead_beef, &p);
            assert!(b.len() <= HEADER_LEN + 21 + MSS);
            assert_eq!(decode(&b).unwrap(), (0xdead_beef, p));
        }
        assert!(decode(b"XX\x01\x05abcdefgh").is_err());
        assert!(decode(&encode(1, &Packet::Ack { cum: 0, window: 0, sacks: vec![(5, 5)] })).is_err());
    }
}
