//! Long-term keys and trust lists (like SSH's id + known_hosts + authorized_keys).
//!
//! All files live in `%APPDATA%\smx\` (Windows) or `~/.config/smx/`:
//!
//! * `identity.key`            — this machine's X25519 secret (hex). Keep private.
//! * `hosts.txt`               — client side: `name  addr:port  server-public-key`
//! * `authorized_clients.txt`  — daemon side: `client-public-key  comment`

use crate::noise::Keypair;
use anyhow::{bail, Context, Result};
use std::io::Write;
use std::path::PathBuf;

/// `SMX_HOME` (if set) holds config and data together, for tests and
/// running a second daemon on one machine.
fn home_override(sub: &str) -> Option<PathBuf> {
    std::env::var_os("SMX_HOME").map(|h| PathBuf::from(h).join(sub))
}

pub fn config_dir() -> Result<PathBuf> {
    let d = match home_override("config") {
        Some(d) => d,
        None => dirs::config_dir().context("no config directory")?.join("smx"),
    };
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

pub fn data_dir() -> Result<PathBuf> {
    let d = match home_override("data") {
        Some(d) => d,
        None => dirs::data_local_dir().context("no data directory")?.join("smx"),
    };
    std::fs::create_dir_all(&d)?;
    Ok(d)
}

pub fn load_or_create() -> Result<Keypair> {
    let path = config_dir()?.join("identity.key");
    if path.exists() {
        let s = std::fs::read_to_string(&path)?;
        return Ok(Keypair::from_secret_bytes(parse_key(s.trim()).context("corrupt identity.key")?));
    }
    let kp = Keypair::generate()?;
    std::fs::write(&path, hex::encode(kp.secret_bytes()))?;
    Ok(kp)
}

pub fn parse_key(s: &str) -> Result<[u8; 32]> {
    let v = hex::decode(s.trim()).context("key must be 64 hex characters")?;
    v.try_into().map_err(|_| anyhow::anyhow!("key must be 32 bytes (64 hex characters)"))
}

// ---------------------------------------------------------------- hosts (client)

#[derive(Clone)]
pub struct Host {
    pub name: String,
    pub addr: String,
    pub key: [u8; 32],
}

fn hosts_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("hosts.txt"))
}

pub fn load_hosts() -> Result<Vec<Host>> {
    let path = hosts_path()?;
    if !path.exists() {
        return Ok(vec![]);
    }
    let mut out = vec![];
    for (i, line) in std::fs::read_to_string(&path)?.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let p: Vec<&str> = line.split_whitespace().collect();
        if p.len() != 3 {
            bail!("{}:{}: expected `name addr key`", path.display(), i + 1);
        }
        out.push(Host { name: p[0].into(), addr: p[1].into(), key: parse_key(p[2])? });
    }
    Ok(out)
}

pub fn save_hosts(hosts: &[Host]) -> Result<()> {
    let mut s = String::from("# name  addr:port  server-public-key\n");
    for h in hosts {
        s += &format!("{}  {}  {}\n", h.name, h.addr, hex::encode(h.key));
    }
    std::fs::write(hosts_path()?, s)?;
    Ok(())
}

/// By name, or the first host when `name` is None.
pub fn find_host(name: Option<&str>) -> Result<Host> {
    let hosts = load_hosts()?;
    match name {
        Some(n) => hosts.into_iter().find(|h| h.name == n).with_context(|| format!("unknown host {n:?} (see `smx host list`)")),
        None => hosts.into_iter().next().context("no hosts yet — add one with `smx host add <name> <addr> <key>`"),
    }
}

// ---------------------------------------------------------------- authorized clients (daemon)

fn authorized_path() -> Result<PathBuf> {
    Ok(config_dir()?.join("authorized_clients.txt"))
}

/// Read on every connection, so `smxd authorize` takes effect without restart.
pub fn is_authorized(key: &[u8; 32]) -> Result<bool> {
    let path = authorized_path()?;
    if !path.exists() {
        return Ok(false);
    }
    let want = hex::encode(key);
    Ok(std::fs::read_to_string(path)?
        .lines()
        .filter_map(|l| l.split_whitespace().next())
        .any(|k| k.eq_ignore_ascii_case(&want)))
}

pub fn authorize(key: &str, comment: &str) -> Result<bool> {
    let k = parse_key(key)?;
    if is_authorized(&k)? {
        return Ok(false);
    }
    let mut f = std::fs::OpenOptions::new().create(true).append(true).open(authorized_path()?)?;
    writeln!(f, "{}  {}", hex::encode(k), comment)?;
    Ok(true)
}
