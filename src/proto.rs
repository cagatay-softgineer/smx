//! SMX protocol messages and their byte layout.
//!
//! Every message starts with a one-byte tag. Fields follow in the order shown,
//! encoded with [`crate::wire`].
//!
//! Session (one job per connection):
//! ```text
//! C: Hello                         S: Welcome
//! C: Submit                        S: Need{hashes missing from cache}
//! C: blobs for each needed hash    S: Status(Queued) Status(Running)
//!                                  S: Out… Gpu…   (live)
//! C: Stdin… StdinEof (only if Submit.stdin; after Running)
//! C: Cancel (optional)
//!                                  S: Exit, Outputs{files} + blobs
//! C: closes
//! ```
//!
//! Instead of Submit, a client may send any number of StatusReq after Hello
//! and get a DaemonStatus for each (used by `smx dash`).

use crate::wire::{Decode, Encode, Reader, Writer};
use anyhow::{bail, Result};

pub const VERSION: u32 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileEntry {
    /// Relative path with `/` separators.
    pub path: String,
    /// BLAKE3, lowercase hex.
    pub hash: String,
    pub size: u64,
}

/// A blob on the wire is described by the same fields as a manifest entry.
pub type BlobHeader = FileEntry;

impl Encode for FileEntry {
    fn encode(&self, w: &mut Writer) {
        w.str(&self.path);
        w.str(&self.hash);
        w.u64(self.size);
    }
}
impl Decode for FileEntry {
    fn decode(r: &mut Reader) -> Result<Self> {
        Ok(Self { path: r.str()?, hash: r.str()?, size: r.u64()? })
    }
}

// ---------------------------------------------------------------- client → server

#[derive(Debug, Clone, PartialEq)]
pub enum C2S {
    Hello { version: u32, client: String },
    /// `stdin`: the job's stdin is a pipe fed by `Stdin` messages (else it is empty).
    /// `share`: the job may run on the GPU next to other sharing jobs (light, long-lived work such
    /// as live inference streams); otherwise it waits for the GPU to itself.
    Submit { cmd: String, args: Vec<String>, env: Vec<(String, String)>, files: Vec<FileEntry>, stdin: bool, share: bool },
    Cancel,
    StatusReq,
    /// Bytes for the running job's stdin.
    Stdin { data: Vec<u8> },
    /// Closes the running job's stdin.
    StdinEof,
}

impl Encode for C2S {
    fn encode(&self, w: &mut Writer) {
        match self {
            C2S::Hello { version, client } => {
                w.u8(1);
                w.u32(*version);
                w.str(client);
            }
            C2S::Submit { cmd, args, env, files, stdin, share } => {
                w.u8(2);
                w.str(cmd);
                w.list(args, |w, a| w.str(a));
                w.list(env, |w, (k, v)| {
                    w.str(k);
                    w.str(v);
                });
                w.list(files, |w, f| f.encode(w));
                w.bool(*stdin);
                w.bool(*share);
            }
            C2S::Cancel => w.u8(3),
            C2S::StatusReq => w.u8(4),
            C2S::Stdin { data } => {
                w.u8(5);
                w.bytes(data);
            }
            C2S::StdinEof => w.u8(6),
        }
    }
}
impl Decode for C2S {
    fn decode(r: &mut Reader) -> Result<Self> {
        Ok(match r.u8()? {
            1 => C2S::Hello { version: r.u32()?, client: r.str()? },
            2 => C2S::Submit {
                cmd: r.str()?,
                args: r.list(|r| r.str())?,
                env: r.list(|r| Ok((r.str()?, r.str()?)))?,
                files: r.list(FileEntry::decode)?,
                // trailing field, absent from older clients
                stdin: if r.remaining() > 0 { r.bool()? } else { false },
                share: if r.remaining() > 0 { r.bool()? } else { false },
            },
            3 => C2S::Cancel,
            4 => C2S::StatusReq,
            5 => C2S::Stdin { data: r.bytes()?.to_vec() },
            6 => C2S::StdinEof,
            t => bail!("unknown client message tag {t}"),
        })
    }
}

// ---------------------------------------------------------------- server → client

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobState {
    Queued,
    Running,
}

/// A job the daemon is currently handling.
#[derive(Debug, Clone, PartialEq)]
pub struct ActiveJob {
    pub id: String,
    pub client: String,
    pub via: String,
    pub cmd: String,
    /// "uploading", "queued" or "running".
    pub state: String,
    /// Unix seconds.
    pub since: u64,
}

/// A finished job.
#[derive(Debug, Clone, PartialEq)]
pub struct JobRecord {
    pub id: String,
    pub client: String,
    pub via: String,
    pub cmd: String,
    /// Unix seconds.
    pub finished: u64,
    pub seconds: f64,
    pub code: Option<i32>,
    pub cancelled: bool,
    pub peak_mem_mb: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GpuSample {
    pub util: u32,
    pub mem_used_mb: u64,
    pub mem_total_mb: u64,
    pub temp_c: u32,
}

#[derive(Debug, Clone, PartialEq)]
pub struct DaemonStatus {
    pub daemon_version: String,
    pub host: String,
    pub uptime_s: u64,
    pub gpus: Vec<String>,
    pub gpu: Option<GpuSample>,
    pub active: Vec<ActiveJob>,
    pub recent: Vec<JobRecord>,
    pub jobs_done: u64,
    pub store_blobs: u64,
    pub store_bytes: u64,
    pub transports: Vec<String>,
}

impl Encode for DaemonStatus {
    fn encode(&self, w: &mut Writer) {
        w.str(&self.daemon_version);
        w.str(&self.host);
        w.u64(self.uptime_s);
        w.list(&self.gpus, |w, g| w.str(g));
        match &self.gpu {
            None => w.u8(0),
            Some(g) => {
                w.u8(1);
                w.u32(g.util);
                w.u64(g.mem_used_mb);
                w.u64(g.mem_total_mb);
                w.u32(g.temp_c);
            }
        }
        w.list(&self.active, |w, j| {
            w.str(&j.id);
            w.str(&j.client);
            w.str(&j.via);
            w.str(&j.cmd);
            w.str(&j.state);
            w.u64(j.since);
        });
        w.list(&self.recent, |w, j| {
            w.str(&j.id);
            w.str(&j.client);
            w.str(&j.via);
            w.str(&j.cmd);
            w.u64(j.finished);
            w.f64(j.seconds);
            w.opt_i32(j.code);
            w.bool(j.cancelled);
            w.u64(j.peak_mem_mb);
        });
        w.u64(self.jobs_done);
        w.u64(self.store_blobs);
        w.u64(self.store_bytes);
        w.list(&self.transports, |w, t| w.str(t));
    }
}
impl Decode for DaemonStatus {
    fn decode(r: &mut Reader) -> Result<Self> {
        Ok(Self {
            daemon_version: r.str()?,
            host: r.str()?,
            uptime_s: r.u64()?,
            gpus: r.list(|r| r.str())?,
            gpu: match r.u8()? {
                0 => None,
                1 => Some(GpuSample { util: r.u32()?, mem_used_mb: r.u64()?, mem_total_mb: r.u64()?, temp_c: r.u32()? }),
                x => bail!("invalid option tag {x}"),
            },
            active: r.list(|r| {
                Ok(ActiveJob { id: r.str()?, client: r.str()?, via: r.str()?, cmd: r.str()?, state: r.str()?, since: r.u64()? })
            })?,
            recent: r.list(|r| {
                Ok(JobRecord {
                    id: r.str()?,
                    client: r.str()?,
                    via: r.str()?,
                    cmd: r.str()?,
                    finished: r.u64()?,
                    seconds: r.f64()?,
                    code: r.opt_i32()?,
                    cancelled: r.bool()?,
                    peak_mem_mb: r.u64()?,
                })
            })?,
            jobs_done: r.u64()?,
            store_blobs: r.u64()?,
            store_bytes: r.u64()?,
            transports: r.list(|r| r.str())?,
        })
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum S2C {
    Welcome { version: u32, host: String, gpus: Vec<String> },
    Need { job_id: String, hashes: Vec<String> },
    Status { state: JobState },
    Out { stderr: bool, data: Vec<u8> },
    Gpu { util: u32, mem_used_mb: u64, mem_total_mb: u64, temp_c: u32 },
    Exit { code: Option<i32>, seconds: f64, cancelled: bool },
    Outputs { files: Vec<FileEntry> },
    Error { message: String },
    DaemonStatus(DaemonStatus),
}

impl Encode for S2C {
    fn encode(&self, w: &mut Writer) {
        match self {
            S2C::Welcome { version, host, gpus } => {
                w.u8(1);
                w.u32(*version);
                w.str(host);
                w.list(gpus, |w, g| w.str(g));
            }
            S2C::Need { job_id, hashes } => {
                w.u8(2);
                w.str(job_id);
                w.list(hashes, |w, h| w.str(h));
            }
            S2C::Status { state } => {
                w.u8(3);
                w.u8(match state {
                    JobState::Queued => 0,
                    JobState::Running => 1,
                });
            }
            S2C::Out { stderr, data } => {
                w.u8(4);
                w.bool(*stderr);
                w.bytes(data);
            }
            S2C::Gpu { util, mem_used_mb, mem_total_mb, temp_c } => {
                w.u8(5);
                w.u32(*util);
                w.u64(*mem_used_mb);
                w.u64(*mem_total_mb);
                w.u32(*temp_c);
            }
            S2C::Exit { code, seconds, cancelled } => {
                w.u8(6);
                w.opt_i32(*code);
                w.f64(*seconds);
                w.bool(*cancelled);
            }
            S2C::Outputs { files } => {
                w.u8(7);
                w.list(files, |w, f| f.encode(w));
            }
            S2C::Error { message } => {
                w.u8(8);
                w.str(message);
            }
            S2C::DaemonStatus(st) => {
                w.u8(9);
                st.encode(w);
            }
        }
    }
}
impl Decode for S2C {
    fn decode(r: &mut Reader) -> Result<Self> {
        Ok(match r.u8()? {
            1 => S2C::Welcome { version: r.u32()?, host: r.str()?, gpus: r.list(|r| r.str())? },
            2 => S2C::Need { job_id: r.str()?, hashes: r.list(|r| r.str())? },
            3 => S2C::Status {
                state: match r.u8()? {
                    0 => JobState::Queued,
                    1 => JobState::Running,
                    s => bail!("unknown job state {s}"),
                },
            },
            4 => S2C::Out { stderr: r.bool()?, data: r.bytes()?.to_vec() },
            5 => S2C::Gpu { util: r.u32()?, mem_used_mb: r.u64()?, mem_total_mb: r.u64()?, temp_c: r.u32()? },
            6 => S2C::Exit { code: r.opt_i32()?, seconds: r.f64()?, cancelled: r.bool()? },
            7 => S2C::Outputs { files: r.list(FileEntry::decode)? },
            8 => S2C::Error { message: r.str()? },
            9 => S2C::DaemonStatus(DaemonStatus::decode(r)?),
            t => bail!("unknown server message tag {t}"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let f = FileEntry { path: "a/b.py".into(), hash: "ab".repeat(32), size: 42 };
        let cs = [
            C2S::Hello { version: 0, client: "desk".into() },
            C2S::Submit {
                cmd: "python".into(),
                args: vec!["train.py".into(), "--epochs=3".into()],
                env: vec![("K".into(), "V".into())],
                files: vec![f.clone()],
                stdin: true,
                share: true,
            },
            C2S::Cancel,
            C2S::StatusReq,
            C2S::Stdin { data: vec![0, 1, 255, 7] },
            C2S::StdinEof,
        ];
        for m in cs {
            assert_eq!(C2S::from_bytes(&m.to_bytes()).unwrap(), m);
        }
        let ss = [
            S2C::Welcome { version: 0, host: "rog".into(), gpus: vec!["RTX 3060".into()] },
            S2C::Need { job_id: "j1".into(), hashes: vec![f.hash.clone()] },
            S2C::Status { state: JobState::Running },
            S2C::Out { stderr: true, data: b"\x00\xffhi\r".to_vec() },
            S2C::Gpu { util: 99, mem_used_mb: 5000, mem_total_mb: 6144, temp_c: 80 },
            S2C::Exit { code: Some(-1), seconds: 1.5, cancelled: false },
            S2C::Exit { code: None, seconds: 0.0, cancelled: true },
            S2C::Outputs { files: vec![f] },
            S2C::Error { message: "boom".into() },
            S2C::DaemonStatus(DaemonStatus {
                daemon_version: "0.1.0".into(),
                host: "rog".into(),
                uptime_s: 3600,
                gpus: vec!["RTX 3060".into()],
                gpu: Some(GpuSample { util: 50, mem_used_mb: 1, mem_total_mb: 2, temp_c: 60 }),
                active: vec![ActiveJob { id: "j".into(), client: "d".into(), via: "udp".into(), cmd: "python".into(), state: "running".into(), since: 9 }],
                recent: vec![JobRecord { id: "k".into(), client: "d".into(), via: "tcp".into(), cmd: "x".into(), finished: 1, seconds: 2.5, code: None, cancelled: true, peak_mem_mb: 7 }],
                jobs_done: 3,
                store_blobs: 4,
                store_bytes: 5,
                transports: vec!["udp/0.0.0.0:7443".into()],
            }),
        ];
        for m in ss {
            assert_eq!(S2C::from_bytes(&m.to_bytes()).unwrap(), m);
        }
    }

    #[test]
    fn rejects_garbage() {
        assert!(C2S::from_bytes(&[9]).is_err());
        assert!(S2C::from_bytes(&[4, 1, 0xff, 0xff, 0xff, 0xff]).is_err());
        assert!(C2S::from_bytes(&[3, 0]).is_err()); // trailing byte
    }
}
