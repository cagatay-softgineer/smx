//! SMX — Streaming Multiprocessor eXchange.
//!
//! A job-level GPU offload protocol. Instead of remoting individual CUDA calls
//! (one network round trip per call), SMX ships the whole job — code, data and
//! command — to the GPU machine once, runs it there, streams output and GPU
//! stats back, then returns the files the job produced.
//!
//! Layer stack (each layer is its own module and only talks to the one below):
//!
//! ```text
//!   bin/smx, bin/smxd   CLI client / daemon (session logic)
//!   exec, gpu           process runner, nvidia-smi stats      (daemon side)
//!   store, files        content-addressed blob cache, workspace scanning
//!   proto               SMX messages (Hello, Submit, Out, Exit, …)
//!   mux                 frames: messages + interleaved file blobs, priorities
//!   channel             encrypted, length-prefixed records
//!   noise               Noise_XX_25519_ChaChaPoly_SHA256 handshake
//!   wire                binary encoding primitives
//!   transport           any AsyncRead + AsyncWrite byte stream (TCP today)
//! ```

pub mod channel;
pub mod client;
pub mod dash;
pub mod exec;
pub mod files;
pub mod gpu;
pub mod identity;
pub mod mux;
pub mod noise;
pub mod proto;
pub mod store;
pub mod udp;
pub mod wire;

/// Default port for smxd (TCP and UDP).
pub const DEFAULT_PORT: u16 = 7443;

/// `HH:MM:SS` (UTC) for log lines, without pulling in a date library.
pub fn now_hms() -> String {
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
        % 86_400;
    format!("{:02}:{:02}:{:02}Z", s / 3600, (s / 60) % 60, s % 60)
}
