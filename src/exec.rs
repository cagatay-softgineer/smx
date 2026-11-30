//! Runs one job's process on the daemon and streams it to the client.

use crate::gpu;
use crate::mux::{Event, MuxSender};
use crate::proto::{C2S, S2C};
use crate::wire::Decode;
use anyhow::{Context, Result};
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

pub struct JobResult {
    pub code: Option<i32>,
    pub cancelled: bool,
    pub seconds: f64,
    /// Highest VRAM use seen by the 2 s sampler.
    pub peak_mem_mb: u64,
}

/// Spawns `cmd args` in `cwd`, forwards stdout/stderr as `Out` messages,
/// samples the GPU every 2 s, and kills the process on `Cancel` or if the
/// client disconnects. Output is also written to `log_path`. With `stdin`,
/// the process reads a pipe fed by the client's `Stdin`/`StdinEof` messages.
pub async fn run(
    cmd: &str,
    args: &[String],
    env: &[(String, String)],
    cwd: &Path,
    log_path: &Path,
    stdin: bool,
    tx: &MuxSender,
    rx: &mut mpsc::Receiver<Result<Event>>,
) -> Result<JobResult> {
    let mut c = gpu::quiet_command(cmd);
    c.args(args)
        .current_dir(cwd)
        .env("PYTHONUNBUFFERED", "1") // otherwise Python buffers piped output
        .envs(env.iter().map(|(k, v)| (k, v)))
        .stdin(if stdin { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    let mut child = c.spawn().with_context(|| format!("failed to start {cmd:?}"))?;
    let mut stdout = child.stdout.take().context("no stdout")?;
    let mut stderr = child.stderr.take().context("no stderr")?;
    let mut log = tokio::fs::File::create(log_path).await?;
    // A separate writer task, so a child that is slow to read its stdin never
    // stalls stdout forwarding (the client keeps its own backlog small).
    let stdin_tx = child.stdin.take().map(|mut pipe| {
        let (t, mut r) = mpsc::unbounded_channel::<Option<Vec<u8>>>();
        tokio::spawn(async move {
            while let Some(Some(chunk)) = r.recv().await {
                if pipe.write_all(&chunk).await.is_err() {
                    break;
                }
                let _ = pipe.flush().await;
            }
            // `None` or a closed channel: dropping `pipe` closes the child's stdin.
        });
        t
    });
    let mut stdin_tx = stdin_tx;

    let started = Instant::now();
    let mut tick = tokio::time::interval(Duration::from_secs(2));
    let (mut obuf, mut ebuf) = (vec![0u8; 16384], vec![0u8; 16384]);
    let (mut out_open, mut err_open, mut client_open) = (true, true, true);
    let mut cancelled = false;
    let mut peak_mem_mb = 0u64;

    let status = loop {
        tokio::select! {
            r = stdout.read(&mut obuf), if out_open => match r {
                Ok(0) | Err(_) => out_open = false,
                Ok(n) => {
                    log.write_all(&obuf[..n]).await?;
                    let _ = tx.send_msg(&S2C::Out { stderr: false, data: obuf[..n].to_vec() }).await;
                }
            },
            r = stderr.read(&mut ebuf), if err_open => match r {
                Ok(0) | Err(_) => err_open = false,
                Ok(n) => {
                    log.write_all(&ebuf[..n]).await?;
                    let _ = tx.send_msg(&S2C::Out { stderr: true, data: ebuf[..n].to_vec() }).await;
                }
            },
            _ = tick.tick() => {
                if let Some(g) = gpu::stats().await {
                    peak_mem_mb = peak_mem_mb.max(g.mem_used_mb);
                    let _ = tx.send_msg(&S2C::Gpu {
                        util: g.util, mem_used_mb: g.mem_used_mb, mem_total_mb: g.mem_total_mb, temp_c: g.temp_c,
                    }).await;
                }
            }
            ev = rx.recv(), if client_open => {
                let cancel = match ev {
                    Some(Ok(Event::Msg(b))) => match C2S::from_bytes(&b) {
                        Ok(C2S::Cancel) => true,
                        Ok(C2S::Stdin { data }) => {
                            if let Some(t) = &stdin_tx { let _ = t.send(Some(data)); }
                            false
                        }
                        Ok(C2S::StdinEof) => {
                            if let Some(t) = stdin_tx.take() { let _ = t.send(None); }
                            false
                        }
                        _ => false,
                    },
                    Some(Ok(_)) => false,
                    // Client went away: no one to deliver results to.
                    Some(Err(_)) | None => { client_open = false; true }
                };
                if cancel && !cancelled {
                    cancelled = true;
                    let _ = child.start_kill();
                }
            }
            st = child.wait(), if !out_open && !err_open => break st?,
        }
    };
    log.flush().await?;
    Ok(JobResult { code: status.code(), cancelled, seconds: started.elapsed().as_secs_f64(), peak_mem_mb })
}
