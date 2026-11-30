//! smx — the SMX client. Sends a job to a GPU host and shows it live.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use smx::files::{human_bytes, safe_rel_path, scan};
use smx::client::{connect, next_msg, Transport};
use smx::mux::Event;
use smx::proto::{BlobHeader, FileEntry, JobState, C2S, S2C, VERSION};
use smx::store::BlobSink;
use smx::wire::Decode;
use smx::identity;
use std::collections::HashMap;
use std::io::Write;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "smx", version, about = "SMX: send GPU jobs to a remote machine")]
struct Cli {
    /// Transport: our own UDP protocol (SXT) or plain TCP
    #[arg(long, global = true, value_enum, default_value_t = Transport::Udp)]
    transport: Transport,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print this machine's public key (authorize it on the host with `smxd authorize`)
    Id,
    /// Manage GPU hosts
    Host {
        #[command(subcommand)]
        cmd: HostCmd,
    },
    /// Connect to a host and show its GPUs
    Info {
        #[arg(long)]
        host: Option<String>,
    },
    /// Live status page for a host (also used by YL Control), at http://127.0.0.1:<port>/
    Dash {
        #[arg(long)]
        host: Option<String>,
        /// Use this address instead of the saved one (same pinned key)
        #[arg(long)]
        addr: Option<String>,
        #[arg(long, default_value_t = 7480)]
        port: u16,
        /// Don't open a browser window
        #[arg(long)]
        no_open: bool,
    },
    /// Run a command on a GPU host, e.g. `smx run -- python train.py --epochs 3`
    Run {
        /// Host name from `smx host list` (default: the first one)
        #[arg(long)]
        host: Option<String>,
        /// Directory to upload as the job's working directory
        #[arg(long, default_value = ".")]
        dir: PathBuf,
        /// Where to put files the job creates or changes (default: <dir>/smx-out/<job-id>)
        #[arg(long)]
        out: Option<PathBuf>,
        /// Extra environment variable, KEY=VALUE (repeatable)
        #[arg(short = 'e', long = "env")]
        env: Vec<String>,
        /// Stream this process's stdin to the job's stdin (for live/interactive jobs)
        #[arg(long)]
        stdin: bool,
        /// Share the GPU with other --share jobs instead of waiting for it alone
        /// (for light, long-running work such as live inference streams)
        #[arg(long)]
        share: bool,
        #[arg(required = true, num_args = 1.., trailing_var_arg = true, allow_hyphen_values = true)]
        command: Vec<String>,
    },
}

#[derive(Subcommand)]
enum HostCmd {
    /// Add or replace a host: `smx host add laptop 192.168.1.50 <smxd id>`
    Add { name: String, addr: String, key: String },
    List,
    Remove { name: String },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let tr = cli.transport;
    let code = match cli.cmd {
        Cmd::Id => {
            println!("{}", hex::encode(identity::load_or_create()?.public_bytes()));
            0
        }
        Cmd::Host { cmd } => {
            host_cmd(cmd)?;
            0
        }
        Cmd::Info { host } => {
            let c = connect(host.as_deref(), tr).await?;
            println!("{} ({}) — SMX/{}", c.name, c.addr, VERSION);
            for g in &c.gpus {
                println!("  {g}");
            }
            c.close().await;
            0
        }
        Cmd::Dash { host, addr, port, no_open } => {
            smx::dash::serve(host, addr, port, !no_open).await?;
            0
        }
        Cmd::Run { host, dir, out, env, stdin, share, command } => run(host.as_deref(), tr, dir, out, env, stdin, share, command).await?,
    };
    std::process::exit(code);
}

fn host_cmd(cmd: HostCmd) -> Result<()> {
    let mut hosts = identity::load_hosts()?;
    match cmd {
        HostCmd::Add { name, addr, key } => {
            let addr = if addr.contains(':') { addr } else { format!("{addr}:{}", smx::DEFAULT_PORT) };
            let key = identity::parse_key(&key)?;
            hosts.retain(|h| h.name != name);
            hosts.push(identity::Host { name: name.clone(), addr, key });
            identity::save_hosts(&hosts)?;
            println!("saved host {name}");
        }
        HostCmd::List => {
            for h in &hosts {
                println!("{:<12} {:<24} {}…", h.name, h.addr, &hex::encode(h.key)[..16]);
            }
        }
        HostCmd::Remove { name } => {
            hosts.retain(|h| h.name != name);
            identity::save_hosts(&hosts)?;
        }
    }
    Ok(())
}

async fn run(
    host: Option<&str>,
    tr: Transport,
    dir: PathBuf,
    out: Option<PathBuf>,
    env: Vec<String>,
    stdin: bool,
    share: bool,
    command: Vec<String>,
) -> Result<i32> {
    let root = dir.canonicalize().with_context(|| format!("no such directory {}", dir.display()))?;
    // Drop Windows' verbatim `\\?\` prefix so printed paths are normal.
    let root = PathBuf::from(root.to_string_lossy().trim_start_matches(r"\\?\").to_string());
    let env = env
        .iter()
        .map(|kv| kv.split_once('=').map(|(k, v)| (k.to_string(), v.to_string())).with_context(|| format!("bad -e {kv:?}, want KEY=VALUE")))
        .collect::<Result<Vec<_>>>()?;
    let r2 = root.clone();
    let entries = tokio::task::spawn_blocking(move || scan(&r2)).await??;
    let total: u64 = entries.iter().map(|(e, _)| e.size).sum();
    eprintln!("[smx] {} files ({}) in {}", entries.len(), human_bytes(total), root.display());

    let mut c = connect(host, tr).await?;
    eprintln!("[smx] connected to {} ({}) — {}", c.name, c.addr, if c.gpus.is_empty() { "no GPU reported".into() } else { c.gpus.join(", ") });

    let (cmd, args) = (command[0].clone(), command[1..].to_vec());
    let files: Vec<FileEntry> = entries.iter().map(|(e, _)| e.clone()).collect();
    c.tx.send_msg(&C2S::Submit { cmd: cmd.clone(), args: args.clone(), env, files, stdin, share }).await?;
    let (job_id, need) = match next_msg(&mut c.rx).await? {
        S2C::Need { job_id, hashes } => (job_id, hashes),
        S2C::Error { message } => bail!("host: {message}"),
        other => bail!("expected Need, got {other:?}"),
    };

    // ---- upload only what the host's cache lacks
    let by_hash: HashMap<&str, &(FileEntry, PathBuf)> = entries.iter().map(|e| (e.0.hash.as_str(), e)).collect();
    let up: u64 = need.iter().filter_map(|h| by_hash.get(h.as_str())).map(|e| e.0.size).sum();
    eprintln!("[smx] job {job_id}: uploading {} ({} of {} files; rest cached on host)", human_bytes(up), need.len(), entries.len());
    let started = std::time::Instant::now();
    for h in &need {
        let (e, path) = by_hash.get(h.as_str()).with_context(|| format!("host asked for unknown hash {h}"))?;
        c.tx.send_file(path, e).await?;
    }

    // ---- Ctrl-C → Cancel; second Ctrl-C quits immediately
    let ctl = c.tx.clone();
    let ctrlc = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            eprintln!("\n[smx] cancelling job (Ctrl-C again to quit now)");
            let _ = ctl.send_msg(&C2S::Cancel).await;
            if tokio::signal::ctrl_c().await.is_ok() {
                std::process::exit(130);
            }
        }
    });

    // ---- live output, then results
    let out_dir = out.unwrap_or_else(|| root.join("smx-out").join(&job_id));
    let mut sink = BlobSink::default();
    let (mut expected, mut received) = (None::<usize>, 0usize);
    let mut exit = None;
    let (mut peak_mem, mut total_mem, mut max_temp, mut max_util) = (0u64, 0u64, 0u32, 0u32);
    let (mut stdout, mut stderr) = (std::io::stdout(), std::io::stderr());
    let mut stdin_task: Option<tokio::task::JoinHandle<()>> = None;

    while expected != Some(received) {
        let ev = match c.rx.recv().await {
            Some(ev) => ev?,
            None => bail!("connection to host lost"),
        };
        match ev {
            Event::Msg(b) => match S2C::from_bytes(&b)? {
                S2C::Status { state: JobState::Queued } => eprintln!("[smx] queued (waiting for the GPU)"),
                S2C::Status { state: JobState::Running } => {
                    eprintln!("[smx] running `{}` (started after {:.1}s)\n", command.join(" "), started.elapsed().as_secs_f64());
                    if stdin && stdin_task.is_none() {
                        stdin_task = Some(tokio::spawn(forward_stdin(c.tx.clone())));
                    }
                }
                S2C::Out { stderr: false, data } => {
                    stdout.write_all(&data)?;
                    stdout.flush()?;
                }
                S2C::Out { stderr: true, data } => {
                    stderr.write_all(&data)?;
                    stderr.flush()?;
                }
                S2C::Gpu { util, mem_used_mb, mem_total_mb, temp_c } => {
                    peak_mem = peak_mem.max(mem_used_mb);
                    total_mem = mem_total_mb;
                    max_temp = max_temp.max(temp_c);
                    max_util = max_util.max(util);
                }
                S2C::Exit { code, seconds, cancelled } => exit = Some((code, seconds, cancelled)),
                S2C::Outputs { files } => {
                    if !files.is_empty() {
                        let size: u64 = files.iter().map(|f| f.size).sum();
                        eprintln!("[smx] downloading {} output file(s) ({})", files.len(), human_bytes(size));
                    }
                    expected = Some(files.len());
                }
                S2C::Error { message } => bail!("host: {message}"),
                other => bail!("unexpected {other:?}"),
            },
            blob => {
                let od = out_dir.clone();
                if sink.feed(blob, move |h: &BlobHeader| Ok(od.join(safe_rel_path(&h.path)?))).await?.is_some() {
                    received += 1;
                }
            }
        }
    }
    ctrlc.abort();
    if let Some(t) = stdin_task {
        t.abort();
    }

    let (code, seconds, cancelled) = exit.context("host sent outputs without an exit status")?;
    let mut summary = format!(
        "[smx] {} in {seconds:.1}s",
        match (cancelled, code) {
            (true, _) => "cancelled".to_string(),
            (_, Some(c)) => format!("exit {c}"),
            (_, None) => "killed".to_string(),
        }
    );
    if total_mem > 0 {
        summary += &format!(" · peak VRAM {:.1}/{:.1} GB · max util {max_util}% · max {max_temp}°C", peak_mem as f64 / 1024.0, total_mem as f64 / 1024.0);
    }
    if received > 0 {
        summary += &format!(" · outputs → {}", out_dir.display());
    }
    eprintln!("\n{summary}");
    c.close().await;
    Ok(if cancelled { 130 } else { code.unwrap_or(1) })
}

/// Copies local stdin to the job in chunks, then closes the job's stdin.
async fn forward_stdin(tx: smx::mux::MuxSender) {
    use tokio::io::AsyncReadExt;
    let mut input = tokio::io::stdin();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        match input.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if tx.send_msg(&C2S::Stdin { data: buf[..n].to_vec() }).await.is_err() {
                    return;
                }
            }
        }
    }
    let _ = tx.send_msg(&C2S::StdinEof).await;
}
