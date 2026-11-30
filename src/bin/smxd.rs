//! smxd — the SMX daemon. Runs on the GPU machine.

use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use smx::channel::{SecureReader, SecureWriter};
use smx::files::{changed_files, safe_rel_path, valid_hash};
use smx::mux::{self, Event, MuxSender};
use smx::proto::{ActiveJob, BlobHeader, DaemonStatus, GpuSample, JobRecord, JobState, C2S, S2C, VERSION};
use smx::store::{BlobSink, BlobStore};
use smx::wire::Decode;
use smx::{exec, gpu, identity, noise};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

#[derive(Parser)]
#[command(name = "smxd", version, about = "SMX daemon: runs GPU jobs sent by smx clients")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Print this machine's public key (clients pin it with `smx host add`)
    Id,
    /// Allow a client public key (from `smx id`) to submit jobs
    Authorize { key: String, #[arg(default_value = "")] comment: String },
    /// Accept and run jobs
    Serve {
        /// TCP listen address ("off" to disable)
        #[arg(long, alias = "listen", default_value_t = format!("0.0.0.0:{}", smx::DEFAULT_PORT))]
        tcp: String,
        /// UDP (SXT transport) listen address ("off" to disable)
        #[arg(long, default_value_t = format!("0.0.0.0:{}", smx::DEFAULT_PORT))]
        udp: String,
        /// How many `share` jobs may run on the GPU at the same time
        #[arg(long, default_value_t = 8)]
        max_shared: usize,
    },
}

static LOG: OnceLock<Mutex<std::fs::File>> = OnceLock::new();

/// Logs to stderr and to `%LOCALAPPDATA%\smx\smxd.log`.
macro_rules! log {
    ($($t:tt)*) => {{
        let line = format!("{} {}\n", smx::now_hms(), format!($($t)*));
        eprint!("{line}");
        if let Some(f) = LOG.get() {
            if let Ok(mut f) = f.lock() { let _ = f.write_all(line.as_bytes()); }
        }
    }};
}

#[tokio::main]
async fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Id => println!("{}", hex::encode(identity::load_or_create()?.public_bytes())),
        Cmd::Authorize { key, comment } => {
            if identity::authorize(&key, &comment)? {
                println!("authorized {key}");
            } else {
                println!("already authorized");
            }
        }
        Cmd::Serve { tcp, udp, max_shared } => serve(&tcp, &udp, max_shared).await?,
    }
    Ok(())
}

struct Daemon {
    keypair: noise::Keypair,
    store: BlobStore,
    jobs: PathBuf,
    host: String,
    /// Exclusive jobs take it for writing (the GPU to themselves); `share` jobs take it for
    /// reading, so they run side by side. tokio's RwLock is fair: a waiting exclusive job
    /// stops new shared ones from cutting in front of it.
    gpu_lock: tokio::sync::RwLock<()>,
    /// Caps how many shared jobs run at once (`serve --max-shared`).
    shared_slots: tokio::sync::Semaphore,
    // ---- live state for `C2S::StatusReq` (smx dash)
    started: Instant,
    transports: Mutex<Vec<String>>,
    active: Mutex<HashMap<String, ActiveJob>>,
    recent: Mutex<VecDeque<JobRecord>>,
    jobs_done: AtomicU64,
    blobs_root: PathBuf,
    store_cache: Mutex<Option<(Instant, u64, u64)>>,
    /// GPU names (read once) and the latest sample from the 2 s background
    /// sampler, so a status reply never waits on nvidia-smi (~1 s on laptops).
    gpu_names: Vec<String>,
    gpu_now: Mutex<Option<GpuSample>>,
}

const RECENT_JOBS: usize = 20;
/// Finished job folders kept on disk (each holds a copy of the job's inputs and its outputs).
const KEEP_JOB_DIRS: usize = 10;

/// Deletes all but the newest `KEEP_JOB_DIRS` job folders, never one of a job still active.
fn prune_job_dirs(jobs: &std::path::Path, active: &HashSet<String>) -> (usize, u64) {
    let Ok(rd) = std::fs::read_dir(jobs) else { return (0, 0) };
    let mut dirs: Vec<(std::time::SystemTime, PathBuf, String)> = rd
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
        .filter_map(|e| {
            let name = e.file_name().to_string_lossy().into_owned();
            let t = e.metadata().and_then(|m| m.modified()).ok()?;
            Some((t, e.path(), name))
        })
        .filter(|(_, _, name)| !active.contains(name))
        .collect();
    dirs.sort_by(|a, b| b.0.cmp(&a.0)); // newest first
    let (mut n, mut bytes) = (0, 0u64);
    for (_, path, _) in dirs.into_iter().skip(KEEP_JOB_DIRS) {
        let size: u64 = walkdir::WalkDir::new(&path)
            .into_iter()
            .filter_map(|e| e.ok())
            .filter_map(|e| e.metadata().ok())
            .filter(|m| m.is_file())
            .map(|m| m.len())
            .sum();
        if std::fs::remove_dir_all(&path).is_ok() {
            n += 1;
            bytes += size;
        }
    }
    (n, bytes)
}

fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl Daemon {
    /// Prunes old job folders in the background and logs what it freed.
    fn prune_jobs(self: &Arc<Self>) {
        let (jobs, active) = (self.jobs.clone(), self.active.lock().unwrap().keys().cloned().collect::<HashSet<_>>());
        tokio::task::spawn_blocking(move || {
            let (n, bytes) = prune_job_dirs(&jobs, &active);
            if n > 0 {
                log!("pruned {n} old job folders ({:.1} MB)", bytes as f64 / 1e6);
            }
        });
    }

    fn set_job_state(&self, id: &str, state: &str) {
        if let Some(j) = self.active.lock().unwrap().get_mut(id) {
            j.state = state.into();
            j.since = unix_now();
        }
    }

    /// Blob count and bytes, recomputed at most every 15 s.
    async fn store_stats(&self) -> (u64, u64) {
        if let Some((t, n, b)) = *self.store_cache.lock().unwrap() {
            if t.elapsed() < Duration::from_secs(15) {
                return (n, b);
            }
        }
        let root = self.blobs_root.clone();
        let (n, b) = tokio::task::spawn_blocking(move || {
            walkdir::WalkDir::new(root)
                .into_iter()
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file() && !e.file_name().to_string_lossy().ends_with(".smx-partial"))
                .fold((0u64, 0u64), |(n, b), e| (n + 1, b + e.metadata().map(|m| m.len()).unwrap_or(0)))
        })
        .await
        .unwrap_or((0, 0));
        *self.store_cache.lock().unwrap() = Some((Instant::now(), n, b));
        (n, b)
    }

    async fn status(&self) -> DaemonStatus {
        let gpu = self.gpu_now.lock().unwrap().clone();
        let (store_blobs, store_bytes) = self.store_stats().await;
        let mut active: Vec<ActiveJob> = self.active.lock().unwrap().values().cloned().collect();
        active.sort_by_key(|j| j.since);
        DaemonStatus {
            daemon_version: env!("CARGO_PKG_VERSION").into(),
            host: self.host.clone(),
            uptime_s: self.started.elapsed().as_secs(),
            gpus: self.gpu_names.clone(),
            gpu,
            active,
            recent: self.recent.lock().unwrap().iter().cloned().collect(),
            jobs_done: self.jobs_done.load(Ordering::Relaxed),
            store_blobs,
            store_bytes,
            transports: self.transports.lock().unwrap().clone(),
        }
    }
}

/// Holds a job's place on the GPU until dropped.
#[allow(dead_code)] // held only for its Drop
enum GpuGuard<'a> {
    Exclusive(tokio::sync::RwLockWriteGuard<'a, ()>),
    Shared(tokio::sync::SemaphorePermit<'a>, tokio::sync::RwLockReadGuard<'a, ()>),
}

fn gpu_try(d: &Daemon, share: bool) -> Option<GpuGuard<'_>> {
    if !share {
        return d.gpu_lock.try_write().ok().map(GpuGuard::Exclusive);
    }
    let slot = d.shared_slots.try_acquire().ok()?;
    d.gpu_lock.try_read().ok().map(|g| GpuGuard::Shared(slot, g))
}

async fn gpu_wait(d: &Daemon, share: bool) -> GpuGuard<'_> {
    if !share {
        return GpuGuard::Exclusive(d.gpu_lock.write().await);
    }
    let slot = d.shared_slots.acquire().await.expect("semaphore never closed");
    GpuGuard::Shared(slot, d.gpu_lock.read().await)
}

/// Removes a job from the live table however the session ends.
struct ActiveGuard<'a>(&'a Daemon, String);
impl Drop for ActiveGuard<'_> {
    fn drop(&mut self) {
        self.0.active.lock().unwrap().remove(&self.1);
    }
}

async fn serve(tcp: &str, udp: &str, max_shared: usize) -> Result<()> {
    let data = identity::data_dir()?;
    let logf = std::fs::OpenOptions::new().create(true).append(true).open(data.join("smxd.log"))?;
    let _ = LOG.set(Mutex::new(logf));

    let d = Arc::new(Daemon {
        keypair: identity::load_or_create()?,
        store: BlobStore::open(&data.join("blobs"))?,
        jobs: data.join("jobs"),
        host: std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "smxd".into()),
        gpu_lock: tokio::sync::RwLock::new(()),
        shared_slots: tokio::sync::Semaphore::new(max_shared.max(1)),
        started: Instant::now(),
        transports: Mutex::new(vec![]),
        active: Mutex::new(HashMap::new()),
        recent: Mutex::new(VecDeque::new()),
        jobs_done: AtomicU64::new(0),
        blobs_root: data.join("blobs"),
        store_cache: Mutex::new(None),
        gpu_names: gpu::names().await,
        gpu_now: Mutex::new(None),
    });
    {
        let d = d.clone();
        tokio::spawn(async move {
            loop {
                let g = gpu::stats().await.map(|g| GpuSample {
                    util: g.util,
                    mem_used_mb: g.mem_used_mb,
                    mem_total_mb: g.mem_total_mb,
                    temp_c: g.temp_c,
                });
                *d.gpu_now.lock().unwrap() = g;
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    std::fs::create_dir_all(&d.jobs)?;
    d.prune_jobs();
    log!("smxd {} starting", env!("CARGO_PKG_VERSION"));
    log!("public key {}", hex::encode(d.keypair.public_bytes()));
    log!("gpus: {:?}", d.gpu_names);

    let mut tasks = tokio::task::JoinSet::new();
    if udp != "off" {
        let mut l = smx::udp::UdpListener::bind(udp).await?;
        log!("listening on udp/{} (SXT)", l.local_addr());
        d.transports.lock().unwrap().push(format!("udp/{}", l.local_addr()));
        let d = d.clone();
        tasks.spawn(async move {
            loop {
                let (sock, peer) = l.accept().await?;
                let d = d.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(sock, peer, "udp", d).await {
                        log!("udp/{peer}: {e:#}");
                    }
                });
            }
        });
    }
    if tcp != "off" {
        let l = TcpListener::bind(tcp).await.with_context(|| format!("bind {tcp}"))?;
        log!("listening on tcp/{}", l.local_addr()?);
        d.transports.lock().unwrap().push(format!("tcp/{}", l.local_addr()?));
        let d = d.clone();
        tasks.spawn(async move {
            loop {
                let (sock, peer) = l.accept().await?;
                sock.set_nodelay(true)?;
                let d = d.clone();
                tokio::spawn(async move {
                    if let Err(e) = handle(sock, peer, "tcp", d).await {
                        log!("tcp/{peer}: {e:#}");
                    }
                });
            }
        });
    }
    if tasks.is_empty() {
        bail!("both transports are off");
    }
    // A listener only returns on a fatal error.
    tasks.join_next().await.context("no listeners")?.context("listener panicked")?
}

async fn handle<S>(mut sock: S, peer: SocketAddr, via: &str, d: Arc<Daemon>) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let t = tokio::time::timeout(
        Duration::from_secs(10),
        noise::responder(&mut sock, &d.keypair, |k| {
            if identity::is_authorized(k)? {
                Ok(())
            } else {
                bail!("unauthorized client key {}", hex::encode(k))
            }
        }),
    )
    .await
    .context("handshake timed out")??;
    let client_key = hex::encode(t.remote_static);
    log!("{via}/{peer}: authenticated {}…", &client_key[..16]);

    let (r, w) = tokio::io::split(sock);
    let (tx, mut rx, writer) = mux::start(SecureReader::new(r, t.recv), SecureWriter::new(w, t.send));
    let result = session(&d, peer, via, &tx, &mut rx).await;
    d.prune_jobs(); // the job's outputs are sent; old folders can go
    if let Err(e) = &result {
        let _ = tx.send_msg(&S2C::Error { message: format!("{e:#}") }).await;
    }
    drop(tx);
    let _ = writer.await; // flush everything queued, then half-close
    // Let the client finish reading before the socket is dropped.
    let _ = tokio::time::timeout(Duration::from_secs(30), async { while rx.recv().await.is_some() {} }).await;
    result
}

async fn expect_msg(rx: &mut mpsc::Receiver<Result<Event>>) -> Result<C2S> {
    match rx.recv().await.context("client disconnected")?? {
        Event::Msg(b) => C2S::from_bytes(&b),
        other => bail!("expected a message, got {other:?}"),
    }
}

fn new_job_id() -> String {
    static N: AtomicU64 = AtomicU64::new(0);
    let mut h = blake3::Hasher::new();
    h.update(&std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().as_nanos().to_le_bytes());
    h.update(&N.fetch_add(1, Ordering::Relaxed).to_le_bytes());
    h.update(&std::process::id().to_le_bytes());
    h.finalize().to_hex()[..12].to_string()
}

async fn session(d: &Daemon, peer: SocketAddr, via: &str, tx: &MuxSender, rx: &mut mpsc::Receiver<Result<Event>>) -> Result<()> {
    let client = match expect_msg(rx).await? {
        C2S::Hello { version, client } if version == VERSION => client,
        C2S::Hello { version, .. } => bail!("client speaks SMX/{version}, daemon speaks SMX/{VERSION}"),
        other => bail!("expected Hello, got {other:?}"),
    };
    tx.send_msg(&S2C::Welcome { version: VERSION, host: d.host.clone(), gpus: d.gpu_names.clone() }).await?;

    let (cmd, args, env, files, stdin, share) = loop {
        match expect_msg(rx).await {
            Ok(C2S::Submit { cmd, args, env, files, stdin, share }) => break (cmd, args, env, files, stdin, share),
            Ok(C2S::StatusReq) => tx.send_msg(&S2C::DaemonStatus(d.status().await)).await?,
            Ok(other) => bail!("expected Submit, got {other:?}"),
            Err(_) => return Ok(()), // e.g. `smx info` just says hello and leaves
        }
    };
    for f in &files {
        safe_rel_path(&f.path)?;
        if !valid_hash(&f.hash) {
            bail!("invalid hash for {}", f.path);
        }
    }

    // ---- stage: ask only for content the cache does not have
    let job_id = new_job_id();
    let mut missing: HashSet<String> = files.iter().filter(|f| !d.store.has(&f.hash)).map(|f| f.hash.clone()).collect();
    let up: u64 = files.iter().filter(|f| missing.contains(&f.hash)).map(|f| f.size).sum();
    log!("{peer}: job {job_id} from {client}: {cmd} {args:?} — {} files, {} new ({})",
        files.len(), missing.len(), smx::files::human_bytes(up));
    let cmdline = std::iter::once(cmd.as_str()).chain(args.iter().map(|a| a.as_str())).collect::<Vec<_>>().join(" ");
    d.active.lock().unwrap().insert(
        job_id.clone(),
        ActiveJob { id: job_id.clone(), client: client.clone(), via: via.into(), cmd: cmdline.clone(), state: "uploading".into(), since: unix_now() },
    );
    let _active = ActiveGuard(d, job_id.clone());
    tx.send_msg(&S2C::Need { job_id: job_id.clone(), hashes: missing.iter().cloned().collect() }).await?;

    let mut sink = BlobSink::default();
    while !missing.is_empty() {
        match rx.recv().await.context("client disconnected during upload")?? {
            Event::Msg(b) => match C2S::from_bytes(&b)? {
                C2S::Cancel => bail!("cancelled during upload"),
                other => bail!("unexpected {other:?} during upload"),
            },
            ev => {
                let done = sink
                    .feed(ev, |h: &BlobHeader| {
                        if !missing.contains(&h.hash) || !valid_hash(&h.hash) {
                            bail!("unrequested blob {}", h.hash);
                        }
                        Ok(d.store.path_for(&h.hash))
                    })
                    .await?;
                if let Some(h) = done {
                    missing.remove(&h.hash);
                }
            }
        }
    }

    let job_dir = d.jobs.join(&job_id);
    let work = job_dir.join("work");
    for f in &files {
        let dest = work.join(safe_rel_path(&f.path)?);
        if let Some(p) = dest.parent() {
            tokio::fs::create_dir_all(p).await?;
        }
        tokio::fs::copy(d.store.path_for(&f.hash), &dest).await?; // copy, so jobs can't corrupt the cache
    }
    tokio::fs::create_dir_all(&work).await?;

    // ---- queue: exclusive jobs get the GPU alone; `share` jobs run side by side
    let _gpu = match gpu_try(&d, share) {
        Some(g) => g,
        None => {
            d.set_job_state(&job_id, "queued");
            tx.send_msg(&S2C::Status { state: JobState::Queued }).await?;
            tokio::select! {
                g = gpu_wait(&d, share) => g,
                _ = rx.recv() => bail!("client left while queued"),
            }
        }
    };
    d.set_job_state(&job_id, "running");
    tx.send_msg(&S2C::Status { state: JobState::Running }).await?;
    log!("{peer}: job {job_id} running{}", if share { " (shared GPU)" } else { "" });

    let res = exec::run(&cmd, &args, &env, &work, &job_dir.join("output.log"), stdin, tx, rx).await?;
    drop(_gpu);
    {
        let mut recent = d.recent.lock().unwrap();
        recent.push_front(JobRecord {
            id: job_id.clone(),
            client: client.clone(),
            via: via.into(),
            cmd: cmdline,
            finished: unix_now(),
            seconds: res.seconds,
            code: res.code,
            cancelled: res.cancelled,
            peak_mem_mb: res.peak_mem_mb,
        });
        recent.truncate(RECENT_JOBS);
    }
    d.jobs_done.fetch_add(1, Ordering::Relaxed);
    d.set_job_state(&job_id, "returning outputs");
    log!("{peer}: job {job_id} exited {:?} after {:.1}s{}", res.code, res.seconds, if res.cancelled { " (cancelled)" } else { "" });
    tx.send_msg(&S2C::Exit { code: res.code, seconds: res.seconds, cancelled: res.cancelled }).await?;

    // ---- results: every file the job created or changed
    let (w2, before) = (work.clone(), files.clone());
    let outputs = tokio::task::spawn_blocking(move || changed_files(&w2, &before)).await??;
    tx.send_msg(&S2C::Outputs { files: outputs.iter().map(|(e, _)| e.clone()).collect() }).await?;
    for (entry, path) in &outputs {
        tx.send_file(path, entry).await?;
    }
    Ok(())
}
