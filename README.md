<p align="center"><img src="assets/banner.svg" alt="SMX - Streaming Multiprocessor eXchange" width="100%"></p>

# SMX — Streaming Multiprocessor eXchange

Send GPU jobs from any machine to a machine with an NVIDIA GPU. SMX ships the
whole job once (code + data + command), runs it there, streams stdout/stderr
and GPU stats back live, and returns every file the job created or changed.

```
smx run -- python train.py --epochs 3
```

Why jobs and not CUDA calls: remoting each CUDA call costs one network round
trip per call (10–50 ms over the internet vs. the ~5–20 µs it needs), so
SMX moves *jobs*, and your CUDA/PyTorch code runs unchanged on the GPU host.

## Layers (all our own code)

| Module      | Job                                                                   |
|-------------|-----------------------------------------------------------------------|
| `wire`      | Binary encoding: big-endian ints, u32-length strings/lists            |
| `noise`     | `Noise_XX_25519_ChaChaPoly_SHA256` handshake, mutual key auth         |
| `channel`   | Encrypted records `[u16 len][AEAD ciphertext]`, counter nonces        |
| `mux`       | Frames: messages (fragmented) + interleaved blobs; control has priority |
| `proto`     | SMX messages: Hello, Submit, Need, Status, Out, Gpu, Exit, Outputs…   |
| `store`     | Content-addressed BLAKE3 blob cache + verified blob assembly          |
| `files`     | Workspace scan, `.smxignore`, path-traversal protection               |
| `exec`/`gpu`| Process runner, cancel, `nvidia-smi` sampling                          |
| `identity`  | Keys, `hosts.txt` (pinned server keys), `authorized_clients.txt`      |
| `udp`       | **SXT**, our reliable stream over UDP: SACK, RTO, Reno congestion + flow control |
| `client`/`dash` | Connect + handshake; `smx dash` status server (hand-written HTTP/JSON) |

Only crypto primitives come from crates (x25519-dalek, chacha20poly1305, sha2,
hmac, blake3). `tests/interop.rs` checks our Noise implementation against the
independent `snow` crate in both directions.

Everything above `channel` runs on any `AsyncRead + AsyncWrite` byte stream.
`smx` uses SXT over UDP by default; `--transport tcp` uses plain TCP. `smxd`
listens on both (UDP and TCP 7443; `--udp off` / `--tcp off` to disable one).
Each needs its own firewall rule on the host.

## Session

```
C: Hello                         S: Welcome{host, gpus}
C: Submit{cmd, args, env, files, stdin, share}
                                 S: Need{job_id, hashes missing from cache}
C: blobs for needed hashes       S: [Status(Queued)] Status(Running)
C: Stdin{data}… StdinEof         S: Out… Gpu…  (live)
C: Cancel (Ctrl-C, optional)
                                 S: Exit{code}, Outputs{files} + blobs
```

With `Submit.stdin` (`smx run --stdin`), the job's stdin is a pipe. The client forwards
its own stdin as `Stdin` messages once the job is Running, then sends `StdinEof`. Together
with the streamed `Out`, this makes interactive and live jobs possible: for example,
`~/car-detect` streams camera frames in and gets detections back. Without the flag, stdin
is empty, as before.

**GPU scheduling:** a normal job gets the GPU to itself, and the next one waits (`Status(Queued)`).
With `Submit.share` (`smx run --share`), a job may run next to other sharing jobs, up to
`smxd serve --max-shared` at once (default 8). This is for light, long-running work such as live
inference streams; `~/car-detect` uses it to run several cameras at once. An exclusive job that is
waiting holds back new shared jobs, so a training run is never starved. Old clients send no
`share` field and are treated as exclusive.

**Housekeeping:** an SXT connection that hears nothing for 15 s is closed, and its job is
cancelled. smxd keeps the 10 newest job folders and deletes older ones at start-up and after
each job.

Instead of Submit, a client may send `StatusReq` any number of times and get a
`DaemonStatus` (GPU, active/queued jobs, the last 20 jobs, cache size, uptime).

## Setup

On the GPU host:
```
smxd id                       # prints the host key
smxd authorize <client key>   # from `smx id` on the client
smxd serve                    # listens on UDP + TCP 7443
```
On the client:
```
smx id
smx host add laptop 192.168.1.50 <host key>
smx info
smx run -- python train.py
smx dash                      # live status page at http://127.0.0.1:7480/
```
`smx dash` keeps one SMX session open over UDP and one over TCP and shows both
links, round trip, GPU, and jobs. YL Control runs it in the background for its
SMX page. `SMX_HOME=<dir>` puts keys and data in one folder (tests, a second daemon).
Outputs land in `./smx-out/<job-id>/`. Put patterns in `.smxignore` (`name`,
`dir/path`, `*.ext`) to skip uploading them.

Host data: `%LOCALAPPDATA%\smx\` (`blobs/` cache, `jobs/<id>/work`, `output.log`, `smxd.log`).
Keys and trust lists: `%APPDATA%\smx\`.

## Not yet (v0 limits)

- Disconnecting cancels the job (no reattach yet).
- Job history in `DaemonStatus` is in memory; it resets when smxd restarts.
- Cancel kills the main process only, not processes it spawned (needs Windows Job Objects).
- The blob cache is never cleaned up (job folders are: the newest 10 are kept).
- No resume for interrupted uploads; whole files, not chunks, are deduplicated.
