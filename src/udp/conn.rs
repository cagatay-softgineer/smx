//! SXT connection state machine — pure logic, no sockets, no clocks.
//!
//! The driver feeds it datagrams (`on_packet`), app bytes (`write`/`finish`)
//! and the current time (`on_timeout`), and takes out datagrams to send
//! (`poll_transmit`) and in-order bytes for the app (`take_deliverable`).
//! Because time is a parameter, tests can run it over a simulated lossy link.
//!
//! * Reliability: byte offsets, cumulative ACK + SACK ranges, retransmission.
//! * Loss detection: 3 SACKed segments above a hole, or a hole older than
//!   1.25 × SRTT (reordering window), or the RTO timer (RFC 6298).
//! * Congestion control: slow start + AIMD (Reno-style), one cut per window.
//! * Flow control: receiver advertises free buffer; window updates on reopen.

use super::packet::{decode, encode, Packet, MAX_SACKS, MSS};
use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

#[derive(Clone, Debug)]
pub struct Config {
    /// Bytes the receiver is willing to buffer (out-of-order + undelivered).
    pub recv_window: usize,
    /// Unsent + unacknowledged bytes accepted from the app before pushing back.
    pub send_buffer: usize,
    pub initial_rto: Duration,
    pub min_rto: Duration,
    pub max_rto: Duration,
    pub idle_timeout: Duration,
    pub keepalive: Duration,
    /// Give up after a segment was retransmitted this many times.
    pub max_retransmits: u32,
    pub connect_attempts: u32,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            recv_window: 8 << 20,
            send_buffer: 8 << 20,
            initial_rto: Duration::from_millis(250),
            min_rto: Duration::from_millis(30),
            max_rto: Duration::from_secs(2),
            idle_timeout: Duration::from_secs(15), // a dead peer cancels its job within ~15 s
            keepalive: Duration::from_secs(3),
            max_retransmits: 15,
            connect_attempts: 8,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum State {
    SynSent,
    Established,
    /// `None` = clean close, `Some(reason)` = error.
    Closed(Option<String>),
}

#[derive(Debug, Default, Clone)]
pub struct Stats {
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub retransmits: u64,
    pub dup_recv: u64,
    pub rto_events: u64,
    pub loss_events: u64,
}

struct Seg {
    data: Vec<u8>,
    fin: bool,
    sent_at: Instant,
    tx: u32,
    sacked: bool,
    lost: bool,
}

impl Seg {
    fn len(&self) -> u64 {
        self.data.len() as u64 + self.fin as u64
    }
}

pub struct Conn {
    pub id: u64,
    pub stats: Stats,
    cfg: Config,
    is_client: bool,
    state: State,
    syn_sent_at: Instant,
    syn_attempts: u32,

    // ---- send side
    unsent: VecDeque<u8>,
    fin_requested: bool,
    fin_offset: Option<u64>,
    next_offset: u64,
    snd_una: u64,
    unacked: BTreeMap<u64, Seg>,
    /// Bytes of sent segments that are neither acked, sacked nor marked lost.
    in_flight: u64,
    peer_window: u64,
    cwnd: u64,
    ssthresh: u64,
    recovery_until: u64,
    srtt: Option<Duration>,
    rttvar: Duration,
    backoff: u32,

    // ---- receive side
    rcv_next: u64,
    ooo: BTreeMap<u64, Vec<u8>>,
    ooo_bytes: usize,
    peer_fin: Option<u64>,
    recv_done: bool,
    deliver: VecDeque<Vec<u8>>,
    deliver_bytes: usize,
    app_backlog: usize,
    last_adv: usize,
    ack_pending: bool,

    last_recv: Instant,
    last_send: Instant,
    out: Vec<Vec<u8>>,
}

const MSS64: u64 = MSS as u64;
const MAX_CWND: u64 = 64 << 20;

impl Conn {
    fn new(id: u64, cfg: Config, is_client: bool, state: State, now: Instant) -> Self {
        Self {
            id,
            stats: Stats::default(),
            is_client,
            state,
            syn_sent_at: now,
            syn_attempts: 0,
            unsent: VecDeque::new(),
            fin_requested: false,
            fin_offset: None,
            next_offset: 0,
            snd_una: 0,
            unacked: BTreeMap::new(),
            in_flight: 0,
            peer_window: MSS64 * 4,
            cwnd: MSS64 * 10,
            ssthresh: u64::MAX,
            recovery_until: 0,
            srtt: None,
            rttvar: Duration::ZERO,
            backoff: 0,
            rcv_next: 0,
            ooo: BTreeMap::new(),
            ooo_bytes: 0,
            peer_fin: None,
            recv_done: false,
            deliver: VecDeque::new(),
            deliver_bytes: 0,
            app_backlog: 0,
            last_adv: cfg.recv_window,
            ack_pending: false,
            last_recv: now,
            last_send: now,
            out: Vec::new(),
            cfg,
        }
    }

    /// Client side: queues the first SYN.
    pub fn client(id: u64, cfg: Config, now: Instant) -> Self {
        let mut c = Self::new(id, cfg, true, State::SynSent, now);
        c.syn_attempts = 1;
        c.push(&Packet::Syn { window: c.window() });
        c
    }

    /// Server side, created when a SYN arrives (feed that SYN to `on_packet`).
    pub fn server(id: u64, cfg: Config, now: Instant) -> Self {
        Self::new(id, cfg, false, State::Established, now)
    }

    // ------------------------------------------------------------ app side

    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }
    /// How many more bytes `write` should accept right now.
    pub fn send_space(&self) -> usize {
        let used = self.unsent.len() + (self.next_offset - self.snd_una) as usize;
        self.cfg.send_buffer.saturating_sub(used)
    }
    pub fn write(&mut self, data: &[u8]) {
        debug_assert!(!self.fin_requested, "write after finish");
        self.unsent.extend(data);
    }
    /// No more app data: send FIN after everything queued.
    pub fn finish(&mut self) {
        self.fin_requested = true;
    }
    pub fn take_deliverable(&mut self) -> Option<Vec<u8>> {
        let d = self.deliver.pop_front()?;
        self.deliver_bytes -= d.len();
        Some(d)
    }
    /// Bytes handed to the app but not consumed yet (shrinks our window).
    pub fn set_app_backlog(&mut self, n: usize) {
        self.app_backlog = n;
        // Window reopened after being nearly closed: tell the sender now.
        let w = self.window() as usize;
        if self.last_adv < self.cfg.recv_window / 4 && w >= self.cfg.recv_window / 2 {
            self.ack_pending = true;
        }
    }
    /// Peer finished sending and the app has taken every byte.
    pub fn recv_finished(&self) -> bool {
        self.recv_done && self.deliver.is_empty()
    }
    pub fn send_finished(&self) -> bool {
        self.fin_offset.is_some_and(|f| self.snd_una > f)
    }
    pub fn is_done(&self) -> bool {
        matches!(self.state, State::Closed(_)) || (self.send_finished() && self.recv_finished())
    }
    pub fn srtt(&self) -> Option<Duration> {
        self.srtt
    }
    /// Abort: tell the peer and stop.
    pub fn reset(&mut self, reason: &str) {
        self.push(&Packet::Rst);
        self.state = State::Closed(Some(reason.into()));
    }

    // ------------------------------------------------------------ helpers

    fn push(&mut self, p: &Packet) {
        self.out.push(encode(self.id, p));
    }

    fn window(&self) -> u32 {
        let used = self.ooo_bytes + self.deliver_bytes + self.app_backlog;
        self.cfg.recv_window.saturating_sub(used).min(u32::MAX as usize) as u32
    }

    fn rto(&self) -> Duration {
        let base = match self.srtt {
            None => self.cfg.initial_rto,
            Some(s) => s + (self.rttvar * 4).max(Duration::from_millis(1)),
        };
        let base = base.clamp(self.cfg.min_rto, self.cfg.max_rto);
        (base * (1u32 << self.backoff.min(6))).min(self.cfg.max_rto)
    }

    fn update_rtt(&mut self, sample: Duration) {
        match self.srtt {
            None => {
                self.srtt = Some(sample);
                self.rttvar = sample / 2;
            }
            Some(s) => {
                let diff = if s > sample { s - sample } else { sample - s };
                self.rttvar = (self.rttvar * 3 + diff) / 4;
                self.srtt = Some((s * 7 + sample) / 8);
            }
        }
    }

    fn sack_ranges(&self) -> Vec<(u64, u64)> {
        let mut r: Vec<(u64, u64)> = Vec::new();
        for (&k, v) in &self.ooo {
            let e = k + v.len() as u64;
            match r.last_mut() {
                Some(last) if k <= last.1 => last.1 = last.1.max(e),
                _ => {
                    if r.len() == MAX_SACKS {
                        break;
                    }
                    r.push((k, e));
                }
            }
        }
        r
    }

    fn earliest_in_flight(&self) -> Option<Instant> {
        self.unacked.values().filter(|s| !s.sacked && !s.lost).map(|s| s.sent_at).min()
    }

    fn congestion_event(&mut self) {
        self.ssthresh = (self.cwnd / 2).max(2 * MSS64);
        self.cwnd = self.ssthresh;
        self.recovery_until = self.next_offset;
        self.stats.loss_events += 1;
    }

    // ------------------------------------------------------------ input

    pub fn on_packet(&mut self, buf: &[u8], now: Instant) {
        let Ok((id, p)) = decode(buf) else { return };
        if id != self.id || matches!(self.state, State::Closed(_)) {
            return;
        }
        self.last_recv = now;
        self.stats.packets_recv += 1;
        match p {
            Packet::Syn { window } => {
                if !self.is_client {
                    self.peer_window = window as u64;
                    let w = self.window();
                    self.push(&Packet::SynAck { window: w });
                }
            }
            Packet::SynAck { window } => {
                if self.state == State::SynSent {
                    self.state = State::Established;
                    self.peer_window = window as u64;
                    self.backoff = 0;
                    if self.syn_attempts == 1 {
                        self.update_rtt(now.saturating_duration_since(self.syn_sent_at));
                    }
                }
            }
            Packet::Data { offset, fin, payload } => {
                self.establish_implicitly();
                self.on_data(offset, fin, payload);
                self.ack_pending = true;
            }
            Packet::Ack { cum, window, sacks } => {
                self.establish_implicitly();
                self.on_ack(cum, window, &sacks, now);
            }
            Packet::Ping => self.ack_pending = true,
            Packet::Rst => self.state = State::Closed(Some("connection reset by peer".into())),
        }
    }

    /// The SYNACK may be lost while the server's data gets through.
    fn establish_implicitly(&mut self) {
        if self.state == State::SynSent {
            self.state = State::Established;
            self.backoff = 0;
        }
    }

    fn on_data(&mut self, offset: u64, fin: bool, payload: Vec<u8>) {
        let len = payload.len() as u64;
        if offset > self.rcv_next + self.cfg.recv_window as u64 + MSS64 {
            return; // far outside the window: drop
        }
        if fin {
            let f = offset + len;
            match self.peer_fin {
                Some(x) if x != f => {
                    self.reset("peer sent inconsistent FIN");
                    return;
                }
                _ => self.peer_fin = Some(f),
            }
        }
        if len > 0 {
            if offset + len <= self.rcv_next {
                self.stats.dup_recv += 1;
            } else {
                let (start, data) = if offset < self.rcv_next {
                    let skip = (self.rcv_next - offset) as usize;
                    (self.rcv_next, payload[skip..].to_vec())
                } else {
                    (offset, payload)
                };
                match self.ooo.get(&start) {
                    Some(existing) if existing.len() >= data.len() => self.stats.dup_recv += 1,
                    _ => {
                        self.ooo_bytes += data.len();
                        if let Some(old) = self.ooo.insert(start, data) {
                            self.ooo_bytes -= old.len();
                        }
                    }
                }
            }
        }
        // Move the contiguous prefix to the app.
        while let Some((&k, _)) = self.ooo.first_key_value() {
            if k > self.rcv_next {
                break;
            }
            let v = self.ooo.remove(&k).expect("key exists");
            self.ooo_bytes -= v.len();
            let end = k + v.len() as u64;
            if end <= self.rcv_next {
                continue;
            }
            let skip = (self.rcv_next - k) as usize;
            let chunk = if skip == 0 { v } else { v[skip..].to_vec() };
            self.rcv_next = end;
            self.deliver_bytes += chunk.len();
            self.deliver.push_back(chunk);
        }
        if !self.recv_done && self.peer_fin == Some(self.rcv_next) {
            self.recv_done = true;
            self.rcv_next += 1; // the FIN's virtual byte
        }
    }

    fn on_ack(&mut self, cum: u64, window: u32, sacks: &[(u64, u64)], now: Instant) {
        if cum > self.next_offset + 1 {
            return; // acknowledges data we never sent: bogus
        }
        self.peer_window = window as u64;
        let mut newly = 0u64;
        let mut sample = None;

        while let Some((&off, seg)) = self.unacked.first_key_value() {
            if off + seg.len() > cum {
                break;
            }
            let seg = self.unacked.remove(&off).expect("key exists");
            if !seg.sacked {
                newly += seg.len();
                if !seg.lost {
                    self.in_flight -= seg.len();
                }
                if seg.tx == 1 {
                    sample = Some(now.saturating_duration_since(seg.sent_at));
                }
            }
        }
        if cum > self.snd_una {
            self.snd_una = cum;
            self.backoff = 0;
        }
        for &(s, e) in sacks {
            if s >= e {
                continue;
            }
            for (&off, seg) in self.unacked.range_mut(s..e) {
                if !seg.sacked && off + seg.len() <= e {
                    seg.sacked = true;
                    newly += seg.len();
                    if !seg.lost {
                        self.in_flight -= seg.len();
                    }
                    if seg.tx == 1 {
                        sample = Some(now.saturating_duration_since(seg.sent_at));
                    }
                }
            }
        }
        if let Some(s) = sample {
            self.update_rtt(s);
        }
        if newly > 0 {
            if self.cwnd < self.ssthresh {
                self.cwnd += newly; // slow start
            } else {
                self.cwnd += (MSS64 * newly / self.cwnd).max(1); // congestion avoidance
            }
            self.cwnd = self.cwnd.min(MAX_CWND);
        }
        self.detect_losses(now);
    }

    fn detect_losses(&mut self, now: Instant) {
        let Some(highest) = self.unacked.iter().rev().find(|(_, s)| s.sacked).map(|(&o, _)| o) else {
            return;
        };
        let srtt = self.srtt.unwrap_or(self.cfg.initial_rto);
        let reorder = srtt + srtt / 4 + Duration::from_millis(1);
        let mut sacked_above = 0u32;
        let mut lowest_lost = None;
        let mut lost_bytes = 0;
        for (&off, seg) in self.unacked.range_mut(..=highest).rev() {
            if seg.sacked {
                sacked_above += 1;
                continue;
            }
            if seg.lost {
                continue;
            }
            if sacked_above >= 3 || now.saturating_duration_since(seg.sent_at) > reorder {
                seg.lost = true;
                lost_bytes += seg.len();
                lowest_lost = Some(off);
            }
        }
        self.in_flight -= lost_bytes;
        if lowest_lost.is_some_and(|o| o >= self.recovery_until) {
            self.congestion_event();
        }
    }

    pub fn on_timeout(&mut self, now: Instant) {
        if matches!(self.state, State::Closed(_)) {
            return;
        }
        if now.saturating_duration_since(self.last_recv) > self.cfg.idle_timeout {
            self.state = State::Closed(Some("timed out: no packets from peer".into()));
            return;
        }
        if self.state == State::SynSent {
            if now >= self.syn_sent_at + self.rto() {
                if self.syn_attempts >= self.cfg.connect_attempts {
                    self.state = State::Closed(Some("no answer from host (is smxd running, UDP port open?)".into()));
                } else {
                    self.syn_attempts += 1;
                    self.backoff += 1;
                    self.syn_sent_at = now;
                    let w = self.window();
                    self.push(&Packet::Syn { window: w });
                }
            }
            return;
        }
        if let Some(oldest) = self.earliest_in_flight() {
            if now >= oldest + self.rto() {
                // Retransmission timeout: everything in flight is presumed lost.
                for seg in self.unacked.values_mut().filter(|s| !s.sacked && !s.lost) {
                    seg.lost = true;
                }
                self.in_flight = 0;
                self.congestion_event();
                self.cwnd = 2 * MSS64;
                self.backoff = (self.backoff + 1).min(6);
                self.stats.rto_events += 1;
            }
        }
        self.detect_losses(now);
    }

    /// When the driver must call `on_timeout` next.
    pub fn next_deadline(&self, now: Instant) -> Instant {
        let mut d = self.last_recv + self.cfg.idle_timeout;
        if self.state == State::SynSent {
            return d.min(self.syn_sent_at + self.rto());
        }
        if let Some(oldest) = self.earliest_in_flight() {
            d = d.min(oldest + self.rto());
        }
        if self.unacked.values().any(|s| s.sacked) {
            let s = self.srtt.unwrap_or(self.cfg.initial_rto);
            d = d.min(now + (s / 4).max(Duration::from_millis(1)));
        }
        if self.state == State::Established {
            d = d.min(self.last_send + self.cfg.keepalive);
        }
        d
    }

    // ------------------------------------------------------------ output

    pub fn poll_transmit(&mut self, now: Instant) -> Vec<Vec<u8>> {
        if self.state == State::Established {
            self.transmit(now);
        }
        if !self.out.is_empty() {
            self.last_send = now;
            self.stats.packets_sent += self.out.len() as u64;
        }
        std::mem::take(&mut self.out)
    }

    fn transmit(&mut self, now: Instant) {
        if self.ack_pending {
            self.ack_pending = false;
            let (w, sacks) = (self.window(), self.sack_ranges());
            self.last_adv = w as usize;
            self.push(&Packet::Ack { cum: self.rcv_next, window: w, sacks });
        }

        // 1. Retransmit segments marked lost, lowest offset first.
        let lost: Vec<u64> = self.unacked.iter().filter(|(_, s)| s.lost && !s.sacked).map(|(&o, _)| o).collect();
        for off in lost {
            let len = self.unacked[&off].len();
            if self.in_flight > 0 && self.in_flight + len > self.cwnd {
                return;
            }
            let seg = self.unacked.get_mut(&off).expect("key exists");
            seg.lost = false;
            seg.tx += 1;
            seg.sent_at = now;
            let (tx, pkt) = (seg.tx, Packet::Data { offset: off, fin: seg.fin, payload: seg.data.clone() });
            self.in_flight += len;
            self.stats.retransmits += 1;
            self.push(&pkt);
            if tx > self.cfg.max_retransmits + 1 {
                self.reset("peer unreachable (too many retransmissions)");
                return;
            }
        }

        // 2. New data, limited by congestion and peer windows. With nothing
        //    in flight one segment always goes out (zero-window probe).
        loop {
            let n = self.unsent.len().min(MSS);
            let fin_now = self.fin_requested && self.fin_offset.is_none() && self.unsent.len() == n;
            if n == 0 && !fin_now {
                break;
            }
            let len = n as u64 + fin_now as u64;
            let window_ok = self.next_offset + len <= self.snd_una + self.peer_window;
            let cwnd_ok = self.in_flight + len <= self.cwnd;
            if self.in_flight > 0 && !(window_ok && cwnd_ok) {
                break;
            }
            if self.in_flight == 0 && !window_ok && !self.unacked.is_empty() {
                break; // a probe is already outstanding
            }
            let data: Vec<u8> = self.unsent.drain(..n).collect();
            let offset = self.next_offset;
            if fin_now {
                self.fin_offset = Some(offset + n as u64);
            }
            self.push(&Packet::Data { offset, fin: fin_now, payload: data.clone() });
            self.unacked.insert(offset, Seg { data, fin: fin_now, sent_at: now, tx: 1, sacked: false, lost: false });
            self.next_offset += len;
            self.in_flight += len;
            if !window_ok {
                break;
            }
        }

        // 3. Keepalive when nothing else went out for a while.
        if self.out.is_empty() && now.saturating_duration_since(self.last_send) >= self.cfg.keepalive {
            self.push(&Packet::Ping);
        }
    }
}

// ================================================================ simulation tests

#[cfg(test)]
mod tests {
    use super::*;

    /// Deterministic PRNG for the simulated network.
    struct Lcg(u64);
    impl Lcg {
        fn next(&mut self) -> f64 {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 11) as f64 / (1u64 << 53) as f64
        }
    }

    struct Link {
        loss: f64,
        delay: Duration,
        jitter: Duration,
        queue: Vec<(Instant, Vec<u8>)>,
        rng: Lcg,
    }
    impl Link {
        fn send(&mut self, now: Instant, pkts: Vec<Vec<u8>>) {
            for p in pkts {
                if self.rng.next() < self.loss {
                    continue;
                }
                let j = self.jitter.mul_f64(self.rng.next());
                self.queue.push((now + self.delay + j, p));
            }
        }
        fn arrived(&mut self, now: Instant) -> Vec<Vec<u8>> {
            let mut out = vec![];
            self.queue.retain(|(t, p)| {
                if *t <= now {
                    out.push(p.clone());
                    false
                } else {
                    true
                }
            });
            out
        }
    }

    /// Client sends `up` bytes, server sends `down` bytes back; both close.
    fn simulate(loss: f64, jitter_ms: u64, up: usize, down: usize, seed: u64) -> (Stats, Duration) {
        let cfg = Config { recv_window: 512 << 10, ..Config::default() };
        let t0 = Instant::now();
        let mut now = t0;
        let mut c = Conn::client(42, cfg.clone(), now);
        let mut s: Option<Conn> = None;
        let mk = |loss| Link { loss, delay: Duration::from_millis(2), jitter: Duration::from_millis(jitter_ms), queue: vec![], rng: Lcg(seed) };
        let (mut c2s, mut s2c) = (mk(loss), mk(loss));
        c2s.rng = Lcg(seed ^ 0x5555);

        let up_data: Vec<u8> = (0..up).map(|i| (i * 7 % 256) as u8).collect();
        let down_data: Vec<u8> = (0..down).map(|i| (i * 13 % 256) as u8).collect();
        let (mut up_pos, mut down_pos) = (0, 0);
        let (mut got_up, mut got_down) = (Vec::new(), Vec::new());

        let step = Duration::from_micros(200);
        while now - t0 < Duration::from_secs(600) {
            // client app
            if c.is_established() && up_pos < up_data.len() {
                let n = c.send_space().min(up_data.len() - up_pos).min(64 << 10);
                c.write(&up_data[up_pos..up_pos + n]);
                up_pos += n;
            }
            if c.is_established() && up_pos == up_data.len() {
                c.finish();
            }
            while let Some(d) = c.take_deliverable() {
                got_down.extend(d);
            }
            // server app
            if let Some(s) = s.as_mut() {
                while let Some(d) = s.take_deliverable() {
                    got_up.extend(d);
                }
                if down_pos < down_data.len() {
                    let n = s.send_space().min(down_data.len() - down_pos).min(64 << 10);
                    s.write(&down_data[down_pos..down_pos + n]);
                    down_pos += n;
                } else {
                    s.finish();
                }
            }
            // network
            c2s.send(now, c.poll_transmit(now));
            if let Some(s) = s.as_mut() {
                s2c.send(now, s.poll_transmit(now));
            }
            now += step;
            for p in c2s.arrived(now) {
                let srv = s.get_or_insert_with(|| Conn::server(42, cfg.clone(), now));
                srv.on_packet(&p, now);
            }
            for p in s2c.arrived(now) {
                c.on_packet(&p, now);
            }
            if now >= c.next_deadline(now) {
                c.on_timeout(now);
            }
            if let Some(s) = s.as_mut() {
                if now >= s.next_deadline(now) {
                    s.on_timeout(now);
                }
            }
            assert!(!matches!(c.state(), State::Closed(Some(_))), "client: {:?}", c.state());
            if let Some(s) = &s {
                assert!(!matches!(s.state(), State::Closed(Some(_))), "server: {:?}", s.state());
            }
            if c.is_done() && s.as_ref().is_some_and(|s| s.is_done()) {
                break;
            }
        }
        assert!(c.is_done(), "transfer did not finish");
        assert!(got_up == up_data, "upload corrupted ({} of {} bytes)", got_up.len(), up);
        assert!(got_down == down_data, "download corrupted ({} of {} bytes)", got_down.len(), down);
        (c.stats.clone(), now - t0)
    }

    #[test]
    fn clean_link() {
        let (st, t) = simulate(0.0, 0, 3 << 20, 1 << 20, 1);
        assert_eq!(st.retransmits, 0);
        assert!(t < Duration::from_secs(5), "took {t:?}");
    }

    #[test]
    fn lossy_link_5_percent() {
        let (st, _) = simulate(0.05, 0, 2 << 20, 2 << 20, 7);
        assert!(st.retransmits > 0);
    }

    #[test]
    fn lossy_reordering_link_20_percent() {
        for seed in 1..4 {
            simulate(0.20, 3, 512 << 10, 256 << 10, seed);
        }
    }

    #[test]
    fn tiny_and_empty_streams() {
        simulate(0.1, 1, 0, 0, 3);
        simulate(0.1, 1, 1, 0, 4);
        simulate(0.1, 1, 0, 1, 5);
    }

    #[test]
    fn handshake_timeout() {
        let t0 = Instant::now();
        let mut c = Conn::client(1, Config::default(), t0);
        let mut now = t0;
        while now - t0 < Duration::from_secs(60) && c.state() == &State::SynSent {
            c.poll_transmit(now);
            now = c.next_deadline(now);
            c.on_timeout(now);
        }
        assert!(matches!(c.state(), State::Closed(Some(_))));
    }
}
