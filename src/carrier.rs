//! The shared long-lived qeli tunnel: wire writer/reader loops, the stream
//! registry (demux), keepalive and the per-stream pump.
//!
//! One [`Tunnel`] rides one TCP connection whose records are qeli AEAD
//! (fake-tls dressed) and whose payloads are [`mux::Frame`]s. Stream pumps
//! ([`pump_stream`]) bridge a local socket (ss-local connection on the client
//! side, ss-server connection on the server side) onto one mux stream id.
//!
//! Death semantics: when the wire reader or writer fails, the tunnel is marked
//! dead (`watch`), every registered inbound channel is closed (each pump sees
//! EOF on its local socket) and further [`CarrierHandle`] sends fail. The
//! client side dials a fresh tunnel lazily on the next accepted connection.

use crate::mux::{self, Frame};
use anyhow::anyhow;
use qeli_core::protocol::PacketCodec;
use rand::prelude::*;
use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::{interval_at, sleep, timeout, MissedTickBehavior};

/// Frames queued from stream pumps towards the wire writer.
pub const FRAME_CHANNEL_CAPACITY: usize = 256;

/// Control frames (PING/PONG) have their own small channel so they jump
/// ahead of queued DATA and never wait behind megabytes of stream payload.
const CONTROL_CHANNEL_CAPACITY: usize = 16;

/// How many DATA frames one stream may have in flight towards the writer.
/// Keeps one bulk stream from filling the shared queue and adding latency to
/// interactive streams (fair interleaving without a wire change).
const SEND_WINDOW: usize = 8;

/// How many frames the writer drains into one write syscall before waiting
/// again. Only frames that are already queued are taken — no timer, no
/// added latency; the wire bytes (one TLS record per frame) are unchanged.
const WRITE_BATCH_MAX: usize = 32;

/// Per-stream inbound chunks buffered before the queue counts as "full"
/// (stall detection) — the tunnel reader itself never blocks on a stream.
pub const INBOUND_CAPACITY: usize = 64;

/// Hard per-stream queue limit: a consumer that lets the queue grow past
/// this many chunks is dropped immediately (memory bound, 4 MiB worst case).
const INBOUND_HARD_CAPACITY: usize = INBOUND_CAPACITY * 4;

/// A stalled wire write is treated as a dead tunnel after this long.
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);

/// PONG grace: a PING unanswered for this long means the peer is silently
/// dead (frozen process, black-holed TCP). Scaled with the ping interval
/// (2×, clamped to 2–5 s) so a slow link keeps a margin for a delayed PONG
/// while detection stays bounded: `ping interval + grace`.
fn keepalive_grace(ping_secs: u32) -> Duration {
    Duration::from_secs(ping_secs.saturating_mul(2).clamp(2, 5) as u64)
}

/// Consecutive undecryptable or malformed records tolerated before the
/// tunnel is declared dead. A couple of corrupted or replayed records in
/// flight (middlebox mangling, duplicated segments) must NOT kill a healthy
/// tunnel — each bad record is simply dropped. Persistent corruption beyond
/// this streak is still fatal (the stream is broken or under active attack).
const MAX_CONSECUTIVE_BAD_RECORDS: u32 = 8;

/// How long a per-stream inbound queue may stay at/above its soft capacity
/// (a stalled local consumer) before the stream is dropped. The tunnel
/// reader never waits on a stream, so a stalled consumer cannot freeze the
/// shared reader or delay keepalive PING/PONG.
const STREAM_STALL_TIMEOUT: Duration = Duration::from_secs(5);

/// A stalled per-stream local write is abandoned after this long (more
/// lenient than the wire [`WRITE_TIMEOUT`]: a slow-but-alive consumer is not
/// a dead tunnel).
const STREAM_WRITE_TIMEOUT: Duration = Duration::from_secs(30);

/// Local socket read size; also the largest single mux DATA chunk.
pub const READ_BUF: usize = mux::MAX_DATA;

/// Tunnel socket read size: large enough that a full 16 KiB DATA record
/// (5 + 12 + 8 + 7 + 16384 + 2 + 16 = 16434 bytes) never needs a second
/// `read()` to complete.
pub const READ_CHUNK: usize = 64 * 1024;

// ── stream inbox / registry ─────────────────────────────────────────────────

/// Result of pushing a chunk into a stream's inbound queue.
enum PushOutcome {
    Delivered { arm_watchdog: bool },
    Closed,
    Stalled,
    Overflow,
}

struct InboxState {
    queue: VecDeque<Vec<u8>>,
    closed: bool,
    full_since: Option<Instant>,
    watchdog: bool,
}

/// Per-stream inbound queue.
///
/// The tunnel reader pushes chunks without ever awaiting: a slow consumer
/// must not stall the shared reader (and with it PING/PONG and every other
/// stream). The stream's pump awaits [`StreamInbox::recv`]. The queue is
/// bounded: past the soft capacity it counts as stalled (a watchdog drops
/// the stream after [`STREAM_STALL_TIMEOUT`]); past the hard capacity the
/// stream is dropped immediately.
pub struct StreamInbox {
    state: std::sync::Mutex<InboxState>,
    notify: tokio::sync::Notify,
}

impl StreamInbox {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            state: std::sync::Mutex::new(InboxState {
                queue: VecDeque::new(),
                closed: false,
                full_since: None,
                watchdog: false,
            }),
            notify: tokio::sync::Notify::new(),
        })
    }

    fn push(&self, chunk: Vec<u8>) -> PushOutcome {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return PushOutcome::Closed;
        }
        let len = state.queue.len();
        if len >= INBOUND_HARD_CAPACITY {
            return PushOutcome::Overflow;
        }
        let mut arm_watchdog = false;
        if len >= INBOUND_CAPACITY {
            let since = *state.full_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= STREAM_STALL_TIMEOUT {
                return PushOutcome::Stalled;
            }
            if !state.watchdog {
                state.watchdog = true;
                arm_watchdog = true;
            }
        }
        state.queue.push_back(chunk);
        drop(state);
        self.notify.notify_one();
        PushOutcome::Delivered { arm_watchdog }
    }

    /// Pop one already-queued chunk without waiting (used by [`Self::recv`]
    /// and by the downlink batch drain).
    fn try_recv(&self) -> Option<Vec<u8>> {
        let mut state = self.state.lock().unwrap();
        let chunk = state.queue.pop_front()?;
        if state.queue.len() < INBOUND_CAPACITY {
            state.full_since = None;
            state.watchdog = false;
        }
        Some(chunk)
    }

    /// Await the next chunk; `None` once the stream is closed and drained.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        loop {
            if let Some(chunk) = self.try_recv() {
                return Some(chunk);
            }
            {
                let state = self.state.lock().unwrap();
                if state.closed {
                    return None;
                }
            }
            self.notify.notified().await;
        }
    }

    /// Await the next chunk, then take up to `max - 1` more already-queued
    /// chunks in the same lock scope — lets the downlink hand several chunks
    /// to one vectored write. Returns `None` once the stream is closed and
    /// drained.
    pub async fn recv_batch(&self, max: usize) -> Option<Vec<Vec<u8>>> {
        let first = self.recv().await?;
        let mut batch = Vec::with_capacity(max.max(1));
        batch.push(first);
        while batch.len() < max {
            match self.try_recv() {
                Some(chunk) => batch.push(chunk),
                None => break,
            }
        }
        Some(batch)
    }

    /// Close the stream: the pump drains whatever is still queued, then
    /// `recv` returns `None` (mirrors dropping the old mpsc sender).
    pub fn close(&self) {
        {
            let mut state = self.state.lock().unwrap();
            state.closed = true;
        }
        self.notify.notify_one();
    }

    fn still_stalled(&self) -> bool {
        let mut state = self.state.lock().unwrap();
        if state.closed {
            return false;
        }
        if state.queue.len() >= INBOUND_CAPACITY {
            true
        } else {
            state.watchdog = false;
            false
        }
    }

    fn close_watchdog(&self) {
        self.state.lock().unwrap().watchdog = false;
    }
}

/// Demux table: stream id → inbound queue for that stream's pump.
pub struct StreamRegistry {
    streams: std::sync::Mutex<HashMap<u32, Arc<StreamInbox>>>,
}

impl StreamRegistry {
    pub fn new() -> Self {
        Self {
            streams: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// Register the inbound queue for `id`. Returns the previous inbox if the
    /// id was already registered (the caller drops it — the old pump ends).
    pub fn register(&self, id: u32, inbox: Arc<StreamInbox>) -> Option<Arc<StreamInbox>> {
        let previous = self.streams.lock().unwrap().insert(id, inbox);
        if let Some(old) = &previous {
            old.close();
        }
        previous
    }

    /// Deliver one DATA chunk without blocking the shared reader.
    ///
    /// `false` = unknown/closed/stalled stream (dropped). A consumer that
    /// keeps its queue full for [`STREAM_STALL_TIMEOUT`] is considered
    /// stalled: its stream is removed (the pump's queue closes) so one stuck
    /// consumer can never freeze the shared reader — the rest of the tunnel
    /// (and keepalive) keeps flowing.
    pub fn deliver(self: &Arc<Self>, id: u32, payload: Vec<u8>) -> bool {
        let inbox = { self.streams.lock().unwrap().get(&id).cloned() };
        let Some(inbox) = inbox else {
            return false;
        };
        match inbox.push(payload) {
            PushOutcome::Delivered { arm_watchdog } => {
                if arm_watchdog {
                    let inbox = inbox.clone();
                    let registry = Arc::clone(self);
                    tokio::spawn(async move {
                        sleep(STREAM_STALL_TIMEOUT).await;
                        if inbox.still_stalled() {
                            log::warn!(
                                "stream {id}: consumer stalled for {STREAM_STALL_TIMEOUT:?} — \
                                 dropping the stream to keep the tunnel alive"
                            );
                            registry.evict(id, &inbox);
                        } else {
                            inbox.close_watchdog();
                        }
                    });
                }
                true
            }
            PushOutcome::Closed => false,
            PushOutcome::Stalled | PushOutcome::Overflow => {
                log::warn!(
                    "stream {id}: consumer stalled for {STREAM_STALL_TIMEOUT:?} — \
                     dropping the stream to keep the tunnel alive"
                );
                self.evict(id, &inbox);
                false
            }
        }
    }

    /// Remove `id` only if it still points at `inbox` (a stalled stream may
    /// have been re-opened under the same id meanwhile).
    fn evict(self: &Arc<Self>, id: u32, inbox: &Arc<StreamInbox>) {
        let mut streams = self.streams.lock().unwrap();
        if streams
            .get(&id)
            .is_some_and(|current| Arc::ptr_eq(current, inbox))
        {
            streams.remove(&id);
            inbox.close();
            log::debug!("stream {id} closed");
        }
    }

    /// Remove a stream (peer CLOSE or local teardown). Closing the queue lets
    /// the pump drain what is buffered and then finish its local socket.
    pub fn remove(&self, id: u32) -> Option<Arc<StreamInbox>> {
        let removed = self.streams.lock().unwrap().remove(&id);
        if let Some(inbox) = &removed {
            inbox.close();
            log::debug!("stream {id} closed");
        }
        removed
    }

    /// Close every stream: the death fan-out.
    pub fn close_all(&self) {
        let drained: Vec<Arc<StreamInbox>> = self
            .streams
            .lock()
            .unwrap()
            .drain()
            .map(|(_, inbox)| inbox)
            .collect();
        for inbox in drained {
            inbox.close();
        }
    }

    /// Number of live streams (diagnostics / tests).
    pub fn len(&self) -> usize {
        self.streams.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

// ── buffer pool ─────────────────────────────────────────────────────────────

/// Upper bound on idle 16 KiB buffers kept for reuse.
const BUFFER_POOL_MAX: usize = 512;

/// Pool of reusable DATA payload buffers.
///
/// Every stream chunk crosses the carrier as a `Vec<u8>`: the uplink reads
/// straight into one, the reader decodes into one, the writer hands the
/// decrypted payload back once it is sealed. Recycling those buffers removes
/// a 16 KiB allocation per frame on both hot paths (30k+ allocations/s at
/// loopback speeds) without touching the wire format.
pub struct BufferPool {
    idle: std::sync::Mutex<Vec<Vec<u8>>>,
}

impl BufferPool {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            idle: std::sync::Mutex::new(Vec::new()),
        })
    }

    /// Take a cleared buffer with at least [`mux::MAX_DATA`] capacity.
    fn acquire(&self) -> Vec<u8> {
        let mut buf = self
            .idle
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| Vec::with_capacity(mux::MAX_DATA));
        buf.clear();
        if buf.capacity() < mux::MAX_DATA {
            buf.reserve(mux::MAX_DATA);
        }
        buf
    }

    /// Return a buffer for reuse (too-small buffers are simply dropped).
    fn release(&self, mut buf: Vec<u8>) {
        if buf.capacity() < mux::MAX_DATA {
            return;
        }
        buf.clear();
        let mut idle = self.idle.lock().unwrap();
        if idle.len() < BUFFER_POOL_MAX {
            idle.push(buf);
        }
    }
}

// ── carrier handle ──────────────────────────────────────────────────────────

/// One item on its way to the wire writer: a mux frame, plus (for DATA) the
/// per-stream send-window permit released after the frame is written.
struct Outbound {
    frame: Frame,
    permit: Option<OwnedSemaphorePermit>,
}

/// Cloneable handle for enqueueing mux frames onto the tunnel.
#[derive(Clone)]
pub struct CarrierHandle {
    frames: mpsc::Sender<Outbound>,
    control: mpsc::Sender<Frame>,
    dead: watch::Receiver<bool>,
    next_id: Arc<AtomicU32>,
}

impl CarrierHandle {
    /// Allocate a fresh stream id (per-tunnel, starts at 1).
    pub fn alloc_id(&self) -> u32 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Whether the tunnel is known-dead. A dead tunnel rejects sends; the
    /// client side dials a replacement on next use.
    pub fn is_dead(&self) -> bool {
        *self.dead.borrow()
    }

    async fn send_frame(&self, frame: Frame) -> anyhow::Result<()> {
        self.frames
            .send(Outbound { frame, permit: None })
            .await
            .map_err(|_| anyhow!("tunnel is down"))
    }

    /// Control frames (PING/PONG) ride their own channel and are always
    /// written ahead of queued DATA.
    async fn send_control(&self, frame: Frame) -> anyhow::Result<()> {
        self.control
            .send(frame)
            .await
            .map_err(|_| anyhow!("tunnel is down"))
    }

    /// Announce a new stream (OPEN frame).
    pub async fn open(&self, id: u32) -> anyhow::Result<()> {
        self.send_frame(Frame::Open { stream: id }).await
    }

    /// Send data on a stream, chunked into ≤ [`mux::MAX_DATA`] DATA frames.
    pub async fn send(&self, id: u32, data: &[u8]) -> anyhow::Result<()> {
        for chunk in data.chunks(mux::MAX_DATA) {
            self.send_chunk(id, chunk.to_vec(), None).await?;
        }
        Ok(())
    }

    /// Send one DATA frame; with `window` set, waits for a per-stream
    /// send-window permit first so a bulk stream cannot hog the shared queue.
    pub async fn send_chunk(
        &self,
        id: u32,
        payload: Vec<u8>,
        window: Option<&Arc<Semaphore>>,
    ) -> anyhow::Result<()> {
        let permit = match window {
            Some(window) => Some(
                window
                    .clone()
                    .acquire_owned()
                    .await
                    .map_err(|_| anyhow!("tunnel is down"))?,
            ),
            None => None,
        };
        self.frames
            .send(Outbound {
                frame: Frame::Data {
                    stream: id,
                    payload,
                },
                permit,
            })
            .await
            .map_err(|_| anyhow!("tunnel is down"))
    }

    /// Best-effort FIN (CLOSE frame); errors on a dead tunnel are ignored.
    pub async fn close(&self, id: u32) {
        let _ = self.send_frame(Frame::Close { stream: id }).await;
    }

    /// Send one keepalive PING; returns its nonce (the PONG must echo it).
    pub async fn ping(&self) -> anyhow::Result<[u8; mux::KEEPALIVE_LEN]> {
        let mut nonce = [0u8; mux::KEEPALIVE_LEN];
        rand::rng().fill_bytes(&mut nonce);
        self.ping_with(nonce).await?;
        Ok(nonce)
    }

    /// Send one keepalive PING with a caller-chosen nonce.
    pub async fn ping_with(&self, nonce: [u8; mux::KEEPALIVE_LEN]) -> anyhow::Result<()> {
        self.send_control(Frame::Ping { nonce }).await
    }
}

// ── tunnel ──────────────────────────────────────────────────────────────────

/// Why a tunnel died (diagnostics / the disconnect log line).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeathCause {
    /// The peer closed the connection (clean EOF on the wire).
    PeerClosed,
    /// A wire read error (connection reset etc.).
    ReadError,
    /// A wire write failed or timed out (WRITE_TIMEOUT).
    WriteError,
    /// The AEAD/codec rejected records persistently.
    WireCorruption,
    /// A malformed mux frame arrived repeatedly.
    BadFrame,
    /// Keepalive: no PONG within the grace period.
    KeepaliveTimeout,
    /// Local shutdown (server stop / manual kill).
    Killed,
}

/// One live tunnel: the handle, the demux registry and the death flag.
pub struct Tunnel {
    handle: CarrierHandle,
    registry: Arc<StreamRegistry>,
    dead_tx: watch::Sender<bool>,
    /// PONG frames received (keepalive diagnostics / tests).
    pongs: AtomicU64,
    /// Nonce of the last PONG observed from the peer.
    pong_nonce: watch::Sender<Option<[u8; mux::KEEPALIVE_LEN]>>,
    /// Valid non-PONG records received from the peer (liveness signal).
    rx_seq: AtomicU64,
    rx_tx: watch::Sender<u64>,
    /// Why the tunnel died; set once, at the first kill.
    cause: std::sync::Mutex<Option<DeathCause>>,
    /// Remote peer address ("" when unknown — duplex tests): shown in the
    /// tunnel-down log line.
    peer: String,
    /// Reusable 16 KiB DATA payload buffers (reader/pumps/writer share them).
    pool: Arc<BufferPool>,
}

impl Tunnel {
    pub fn handle(&self) -> &CarrierHandle {
        &self.handle
    }

    pub fn registry(&self) -> &Arc<StreamRegistry> {
        &self.registry
    }

    pub(crate) fn pool(&self) -> &Arc<BufferPool> {
        &self.pool
    }

    pub fn pongs(&self) -> u64 {
        self.pongs.load(Ordering::Relaxed)
    }

    pub fn is_dead(&self) -> bool {
        self.handle.is_dead()
    }

    /// Why the tunnel died (None while alive).
    pub fn death_cause(&self) -> Option<DeathCause> {
        *self.cause.lock().unwrap()
    }

    /// The remote peer address ("" when unknown).
    pub fn peer(&self) -> &str {
        &self.peer
    }

    /// Any authenticated non-PONG record from the peer proves it is alive.
    fn note_rx(&self) {
        let seq = self.rx_seq.fetch_add(1, Ordering::Relaxed) + 1;
        self.rx_tx.send_replace(seq);
    }

    fn rx_seq(&self) -> u64 {
        self.rx_seq.load(Ordering::Relaxed)
    }

    fn rx_watch(&self) -> watch::Receiver<u64> {
        self.rx_tx.subscribe()
    }

    fn note_pong(&self, nonce: [u8; mux::KEEPALIVE_LEN]) {
        self.pongs.fetch_add(1, Ordering::Relaxed);
        self.pong_nonce.send_replace(Some(nonce));
    }

    fn pong_watch(&self) -> watch::Receiver<Option<[u8; mux::KEEPALIVE_LEN]>> {
        self.pong_nonce.subscribe()
    }

    /// Force death: mark dead, remember the cause and close every stream.
    /// Idempotent — the first cause wins.
    pub async fn kill_with(&self, cause: DeathCause) {
        {
            let mut slot = self.cause.lock().unwrap();
            if slot.is_none() {
                *slot = Some(cause);
            }
        }
        self.kill().await;
    }

    /// Force death with an unknown cause. Idempotent.
    pub async fn kill(&self) {
        {
            let mut slot = self.cause.lock().unwrap();
            if slot.is_none() {
                *slot = Some(DeathCause::Killed);
            }
        }
        let _ = self.dead_tx.send(true);
        self.registry.close_all();
    }
}

/// Spawn a full tunnel over an authenticated connection.
///
/// * `read_half` / `write_half` — the two halves of the authenticated socket
///   (`TcpStream::into_split` in production, `tokio::io::split` in tests).
/// * `rx` / `tx` — the matched `PacketCodec` pair from the handshake
///   (`rx` decrypts peer→us records, `tx` encrypts ours).
/// * `ping_secs` — keepalive interval in seconds; `0` disables keepalive.
/// * `peer` — the remote peer address (shown in the tunnel-down log line).
/// * `leftover` — bytes the handshake already read past its last record
///   (they are the start of the carrier stream and must not be dropped).
/// * `on_open` — invoked (spawned) for every OPEN frame the peer sends with
///   the stream's registered inbound queue. The server side connects its
///   upstream and pumps; the client side just logs the protocol violation.
#[allow(clippy::too_many_arguments)]
pub async fn spawn_tunnel<R, W, F, Fut>(
    read_half: R,
    write_half: W,
    rx: PacketCodec,
    tx: PacketCodec,
    ping_secs: u32,
    peer: &str,
    leftover: Vec<u8>,
    on_open: F,
) -> Arc<Tunnel>
where
    R: AsyncRead + Unpin + Send + 'static,
    W: AsyncWrite + Unpin + Send + 'static,
    F: Fn(Arc<Tunnel>, u32, Arc<StreamInbox>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    let (frames_tx, frames_rx) = mpsc::channel::<Outbound>(FRAME_CHANNEL_CAPACITY);
    let (control_tx, control_rx) = mpsc::channel::<Frame>(CONTROL_CHANNEL_CAPACITY);
    let (dead_tx, dead_rx) = watch::channel(false);
    let (pong_nonce, _) = watch::channel(None);
    let (rx_tx, _) = watch::channel(0u64);
    let tunnel = Arc::new(Tunnel {
        handle: CarrierHandle {
            frames: frames_tx,
            control: control_tx,
            dead: dead_rx.clone(),
            next_id: Arc::new(AtomicU32::new(1)),
        },
        registry: Arc::new(StreamRegistry::new()),
        dead_tx,
        pongs: AtomicU64::new(0),
        pong_nonce,
        rx_seq: AtomicU64::new(0),
        rx_tx,
        cause: std::sync::Mutex::new(None),
        peer: peer.to_string(),
        pool: BufferPool::new(),
    });

    tokio::spawn(writer_loop(
        write_half,
        tx,
        frames_rx,
        control_rx,
        tunnel.clone(),
    ));
    tokio::spawn(reader_loop(read_half, rx, tunnel.clone(), leftover, on_open));
    if ping_secs > 0 {
        tokio::spawn(keepalive_loop(tunnel.clone(), ping_secs));
    }
    tunnel
}

/// One queued item ready for the writer.
enum OutboundItem {
    Control(Frame),
    Data(Outbound),
}

/// Seal one mux frame into an AEAD record appended to `batch`.
fn seal_frame(
    codec: &mut PacketCodec,
    frame: &Frame,
    plain: &mut Vec<u8>,
    record: &mut Vec<u8>,
    batch: &mut Vec<u8>,
) -> Result<(), ()> {
    frame.encode_into(plain);
    codec
        .encrypt_packet_into(plain, &[], record)
        .map_err(|_| ())?;
    batch.extend_from_slice(record);
    Ok(())
}

/// Write `buf`; arm the stall timeout only if the first poll is Pending
/// (no timer registration on the common fast path).
async fn write_all_with_stall_timeout<W: AsyncWrite + Unpin>(
    io: &mut W,
    buf: &[u8],
) -> Result<(), ()> {
    let mut write = std::pin::pin!(io.write_all(buf));
    let first = std::future::poll_fn(|cx| {
        std::task::Poll::Ready(std::future::Future::poll(write.as_mut(), cx))
    })
    .await;
    match first {
        std::task::Poll::Ready(Ok(())) => Ok(()),
        std::task::Poll::Ready(Err(_)) => Err(()),
        std::task::Poll::Pending => match timeout(WRITE_TIMEOUT, write).await {
            Ok(Ok(())) => Ok(()),
            _ => Err(()),
        },
    }
}

/// Encrypt and write queued frames; a write error/timeout kills the tunnel.
///
/// Control frames (PING/PONG) are written ahead of DATA. Ready frames are
/// drained into one write syscall (never waiting for more): each frame is
/// still exactly one TLS record on the wire — only the syscall count drops.
async fn writer_loop<W>(
    mut io: W,
    mut codec: PacketCodec,
    mut frames: mpsc::Receiver<Outbound>,
    mut control: mpsc::Receiver<Frame>,
    tunnel: Arc<Tunnel>,
) where
    W: AsyncWrite + Unpin + Send + 'static,
{
    let mut dead = tunnel.dead_tx.subscribe();
    let mut plain = Vec::with_capacity(256);
    let mut record = Vec::with_capacity(4096);
    let mut batch = Vec::with_capacity(64 * 1024);
    // Reused across iterations: no per-batch allocations on the hot path.
    let mut items: Vec<OutboundItem> = Vec::with_capacity(WRITE_BATCH_MAX);
    let mut permits: Vec<OwnedSemaphorePermit> = Vec::with_capacity(WRITE_BATCH_MAX);
    let pool = tunnel.pool().clone();
    let mut control_open = true;
    let mut cause = DeathCause::WriteError;
    loop {
        // Check the CURRENT flag every iteration: a kill() that completed
        // before this task was first polled is invisible to changed() —
        // subscribe() marks the current value as already seen.
        if *dead.borrow() {
            // Killed by someone else (reader/keepalive/shutdown) — the cause
            // is theirs; do not overwrite it.
            cause = DeathCause::Killed;
            break;
        }
        // Wait for the first item; control frames have priority.
        let first = tokio::select! {
            biased;
            item = control.recv(), if control_open => match item {
                Some(frame) => OutboundItem::Control(frame),
                None => {
                    control_open = false;
                    continue;
                }
            },
            item = frames.recv() => match item {
                Some(outbound) => OutboundItem::Data(outbound),
                None => break,
            },
            _ = dead.changed() => {
                if *dead.borrow() {
                    cause = DeathCause::Killed;
                    break;
                }
                continue;
            }
        };

        // Drain whatever is already queued (never waiting): control first,
        // then data — one write syscall for the whole batch.
        items.clear();
        items.push(first);
        while items.len() < WRITE_BATCH_MAX {
            if control_open {
                match control.try_recv() {
                    Ok(frame) => {
                        items.push(OutboundItem::Control(frame));
                        continue;
                    }
                    Err(mpsc::error::TryRecvError::Empty) => {}
                    Err(mpsc::error::TryRecvError::Disconnected) => control_open = false,
                }
            }
            match frames.try_recv() {
                Ok(outbound) => items.push(OutboundItem::Data(outbound)),
                Err(_) => break,
            }
        }

        batch.clear();
        // Permits are released only after the batch is on the wire.
        permits.clear();
        let mut seal_failed = false;
        for item in items.drain(..) {
            let frame = match item {
                OutboundItem::Control(frame) => frame,
                OutboundItem::Data(outbound) => {
                    if let Some(permit) = outbound.permit {
                        permits.push(permit);
                    }
                    outbound.frame
                }
            };
            if seal_frame(&mut codec, &frame, &mut plain, &mut record, &mut batch).is_err() {
                seal_failed = true;
                break;
            }
            // The payload has been sealed into the batch: recycle its buffer.
            if let Frame::Data { payload, .. } = frame {
                pool.release(payload);
            }
        }
        if seal_failed {
            permits.clear();
            cause = DeathCause::WireCorruption;
            break;
        }
        if write_all_with_stall_timeout(&mut io, &batch).await.is_err() {
            permits.clear();
            cause = DeathCause::WriteError;
            break;
        }
        if io.flush().await.is_err() {
            permits.clear();
            cause = DeathCause::WriteError;
            break;
        }
        permits.clear();
    }
    log_tunnel_death(&tunnel, "writer", cause).await;
    tunnel.kill_with(cause).await;
}

/// Buffered TLS-record extraction: push socket chunks, take complete records.
///
/// Rationale: an exact-N `read_exact`-style record read can park the reader
/// while MORE complete records are already buffered in the socket. On
/// Windows IOCP the wake for that buffered data can then be lost (tokio's
/// level-triggered emulation is a sticky readiness bit cleared on
/// WouldBlock — a successful exact read that leaves bytes behind relies on
/// it, and empirically the wake does not arrive). Reading big chunks and
/// parsing records from memory sidesteps the hazard structurally: the socket
/// is only re-armed after a WouldBlock (an empty socket), so a parked reader
/// never has complete records waiting in the kernel.
#[derive(Default)]
pub struct RecordBuf {
    buf: Vec<u8>,
    /// Read cursor: records are consumed from `buf[pos..]`. Advancing a
    /// cursor instead of draining keeps record extraction O(1) amortized
    /// (a `drain(..n).collect()` per record is O(buffer) — quadratic over a
    /// chunk holding many records).
    pos: usize,
}

impl RecordBuf {
    pub fn new() -> Self {
        Self {
            buf: Vec::with_capacity(READ_CHUNK),
            pos: 0,
        }
    }

    /// Append bytes read from the socket.
    pub fn push(&mut self, chunk: &[u8]) {
        // The buffer was fully consumed: reuse it without growing.
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= READ_CHUNK {
            // Drop the consumed prefix only once it is worth a memmove
            // (not on every refill cycle).
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
        self.buf.extend_from_slice(chunk);
    }

    /// Take one complete TLS-dressed record (5-byte header + payload), if a
    /// whole record is buffered. Oversized declared lengths are returned as
    /// records and rejected later by the AEAD record bounds check.
    pub fn take_record(&mut self) -> Option<&[u8]> {
        let total = self.peek_record_len()?;
        let start = self.pos;
        self.pos += total;
        Some(&self.buf[start..start + total])
    }

    /// Copy one complete record into caller-owned storage (reused across
    /// records — no per-record allocation on the receive hot path).
    pub fn take_record_into(&mut self, out: &mut Vec<u8>) -> bool {
        let Some(total) = self.peek_record_len() else {
            return false;
        };
        let start = self.pos;
        out.clear();
        out.extend_from_slice(&self.buf[start..start + total]);
        self.pos += total;
        true
    }

    /// Total length (header + payload) of the record at the cursor, if the
    /// whole record is buffered.
    fn peek_record_len(&self) -> Option<usize> {
        const HEADER: usize = 5;
        let avail = self.buf.len() - self.pos;
        if avail < HEADER {
            return None;
        }
        let payload_len =
            u16::from_be_bytes([self.buf[self.pos + 3], self.buf[self.pos + 4]]) as usize;
        let total = HEADER + payload_len;
        if avail < total {
            return None;
        }
        Some(total)
    }
}

/// Read, decrypt and dispatch frames; a read/decrypt error kills the tunnel.
///
/// Reads are chunked and records are parsed from a [`RecordBuf`] — see its
/// docs for why the socket is never re-armed while complete records remain
/// buffered. Decryption runs in place on a reused buffer, and dispatching a
/// DATA frame never blocks: a stalled stream's queue is drained by its own
/// pump, so the shared reader (and keepalive) always keeps moving.
async fn reader_loop<R, F, Fut>(
    mut io: R,
    mut codec: PacketCodec,
    tunnel: Arc<Tunnel>,
    leftover: Vec<u8>,
    on_open: F,
) where
    R: AsyncRead + Unpin + Send + 'static,
    F: Fn(Arc<Tunnel>, u32, Arc<StreamInbox>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ()> + Send + 'static,
{
    // A killed tunnel must drop its read half too: dropping only the write
    // half (writer_loop) does NOT signal EOF to the peer — EOF arrives when
    // BOTH halves are dropped. Without this, a dead tunnel keeps its socket
    // open and the peer never notices.
    let mut dead = tunnel.dead_tx.subscribe();
    let mut records = RecordBuf::new();
    // Bytes the handshake already read past its last record are the start of
    // the carrier stream (e.g. a PING coalesced with the auth OK).
    if !leftover.is_empty() {
        records.push(&leftover);
    }
    let mut chunk = vec![0u8; READ_CHUNK];
    // Reused across records: decrypt in place, no per-record allocation.
    let mut record_buf = Vec::with_capacity(READ_CHUNK);
    // Consecutive bad records (AEAD failure or malformed mux frame). A short
    // streak (corrupted/duplicated records in flight) is tolerated — the
    // records are dropped, the tunnel lives; see MAX_CONSECUTIVE_BAD_RECORDS.
    let mut bad_streak = 0u32;
    // Why the reader is exiting (diagnostics / the disconnect log line).
    let mut cause = DeathCause::Killed;
    'tunnel: loop {
        // See writer_loop: a kill before the first poll is invisible to
        // changed(), so check the current flag on every iteration.
        if *dead.borrow() {
            break 'tunnel;
        }
        // Dispatch every complete record already buffered.
        while records.take_record_into(&mut record_buf) {
            if let Err(error) = codec.decrypt_packet_in_place(&mut record_buf) {
                bad_streak += 1;
                log::debug!("dropping bad record ({error}); streak {bad_streak}");
                if bad_streak >= MAX_CONSECUTIVE_BAD_RECORDS {
                    log::warn!(
                        "{bad_streak} consecutive bad records — killing the tunnel"
                    );
                    cause = DeathCause::WireCorruption;
                    break 'tunnel;
                }
                continue;
            }
            let frame = {
                // Decode into a pooled buffer: a DATA payload is moved out of
                // it into the frame (no per-record allocation); for any other
                // frame the buffer goes straight back to the pool.
                let mut payload_buf = tunnel.pool().acquire();
                let decoded = Frame::decode_into(&record_buf, &mut payload_buf);
                tunnel.pool().release(payload_buf);
                decoded
            };
            let frame = match frame {
                Ok(frame) => frame,
                Err(error) => {
                    bad_streak += 1;
                    log::debug!("dropping malformed mux frame ({error}); streak {bad_streak}");
                    if bad_streak >= MAX_CONSECUTIVE_BAD_RECORDS {
                        log::warn!(
                            "{bad_streak} consecutive malformed frames — killing the tunnel"
                        );
                        cause = DeathCause::BadFrame;
                        break 'tunnel;
                    }
                    continue;
                }
            };
            bad_streak = 0;
            // Any authenticated non-PONG record proves the peer is alive
            // (a PONG only counts when its nonce matches the live PING).
            if !matches!(&frame, Frame::Pong { .. }) {
                tunnel.note_rx();
            }
            match frame {
                Frame::Open { stream } => {
                    // Register the inbound queue synchronously, BEFORE the
                    // next buffered record is dispatched: OPEN and the first
                    // DATA can arrive in the same read chunk, and the spawned
                    // on_open task will not have been polled yet — an
                    // unregistered stream would drop that DATA.
                    let inbox = StreamInbox::new();
                    tunnel.registry.register(stream, inbox.clone());
                    tokio::spawn(on_open(tunnel.clone(), stream, inbox));
                }
                Frame::Data { stream, payload } => {
                    if !tunnel.registry.deliver(stream, payload) {
                        // Unknown, closed or stalled stream. Echo a CLOSE so
                        // a well-behaved peer stops sending (and its pump can
                        // finish); harmless for ids the peer also considers
                        // closed.
                        log::debug!("DATA for stream {stream} dropped — echoing CLOSE");
                        tunnel.handle().close(stream).await;
                    }
                }
                Frame::Close { stream } => {
                    tunnel.registry.remove(stream);
                }
                Frame::Ping { nonce } => {
                    // PONG rides the priority control channel, not the DATA
                    // queue.
                    let _ = tunnel.handle().send_control(Frame::Pong { nonce }).await;
                }
                Frame::Pong { nonce } => {
                    tunnel.note_pong(nonce);
                }
            }
        }
        // Refill: one read drains whatever is available (never an exact-N
        // read that could park with records still buffered).
        let read = tokio::select! {
            r = io.read(&mut chunk) => r,
            _ = dead.changed() => {
                if *dead.borrow() {
                    break 'tunnel;
                }
                continue;
            }
        };
        match read {
            Ok(0) => {
                cause = DeathCause::PeerClosed;
                break 'tunnel;
            }
            Err(_) => {
                cause = DeathCause::ReadError;
                break 'tunnel;
            }
            Ok(n) => records.push(&chunk[..n]),
        }
    }
    log_tunnel_death(&tunnel, "reader", cause).await;
    tunnel.kill_with(cause).await;
}

/// One INFO log line per tunnel death, with the cause. Emitted ONCE per
/// tunnel: only the loop that owns the death cause logs (a later waker sees
/// the cause already set and stays silent) — a client disconnect is always
/// visible in the logs, exactly once.
async fn log_tunnel_death(tunnel: &Tunnel, who: &str, cause: DeathCause) {
    // Someone already recorded a (first) cause — this is a follow-up wake,
    // not the death itself. Do not log a duplicate line.
    if tunnel.death_cause().is_some() {
        return;
    }
    let streams = tunnel.registry().len();
    log::info!(
        "tunnel down ({who}): peer {} — {:?} — {} stream(s) closed",
        if tunnel.peer().is_empty() { "?" } else { tunnel.peer() },
        cause,
        streams
    );
}

/// Periodic liveness probe: send PING, expect its PONG within the grace
/// period (or any other authenticated record from the peer), otherwise the
/// peer is silently dead — kill the tunnel so the client redials.
///
/// The first PING is sent one full interval after the tunnel starts (never
/// immediately): a fresh tunnel is busy with the auth flight, and an instant
/// PING could be coalesced with the handshake records in one TCP segment.
/// Worst-case detection: `ping interval + keepalive_grace(ping_secs)`.
async fn keepalive_loop(tunnel: Arc<Tunnel>, ping_secs: u32) {
    let period = Duration::from_secs(ping_secs.max(1) as u64);
    let mut ticker = interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let grace = keepalive_grace(ping_secs);
    let mut dead = tunnel.dead_tx.subscribe();
    let mut pong_rx = tunnel.pong_watch();
    let mut rx_rx = tunnel.rx_watch();
    loop {
        // See writer_loop: a kill before the first poll is invisible to
        // changed(), so check the current flag on every iteration.
        if *dead.borrow() {
            break;
        }
        tokio::select! {
            _ = ticker.tick() => {
                let before_rx = tunnel.rx_seq();
                let nonce = match tunnel.handle().ping().await {
                    Ok(nonce) => nonce,
                    Err(_) => break,
                };
                // Alive if the PONG echoes this PING's nonce, or if any
                // other authenticated record arrives from the peer.
                enum Wait {
                    Alive,
                    Timeout,
                    Dead,
                }
                let outcome = tokio::select! {
                    result = pong_rx.wait_for(|value| *value == Some(nonce)) => {
                        if result.is_ok() { Wait::Alive } else { Wait::Dead }
                    }
                    result = rx_rx.wait_for(|seq| *seq > before_rx) => {
                        if result.is_ok() { Wait::Alive } else { Wait::Dead }
                    }
                    _ = sleep(grace) => Wait::Timeout,
                    _ = dead.changed() => Wait::Dead,
                };
                match outcome {
                    Wait::Alive => {}
                    Wait::Dead => break,
                    Wait::Timeout => {
                        if *dead.borrow() {
                            break;
                        }
                        log::warn!(
                            "keepalive: no PONG within {grace:?} — killing tunnel"
                        );
                        log_tunnel_death(&tunnel, "keepalive", DeathCause::KeepaliveTimeout).await;
                        tunnel
                            .kill_with(DeathCause::KeepaliveTimeout)
                            .await;
                        break;
                    }
                }
            }
            _ = dead.changed() => {
                if *dead.borrow() {
                    break;
                }
            }
        }
    }
}

// ── per-stream pump ─────────────────────────────────────────────────────────

/// A captured write-only FIN (half-close) handle for a tokio `TcpStream`.
///
/// tokio's `AsyncWriteExt::shutdown` on a `TcpStream` shuts down BOTH
/// directions, which would kill the read half and lose peer replies still in
/// flight; and an `into_std`/`from_std` round-trip on a live socket
/// deregisters it from the reactor, which can lose in-flight IOCP/epoll
/// events. Instead the raw socket handle is captured here (before the split —
/// the halves don't expose it) and the FIN is a direct `shutdown(SHUT_WR)`
/// syscall via socket2, bypassing the reactor entirely.
///
/// # Safety of the captured handle
/// The handle is valid while the pump owns the stream: `fin()` is called
/// before the split halves drop, so the socket is still open. The socket2
/// `Socket` is wrapped in `ManuallyDrop`, so it never closes the handle.
pub struct WriteFin {
    #[cfg(unix)]
    fd: std::os::fd::RawFd,
    #[cfg(windows)]
    handle: std::os::windows::io::RawSocket,
}

impl WriteFin {
    /// Capture the FIN handle of a still-unsplit tokio `TcpStream`.
    pub fn capture(stream: &tokio::net::TcpStream) -> Self {
        #[cfg(unix)]
        {
            use std::os::fd::AsRawFd;
            Self {
                fd: stream.as_raw_fd(),
            }
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawSocket;
            Self {
                handle: stream.as_raw_socket(),
            }
        }
    }

    /// FIN the write direction only; the read direction keeps draining.
    ///
    /// A non-owning `std::net::TcpStream` is rebuilt from the captured raw
    /// handle (`ManuallyDrop` = the handle is never closed by it) and
    /// `shutdown(Shutdown::Write)` is a direct syscall — no reactor
    /// involvement, so no registration is touched and no in-flight event is
    /// lost.
    pub fn fin(&self) -> std::io::Result<()> {
        #[cfg(unix)]
        unsafe {
            use std::os::fd::FromRawFd;
            let socket =
                std::mem::ManuallyDrop::new(std::net::TcpStream::from_raw_fd(self.fd));
            socket.shutdown(std::net::Shutdown::Write)
        }
        #[cfg(windows)]
        unsafe {
            use std::os::windows::io::FromRawSocket;
            let socket =
                std::mem::ManuallyDrop::new(std::net::TcpStream::from_raw_socket(self.handle));
            socket.shutdown(std::net::Shutdown::Write)
        }
    }
}

/// Bridge one local TCP socket onto one mux stream.
///
/// * uplink: local reads → DATA frames (bounded per-stream send window);
///   local EOF/error → CLOSE (FIN);
/// * downlink: inbound chunks → local writes; peer CLOSE (queue closed) →
///   FIN the local write side ONLY ([`WriteFin`]), preserving half-close:
///   the uplink keeps running so replies already in flight still drain.
///
/// The pump ends when both directions are finished; the tunnel or the peer
/// closing the stream also terminates it.
/// How many queued downlink chunks one vectored write may combine.
const DOWNLINK_BATCH_MAX: usize = 8;

/// Write all `chunks` to `io`; several chunks go out in one `write_vectored`
/// syscall (partial writes are continued until everything is on the wire).
async fn write_all_chunks<W: AsyncWrite + Unpin>(
    io: &mut W,
    chunks: &[Vec<u8>],
) -> std::io::Result<()> {
    if chunks.len() == 1 {
        return io.write_all(&chunks[0]).await;
    }
    let mut idx = 0usize;
    let mut off = 0usize;
    while idx < chunks.len() {
        let mut slices: Vec<std::io::IoSlice<'_>> = Vec::with_capacity(chunks.len() - idx);
        for (i, chunk) in chunks[idx..].iter().enumerate() {
            if i == 0 && off > 0 {
                slices.push(std::io::IoSlice::new(&chunk[off..]));
            } else {
                slices.push(std::io::IoSlice::new(chunk));
            }
        }
        let n = io.write_vectored(&slices).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "write_vectored wrote zero bytes",
            ));
        }
        let mut left = n;
        while left > 0 && idx < chunks.len() {
            let avail = chunks[idx].len() - off;
            if left >= avail {
                left -= avail;
                idx += 1;
                off = 0;
            } else {
                off += left;
                left = 0;
            }
        }
    }
    Ok(())
}

pub async fn pump_stream(
    local: tokio::net::TcpStream,
    tunnel: Arc<Tunnel>,
    id: u32,
    inbound: Arc<StreamInbox>,
) {
    // Write-only FIN handle, captured before the split (the halves don't
    // expose the socket). See [`WriteFin`] for why this is not tokio's
    // shutdown() or an into_std/from_std round-trip.
    let fin = WriteFin::capture(&local);
    // Owned halves: no BiLock around the socket on every read/write.
    let (mut local_read, mut local_write) = local.into_split();

    let up_tunnel = tunnel.clone();
    let up = async move {
        let window = Arc::new(Semaphore::new(SEND_WINDOW));
        let pool = up_tunnel.pool().clone();
        loop {
            // Read straight into a pooled Vec that becomes the DATA payload
            // (no per-chunk allocation, no intermediate copy).
            let mut payload = pool.acquire();
            match local_read.read_buf(&mut payload).await {
                Ok(0) | Err(_) => {
                    pool.release(payload);
                    break;
                }
                Ok(_) => {}
            }
            if up_tunnel
                .handle()
                .send_chunk(id, payload, Some(&window))
                .await
                .is_err()
            {
                break;
            }
        }
        up_tunnel.handle().close(id).await;
    };

    let down = async move {
        let pool = tunnel.pool().clone();
        while let Some(mut chunks) = inbound.recv_batch(DOWNLINK_BATCH_MAX).await {
            // Fast path: poll once; arm the stall timer only when the write
            // is actually Pending (no timer registration per batch).
            let ok = {
                let mut write = std::pin::pin!(write_all_chunks(&mut local_write, &chunks));
                let first = std::future::poll_fn(|cx| {
                    std::task::Poll::Ready(std::future::Future::poll(write.as_mut(), cx))
                })
                .await;
                match first {
                    std::task::Poll::Ready(result) => result.is_ok(),
                    std::task::Poll::Pending => {
                        matches!(timeout(STREAM_WRITE_TIMEOUT, write).await, Ok(Ok(())))
                    }
                }
            };
            for chunk in chunks.drain(..) {
                pool.release(chunk);
            }
            if !ok {
                log::debug!("stream {id}: local write stalled/failed — dropping stream");
                break;
            }
        }
        // Peer CLOSE: FIN our writes only; keep draining the read side.
        let _ = fin.fin();
    };

    tokio::join!(up, down);
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Two matched codec pairs over a duplex: side A tx ↔ side B rx and back.
    fn codec_pair() -> (PacketCodec, PacketCodec, PacketCodec, PacketCodec) {
        let a_to_b = [0x11u8; 32];
        let b_to_a = [0x22u8; 32];
        (
            PacketCodec::new(b_to_a), // A rx
            PacketCodec::new(a_to_b), // A tx
            PacketCodec::new(a_to_b), // B rx
            PacketCodec::new(b_to_a), // B tx
        )
    }

    type OpenedRx = mpsc::Receiver<(u32, Arc<StreamInbox>)>;

    async fn tunnel_pair(ping_secs: u32) -> (Arc<Tunnel>, Arc<Tunnel>, OpenedRx) {
        let (a_io, b_io) = tokio::io::duplex(64 * 1024);
        let (a_rx, a_tx, b_rx, b_tx) = codec_pair();
        // The "server" side (B) reports the reader-registered inbound queue.
        let (opened_tx, opened_rx) = mpsc::channel(16);
        let on_open = move |_tunnel: Arc<Tunnel>, id: u32, inbound: Arc<StreamInbox>| {
            let opened_tx = opened_tx.clone();
            async move {
                let _ = opened_tx.send((id, inbound)).await;
            }
        };
        let (a_r, a_w) = tokio::io::split(a_io);
        let (b_r, b_w) = tokio::io::split(b_io);
        let a = spawn_tunnel(
            a_r,
            a_w,
            a_rx,
            a_tx,
            ping_secs,
            "",
            Vec::new(),
            |_, id, _| async move {
                panic!("client side must never receive OPEN (got {id})");
            },
        )
        .await;
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, ping_secs, "", Vec::new(), on_open).await;
        (a, b, opened_rx)
    }

    /// A server-like tunnel (B) over one duplex end whose far end (A) is
    /// RAW — the test writes A's records by hand (to corrupt / replay them).
    /// Returns (tunnel, opened-report channel, raw A stream, A→B codec).
    async fn server_tunnel_vs_raw(
        ping_secs: u32,
    ) -> (Arc<Tunnel>, OpenedRx, tokio::io::DuplexStream, PacketCodec) {
        let (raw, b_io) = tokio::io::duplex(256 * 1024);
        let (_a_rx_unused, a_tx, b_rx, b_tx) = codec_pair();
        let (opened_tx, opened_rx) = mpsc::channel(16);
        let on_open = move |_tunnel: Arc<Tunnel>, id: u32, inbound: Arc<StreamInbox>| {
            let opened_tx = opened_tx.clone();
            async move {
                let _ = opened_tx.send((id, inbound)).await;
            }
        };
        let (b_r, b_w) = tokio::io::split(b_io);
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, ping_secs, "", Vec::new(), on_open).await;
        (b, opened_rx, raw, a_tx)
    }

    /// Read one raw TLS-dressed record from a duplex end.
    async fn read_record_from_duplex(
        io: &mut tokio::io::DuplexStream,
    ) -> std::io::Result<Vec<u8>> {
        let mut header = [0u8; 5];
        io.read_exact(&mut header).await?;
        let len = u16::from_be_bytes([header[3], header[4]]) as usize;
        let mut record = Vec::with_capacity(5 + len);
        record.extend_from_slice(&header);
        record.resize(5 + len, 0);
        io.read_exact(&mut record[5..]).await?;
        Ok(record)
    }

    /// Write one mux frame from the raw A side as an encrypted record.
    async fn write_frame(
        io: &mut tokio::io::DuplexStream,
        codec: &mut PacketCodec,
        frame: Frame,
    ) {
        let record = codec
            .encrypt_packet(&frame.encode(), &[])
            .expect("encrypt");
        io.write_all(&record).await.expect("write");
    }

    /// One encrypted record from the raw A side, returned for mangling.
    fn encrypt_frame(codec: &mut PacketCodec, frame: Frame) -> Vec<u8> {
        codec
            .encrypt_packet(&frame.encode(), &[])
            .expect("encrypt")
    }

    async fn wait_until<F, Fut>(limit: Duration, mut cond: F) -> bool
    where
        F: FnMut() -> Fut,
        Fut: Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + limit;
        while tokio::time::Instant::now() < deadline {
            if cond().await {
                return true;
            }
            sleep(Duration::from_millis(10)).await;
        }
        cond().await
    }

    /// Bounded mpsc recv: a regression must fail fast, never hang the suite.
    async fn recv_deadlined<T>(rx: &mut mpsc::Receiver<T>) -> Option<T> {
        match tokio::time::timeout(Duration::from_secs(5), rx.recv()).await {
            Ok(value) => value,
            Err(_) => panic!("test deadline exceeded waiting for a mux chunk"),
        }
    }

    /// Bounded recv from a stream inbox (same deadline policy).
    async fn recv_inbox(inbox: &StreamInbox) -> Option<Vec<u8>> {
        match tokio::time::timeout(Duration::from_secs(5), inbox.recv()).await {
            Ok(value) => value,
            Err(_) => panic!("test deadline exceeded waiting for a stream chunk"),
        }
    }

    #[tokio::test]
    async fn open_data_close_roundtrip_through_tunnel() {
        let (a, b, mut opened) = tunnel_pair(0).await;
        let id = a.handle().alloc_id();
        a.handle().open(id).await.expect("open");

        let (opened_id, inbound) =
            recv_deadlined(&mut opened).await.expect("OPEN delivered");
        assert_eq!(opened_id, id);
        assert_eq!(b.registry().len(), 1);

        a.handle().send(id, b"hello over mux").await.expect("send");
        let chunk = recv_inbox(&inbound).await.expect("DATA delivered");
        assert_eq!(chunk, b"hello over mux");

        // Large payload is chunked but delivered in order and complete.
        let big: Vec<u8> = (0..mux::MAX_DATA * 3 + 7).map(|i| (i % 251) as u8).collect();
        a.handle().send(id, &big).await.expect("send big");
        let mut got = Vec::new();
        while got.len() < big.len() {
            got.extend_from_slice(&recv_inbox(&inbound).await.expect("more DATA"));
        }
        assert_eq!(got, big);

        a.handle().close(id).await;
        let b_for_poll = b.clone();
        assert!(
            wait_until(Duration::from_secs(3), || {
                let b = b_for_poll.clone();
                async move { b.registry().len() == 0 }
            })
            .await,
            "registry must be empty after CLOSE"
        );
        // The pump's inbound queue is closed → recv returns None.
        assert!(recv_inbox(&inbound).await.is_none());
    }

    #[tokio::test]
    async fn ping_pong_crosses_the_tunnel() {
        let (a, _b, _opened) = tunnel_pair(0).await;
        a.handle().ping().await.expect("ping");
        assert!(
            wait_until(Duration::from_secs(5), || async { a.pongs() >= 1 }).await,
            "a PONG must come back for the PING"
        );
    }

    #[tokio::test]
    async fn wire_death_closes_streams_and_marks_dead() {
        let (a, b, mut opened) = tunnel_pair(0).await;
        let id = a.handle().alloc_id();
        a.handle().open(id).await.expect("open");
        let (_opened_id, _inbound) =
            recv_deadlined(&mut opened).await.expect("OPEN delivered");

        // Kill the far side: both its socket halves drop → A's reader sees EOF
        // → A dies. Must happen promptly, not after the keepalive grace.
        b.kill().await;
        let a_for_poll = a.clone();
        assert!(
            wait_until(Duration::from_secs(3), || {
                let a = a_for_poll.clone();
                async move { a.is_dead() }
            })
            .await,
            "A must notice the peer's death"
        );
        assert!(a.registry().is_empty());
        assert!(
            a.handle().send(id, b"after death").await.is_err(),
            "sends on a dead tunnel must fail"
        );
    }

    #[tokio::test]
    async fn registry_deliver_unknown_stream_returns_false() {
        let registry = Arc::new(StreamRegistry::new());
        assert!(!registry.deliver(99, b"orphan".to_vec()));
        let inbox = StreamInbox::new();
        assert!(registry.register(1, inbox.clone()).is_none());
        assert!(registry.deliver(1, b"x".to_vec()));
        assert_eq!(inbox.recv().await, Some(b"x".to_vec()));
        assert!(registry.remove(1).is_some());
        assert!(!registry.deliver(1, b"gone".to_vec()));
    }

    #[tokio::test]
    async fn keepalive_kills_silent_tunnel() {
        // B is killed: A must notice through the wire EOF (reader), not by
        // waiting for the keepalive grace period.
        let (a, b, _opened) = tunnel_pair(1).await;
        b.kill().await;
        assert!(
            wait_until(Duration::from_secs(3), || async { a.is_dead() }).await,
            "A must notice B's death"
        );
    }

    #[test]
    fn record_buf_takes_records_in_order_and_keeps_leftovers() {
        let mut rb = RecordBuf::new();
        // One complete record (payload len 3) + a partial next header.
        rb.push(&[0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3, 0x17, 0x03, 0x03, 0x00]);
        assert_eq!(
            rb.take_record().unwrap(),
            &[0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3]
        );
        assert_eq!(rb.take_record(), None, "header incomplete");
        rb.push(&[0x02]); // completes the header: payload len 2
        assert_eq!(rb.take_record(), None, "payload incomplete");
        rb.push(&[9, 9]);
        assert_eq!(
            rb.take_record().unwrap(),
            &[0x17, 0x03, 0x03, 0x00, 0x02, 9, 9]
        );
        assert_eq!(rb.take_record(), None);
        // And the buffer keeps working across refill cycles.
        rb.push(&[0x17, 0x00, 0x00, 0x00, 0x00]);
        assert_eq!(rb.take_record().unwrap(), &[0x17, 0x00, 0x00, 0x00, 0x00]);
    }

    #[tokio::test]
    async fn corrupted_record_is_tolerated_and_traffic_continues() {
        // One corrupted record in flight (a flipped AEAD tag byte — a
        // middlebox mangling one segment) must be DROPPED, not fatal: the
        // tunnel survives and subsequent data flows.
        let (b, mut opened, mut raw, mut a_tx) = server_tunnel_vs_raw(0).await;
        write_frame(&mut raw, &mut a_tx, Frame::Open { stream: 1 }).await;
        let (id, inbound) = recv_deadlined(&mut opened).await.expect("OPEN delivered");
        assert_eq!(id, 1);

        let mut bad = encrypt_frame(
            &mut a_tx,
            Frame::Data {
                stream: 1,
                payload: b"lost-in-transit".to_vec(),
            },
        );
        let last = bad.len() - 1;
        bad[last] ^= 0xFF; // corrupt the AEAD tag
        raw.write_all(&bad).await.expect("write corrupted");

        write_frame(
            &mut raw,
            &mut a_tx,
            Frame::Data {
                stream: 1,
                payload: b"survives".to_vec(),
            },
        )
        .await;
        let chunk = recv_inbox(&inbound).await.expect("DATA after corruption");
        assert_eq!(chunk, b"survives");
        assert!(!b.is_dead(), "one corrupted record must not kill the tunnel");
    }

    #[tokio::test]
    async fn replayed_record_is_dropped_but_tunnel_survives() {
        // A duplicated record (the same bytes twice — a replayed segment)
        // is rejected by the AEAD replay window and DROPPED, not fatal.
        let (b, mut opened, mut raw, mut a_tx) = server_tunnel_vs_raw(0).await;
        write_frame(&mut raw, &mut a_tx, Frame::Open { stream: 1 }).await;
        let (_id, inbound) = recv_deadlined(&mut opened).await.expect("OPEN delivered");

        let once = encrypt_frame(
            &mut a_tx,
            Frame::Data {
                stream: 1,
                payload: b"once".to_vec(),
            },
        );
        raw.write_all(&once).await.expect("write");
        raw.write_all(&once).await.expect("write replay"); // the duplicate
        write_frame(
            &mut raw,
            &mut a_tx,
            Frame::Data {
                stream: 1,
                payload: b"twice".to_vec(),
            },
        )
        .await;

        assert_eq!(
            recv_inbox(&inbound).await.expect("first DATA"),
            b"once"
        );
        assert_eq!(
            recv_inbox(&inbound).await.expect("DATA after replay"),
            b"twice"
        );
        assert!(!b.is_dead(), "a replayed record must not kill the tunnel");
    }

    #[tokio::test]
    async fn persistent_corruption_kills_the_tunnel() {
        // Tolerance is bounded: a sustained run of bad records means the
        // stream is broken (or under active attack) — the tunnel must die.
        let (b, _opened, mut raw, mut a_tx) = server_tunnel_vs_raw(0).await;
        write_frame(&mut raw, &mut a_tx, Frame::Open { stream: 1 }).await;
        for _ in 0..(MAX_CONSECUTIVE_BAD_RECORDS + 2) {
            let mut bad = encrypt_frame(
                &mut a_tx,
                Frame::Data {
                    stream: 1,
                    payload: vec![0x41; 16],
                },
            );
            let last = bad.len() - 1;
            bad[last] ^= 0xFF;
            raw.write_all(&bad).await.expect("write corrupted");
        }
        assert!(
            wait_until(Duration::from_secs(3), || async { b.is_dead() }).await,
            "persistent corruption must kill the tunnel"
        );
    }

    #[tokio::test]
    async fn stalled_stream_consumer_is_dropped_without_freezing_the_tunnel() {
        // One stream's consumer never reads: its inbound queue fills and
        // the shared reader must NOT block on it forever (head-of-line
        // block). After STREAM_STALL_TIMEOUT the stream is dropped and the
        // tunnel keeps serving PINGs.
        let (a, b, mut opened) = tunnel_pair(0).await;
        let id = a.handle().alloc_id();
        a.handle().open(id).await.expect("open");
        let (_opened_id, _inbound_never_read) =
            recv_deadlined(&mut opened).await.expect("OPEN delivered");

        // Fill the per-stream queue (INBOUND_CAPACITY chunks) and keep
        // sending past it.
        for _ in 0..(INBOUND_CAPACITY as u32 + 8) {
            a.handle().send(id, b"stall").await.expect("send");
        }
        assert!(
            wait_until(STREAM_STALL_TIMEOUT + Duration::from_secs(3), || {
                let b = b.clone();
                async move { b.registry().len() == 0 }
            })
            .await,
            "the stalled stream must be dropped from the registry"
        );
        assert!(!b.is_dead(), "the tunnel itself must survive");

        // No head-of-line freeze: the tunnel still answers PINGs.
        a.handle().ping().await.expect("ping");
        assert!(
            wait_until(Duration::from_secs(3), || async { a.pongs() >= 1 }).await,
            "a PONG must come back after the stalled stream was dropped"
        );
    }

    #[tokio::test]
    async fn stalled_stream_does_not_block_other_streams() {
        // A stalled stream's queue fills, but the shared reader never waits
        // on it: another stream opens and flows immediately.
        let (a, b, mut opened) = tunnel_pair(0).await;
        let stalled = a.handle().alloc_id();
        a.handle().open(stalled).await.expect("open stalled");
        let (_id, _inbox_never_read) = recv_deadlined(&mut opened).await.expect("OPEN");
        for _ in 0..(INBOUND_CAPACITY as u32 + 16) {
            a.handle().send(stalled, b"stall").await.expect("send");
        }

        let healthy = a.handle().alloc_id();
        a.handle().open(healthy).await.expect("open healthy");
        let (opened_id, inbox) = recv_deadlined(&mut opened).await.expect("OPEN healthy");
        assert_eq!(opened_id, healthy);
        let start = tokio::time::Instant::now();
        a.handle().send(healthy, b"flows").await.expect("send healthy");
        assert_eq!(recv_inbox(&inbox).await.expect("DATA healthy"), b"flows");
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "the healthy stream must not wait behind the stalled one (took {:?})",
            start.elapsed()
        );
        assert!(!b.is_dead());
    }

    #[tokio::test]
    async fn keepalive_kills_a_silent_peer_within_the_bound() {
        // The far end accepts the connection and keeps the socket open but
        // never answers (a frozen process). Detection must happen within
        // ping (1s) + grace (2s) ≈ 3s — hard bound 5s.
        let (raw, a_io) = tokio::io::duplex(64 * 1024);
        let (a_rx, a_tx, _b_rx, _b_tx) = codec_pair();
        let (a_r, a_w) = tokio::io::split(a_io);
        let a = spawn_tunnel(
            a_r,
            a_w,
            a_rx,
            a_tx,
            1,
            "",
            Vec::new(),
            |_, id, _| async move {
                panic!("no OPEN expected in this test (got {id})");
            },
        )
        .await;
        // Drain the wire but never answer — a silent-but-connected peer.
        tokio::spawn(async move {
            let mut raw = raw;
            let mut buf = [0u8; 4096];
            loop {
                match raw.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        let start = tokio::time::Instant::now();
        assert!(
            wait_until(Duration::from_secs(5), || async { a.is_dead() }).await,
            "a silent peer must be detected by keepalive"
        );
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "dead-tunnel detection took {:?} — must be ≤5s",
            start.elapsed()
        );
    }

    #[tokio::test]
    async fn keepalive_first_ping_is_sent_after_one_interval() {
        // A fresh tunnel must not fire a PING immediately: the first probe is
        // sent one full interval after the tunnel starts.
        let (mut raw, b_io) = tokio::io::duplex(64 * 1024);
        let (mut a_rx, _a_tx, b_rx, b_tx) = codec_pair();
        let (b_r, b_w) = tokio::io::split(b_io);
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, 1, "", Vec::new(), |_, id, _| async move {
            panic!("no OPEN expected (got {id})");
        })
        .await;
        let start = tokio::time::Instant::now();
        let record = tokio::time::timeout(Duration::from_secs(4), read_record_from_duplex(&mut raw))
            .await
            .expect("the first PING must arrive")
            .expect("read record");
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(700),
            "the first PING must wait one interval, not fire immediately (got {elapsed:?})"
        );
        let plain = a_rx.decrypt_packet(&record).expect("decrypt PING");
        assert!(matches!(Frame::decode(&plain).unwrap(), Frame::Ping { .. }));
        b.kill().await;
    }

    #[tokio::test]
    async fn stale_pong_does_not_keep_the_tunnel_alive() {
        // ping=1s, grace=2s: the raw peer answers every PING with a PONG that
        // echoes a WRONG nonce. A PONG only counts when its nonce matches the
        // live PING, so the tunnel must still be declared dead.
        let (mut raw, b_io) = tokio::io::duplex(64 * 1024);
        let (mut a_rx, mut a_tx, b_rx, b_tx) = codec_pair();
        let (b_r, b_w) = tokio::io::split(b_io);
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, 1, "", Vec::new(), |_, id, _| async move {
            panic!("no OPEN expected (got {id})");
        })
        .await;
        let peer = tokio::spawn(async move {
            loop {
                let record = match tokio::time::timeout(
                    Duration::from_secs(6),
                    read_record_from_duplex(&mut raw),
                )
                .await
                {
                    Ok(Ok(record)) => record,
                    _ => break,
                };
                let Ok(plain) = a_rx.decrypt_packet(&record) else {
                    continue;
                };
                if let Ok(Frame::Ping { mut nonce }) = Frame::decode(&plain) {
                    nonce[0] ^= 0xFF; // stale/wrong nonce
                    let pong = a_tx
                        .encrypt_packet(&Frame::Pong { nonce }.encode(), &[])
                        .unwrap();
                    if raw.write_all(&pong).await.is_err() {
                        break;
                    }
                }
            }
        });
        assert!(
            wait_until(Duration::from_secs(5), || async { b.is_dead() }).await,
            "a wrong-nonce PONG must not satisfy the keepalive"
        );
        peer.abort();
    }

    #[tokio::test]
    async fn any_valid_record_counts_as_liveness() {
        // The peer never echoes the PING nonce, but keeps sending other
        // authenticated records (its own PINGs). Those prove it is alive, so
        // the tunnel survives past several grace periods; once the peer goes
        // silent, keepalive must still kill it.
        let (mut raw, b_io) = tokio::io::duplex(64 * 1024);
        let (mut a_rx, mut a_tx, b_rx, b_tx) = codec_pair();
        let (b_r, b_w) = tokio::io::split(b_io);
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, 1, "", Vec::new(), |_, id, _| async move {
            panic!("no OPEN expected (got {id})");
        })
        .await;
        let alive = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let alive_flag = alive.clone();
        let peer = tokio::spawn(async move {
            loop {
                match tokio::time::timeout(
                    Duration::from_millis(400),
                    read_record_from_duplex(&mut raw),
                )
                .await
                {
                    Ok(Ok(record)) => {
                        let _ = a_rx.decrypt_packet(&record);
                    }
                    Ok(Err(_)) => break,
                    Err(_) => {
                        if alive_flag.load(Ordering::Relaxed) {
                            let ping = a_tx
                                .encrypt_packet(
                                    &Frame::Ping {
                                        nonce: [7; mux::KEEPALIVE_LEN],
                                    }
                                    .encode(),
                                    &[],
                                )
                                .unwrap();
                            if raw.write_all(&ping).await.is_err() {
                                break;
                            }
                        }
                    }
                }
            }
        });
        tokio::time::sleep(Duration::from_millis(3200)).await;
        assert!(!b.is_dead(), "authenticated traffic must count as liveness");
        alive.store(false, Ordering::Relaxed);
        assert!(
            wait_until(Duration::from_secs(6), || async { b.is_dead() }).await,
            "a silent peer must still be detected"
        );
        peer.abort();
    }

    #[tokio::test]
    async fn leftover_bytes_from_handshake_are_processed() {
        // Bytes read past the final handshake record (an OPEN + DATA
        // coalesced with the auth OK) must be fed to the carrier, not
        // dropped with the handshake reader.
        let (_raw, b_io) = tokio::io::duplex(64 * 1024);
        let (_a_rx, mut a_tx, b_rx, b_tx) = codec_pair();
        let (b_r, b_w) = tokio::io::split(b_io);
        let mut leftover = a_tx
            .encrypt_packet(&Frame::Open { stream: 9 }.encode(), &[])
            .unwrap();
        leftover.extend_from_slice(
            &a_tx
                .encrypt_packet(
                    &Frame::Data {
                        stream: 9,
                        payload: b"early".to_vec(),
                    }
                    .encode(),
                    &[],
                )
                .unwrap(),
        );
        let (opened_tx, mut opened_rx) = mpsc::channel(4);
        let on_open = move |_tunnel: Arc<Tunnel>, id: u32, inbound: Arc<StreamInbox>| {
            let opened_tx = opened_tx.clone();
            async move {
                let _ = opened_tx.send((id, inbound)).await;
            }
        };
        let b = spawn_tunnel(b_r, b_w, b_rx, b_tx, 0, "", leftover, on_open).await;
        let (id, inbox) = recv_deadlined(&mut opened_rx).await.expect("OPEN from leftover");
        assert_eq!(id, 9);
        assert_eq!(recv_inbox(&inbox).await.expect("DATA from leftover"), b"early");
        assert!(!b.is_dead());
    }

    #[tokio::test]
    async fn send_window_permits_are_released_after_write() {
        // A per-stream send window of 1: every chunk must be written and its
        // permit released, otherwise the second send would hang.
        let (a, _b, mut opened) = tunnel_pair(0).await;
        let id = a.handle().alloc_id();
        a.handle().open(id).await.expect("open");
        let (_opened_id, inbox) = recv_deadlined(&mut opened).await.expect("OPEN");
        let window = Arc::new(Semaphore::new(1));
        for i in 0..4u8 {
            let payload = vec![i; 1024];
            tokio::time::timeout(
                Duration::from_secs(3),
                a.handle().send_chunk(id, payload.clone(), Some(&window)),
            )
            .await
            .expect("send must not block on the window")
            .expect("send");
            assert_eq!(recv_inbox(&inbox).await.expect("DATA"), payload);
        }
    }

    #[test]
    fn record_buf_take_record_into_reuses_output() {
        let mut rb = RecordBuf::new();
        rb.push(&[
            0x17, 0x03, 0x03, 0x00, 0x02, 1, 2, 0x17, 0x03, 0x03, 0x00, 0x01, 9,
        ]);
        let mut out = Vec::new();
        assert!(rb.take_record_into(&mut out));
        assert_eq!(out, vec![0x17, 0x03, 0x03, 0x00, 0x02, 1, 2]);
        assert!(rb.take_record_into(&mut out));
        assert_eq!(out, vec![0x17, 0x03, 0x03, 0x00, 0x01, 9]);
        assert!(!rb.take_record_into(&mut out));
    }

    #[tokio::test]
    async fn inbox_recv_batch_drains_queued_chunks() {
        let inbox = StreamInbox::new();
        for i in 0..5u8 {
            inbox.push(vec![i; 4]);
        }
        let batch = inbox.recv_batch(8).await.expect("batch");
        assert_eq!(batch.len(), 5);
        assert_eq!(batch[0], vec![0; 4]);
        assert_eq!(batch[4], vec![4; 4]);
        inbox.close();
        assert!(inbox.recv_batch(8).await.is_none());
    }

    #[test]
    fn buffer_pool_reuses_buffers() {
        let pool = BufferPool::new();
        let a = pool.acquire();
        assert!(a.capacity() >= mux::MAX_DATA);
        assert!(a.is_empty());
        let ptr = a.as_ptr();
        pool.release(a);
        let b = pool.acquire();
        assert_eq!(b.as_ptr(), ptr, "a released buffer must be handed back");
        assert!(b.is_empty());
    }
}
