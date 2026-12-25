//! TCP tunnels (port forwarding) carried inside a session.
//!
//! The controller listens on a local port. Each connection to it becomes a
//! numbered tunnel: the controller sends `TunnelOpen`, the host connects to
//! the named address on its side and answers `TunnelOpened` (or
//! `TunnelClose` if it can't), then bytes flow both ways as `TunnelData`
//! until either end closes. Both sides use [`Tunnels`] for the sockets.

use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::{mpsc, OwnedSemaphorePermit, Semaphore},
    task::AbortHandle,
};

/// Bytes read from a tunnel socket at a time (well under the 1 MiB frame cap).
const CHUNK: usize = 32 * 1024;
/// Bytes from the other side waiting for one tunnel's socket, at most. More
/// waits, which holds up the session, so the other side slows down too.
const QUEUE_BYTES: usize = 1 << 20;
/// How long a full queue may wait for its socket to take bytes before the
/// tunnel is closed.
const STALL: Duration = Duration::from_secs(20);

/// One open tunnel: bytes for its socket (each with its share of the
/// queue), the queue's room, and its reader and writer tasks.
struct Open {
    to_sock: mpsc::UnboundedSender<(Vec<u8>, OwnedSemaphorePermit)>,
    room: Arc<Semaphore>,
    reader: AbortHandle,
    writer: AbortHandle,
}

/// Something happened on one of the tunnel sockets.
pub enum Ev {
    /// Controller: a program connected to a forwarded local port.
    Incoming { id: u32, stream: TcpStream, host: String, port: u16 },
    /// Host: the connection asked for by `TunnelOpen` is up.
    Connected { id: u32, stream: TcpStream },
    /// Host: the connection asked for by `TunnelOpen` failed.
    Failed { id: u32, error: String },
    Data { id: u32, data: Vec<u8> },
    Closed { id: u32 },
}

/// The open tunnels of one session.
pub struct Tunnels {
    open: HashMap<u32, Open>,
    /// Controller: accepted sockets waiting for the host's `TunnelOpened`.
    pending: HashMap<u32, TcpStream>,
    pub ev_tx: mpsc::Sender<Ev>,
    stall: Duration,
}

impl Tunnels {
    /// The tunnels, and where their socket events arrive.
    pub fn new() -> (Tunnels, mpsc::Receiver<Ev>) {
        let (ev_tx, ev_rx) = mpsc::channel(64);
        (Tunnels { open: HashMap::new(), pending: HashMap::new(), ev_tx, stall: STALL }, ev_rx)
    }

    pub fn is_empty(&self) -> bool {
        self.open.is_empty() && self.pending.is_empty()
    }

    pub fn count(&self) -> usize {
        self.open.len()
    }

    /// Controller: hold an accepted socket until the host says it's ready.
    pub fn wait(&mut self, id: u32, stream: TcpStream) {
        self.pending.insert(id, stream);
    }

    /// Controller: the host connected, start moving bytes for `id`.
    pub fn opened(&mut self, id: u32) {
        if let Some(s) = self.pending.remove(&id) {
            self.attach(id, s);
        }
    }

    /// Start copying between `stream` and the session for tunnel `id`.
    pub fn attach(&mut self, id: u32, stream: TcpStream) {
        let _ = stream.set_nodelay(true);
        let (mut rd, mut wr) = stream.into_split();
        let (to_sock, mut from_session) = mpsc::unbounded_channel::<(Vec<u8>, OwnedSemaphorePermit)>();
        let ev = self.ev_tx.clone();
        let reader = tokio::spawn(async move {
            let mut buf = vec![0u8; CHUNK];
            loop {
                match rd.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if ev.send(Ev::Data { id, data: buf[..n].to_vec() }).await.is_err() {
                            return;
                        }
                    }
                }
            }
            let _ = ev.send(Ev::Closed { id }).await;
        });
        let ev = self.ev_tx.clone();
        let writer = tokio::spawn(async move {
            // The bytes' room in the queue comes free once they are written.
            while let Some((d, _room)) = from_session.recv().await {
                if wr.write_all(&d).await.is_err() {
                    let _ = ev.send(Ev::Closed { id }).await;
                    return;
                }
            }
            let _ = wr.shutdown().await;
        });
        let room = Arc::new(Semaphore::new(QUEUE_BYTES));
        self.open.insert(id, Open { to_sock, room, reader: reader.abort_handle(), writer: writer.abort_handle() });
    }

    /// Bytes from the other side for tunnel `id`. Waits while its queue is
    /// full; `false` when the socket took nothing for too long and the
    /// tunnel was closed (the other side should hear about it).
    pub async fn data(&mut self, id: u32, data: Vec<u8>) -> bool {
        let Some(o) = self.open.get(&id) else { return true };
        let n = data.len().clamp(1, QUEUE_BYTES) as u32;
        match tokio::time::timeout(self.stall, o.room.clone().acquire_many_owned(n)).await {
            Ok(Ok(room)) => {
                let _ = o.to_sock.send((data, room));
                true
            }
            _ => {
                tracing::info!("tunnel {id}: the connection here stopped taking data; closing it");
                if let Some(o) = self.open.remove(&id) {
                    o.reader.abort();
                    o.writer.abort();
                }
                false
            }
        }
    }

    /// Close tunnel `id`. Returns whether it was open (so the other side
    /// should hear about it).
    pub fn close(&mut self, id: u32) -> bool {
        let pending = self.pending.remove(&id).is_some();
        match self.open.remove(&id) {
            // Dropping the sender lets the writer flush what's queued, then
            // shut the socket down.
            Some(o) => {
                o.reader.abort();
                true
            }
            None => pending,
        }
    }

    /// Close every tunnel; returns their ids.
    pub fn close_all(&mut self) -> Vec<u32> {
        let ids: Vec<u32> = self.open.keys().chain(self.pending.keys()).copied().collect();
        for id in &ids {
            self.close(*id);
        }
        ids
    }
}

impl Drop for Tunnels {
    fn drop(&mut self) {
        self.close_all();
    }
}

/// Host: connect to `host:port` for tunnel `id` and report back on `ev`.
pub fn connect(id: u32, host: String, port: u16, ev: mpsc::Sender<Ev>) {
    tokio::spawn(async move {
        let r = tokio::time::timeout(std::time::Duration::from_secs(10), TcpStream::connect((host.as_str(), port))).await;
        let e = match r {
            Ok(Ok(stream)) => Ev::Connected { id, stream },
            Ok(Err(e)) => Ev::Failed { id, error: e.to_string() },
            Err(_) => Ev::Failed { id, error: "timed out".into() },
        };
        let _ = ev.send(e).await;
    });
}

/// One forwarding rule: a local port to a host and port seen from the other
/// computer (`localhost` there means the other computer itself).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Forward {
    pub local_port: u16,
    pub host: String,
    pub port: u16,
}

impl Forward {
    /// `8080:localhost:80`, or `3389` for the same port on the other
    /// computer itself.
    pub fn parse(s: &str) -> Option<Forward> {
        let parts: Vec<&str> = s.trim().split(':').collect();
        let port = |p: &str| p.trim().parse::<u16>().ok().filter(|p| *p != 0);
        match parts.as_slice() {
            [p] => Some(Forward { local_port: port(p)?, host: "localhost".into(), port: port(p)? }),
            [l, p] => Some(Forward { local_port: port(l)?, host: "localhost".into(), port: port(p)? }),
            [l, h, p] if !h.trim().is_empty() => Some(Forward { local_port: port(l)?, host: h.trim().to_string(), port: port(p)? }),
            _ => None,
        }
    }
}

impl std::fmt::Display for Forward {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}:{}", self.local_port, self.host, self.port)
    }
}

/// Controller: listen on `127.0.0.1:local_port` and hand each connection to
/// the session as `Ev::Incoming`. Ids come from `next_id`.
/// Abort the returned handle to stop listening.
pub async fn listen(
    fwd: Forward,
    next_id: std::sync::Arc<std::sync::atomic::AtomicU32>,
    ev: mpsc::Sender<Ev>,
) -> std::io::Result<(SocketAddr, AbortHandle)> {
    let listener = TcpListener::bind(("127.0.0.1", fwd.local_port)).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else { break };
            let id = next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if ev.send(Ev::Incoming { id, stream, host: fwd.host.clone(), port: fwd.port }).await.is_err() {
                break;
            }
        }
    });
    Ok((addr, task.abort_handle()))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A socket here that never reads can't make the other side's bytes
    /// pile up without end: `data` waits, then gives up on the tunnel.
    #[tokio::test]
    async fn a_reader_that_never_reads_holds_up_the_data() {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let _client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (server, _) = l.accept().await.unwrap();
        let (mut t, _ev) = Tunnels::new();
        t.stall = Duration::from_millis(300);
        t.attach(1, server);
        let chunk = vec![7u8; CHUNK];
        let mut sent = 0usize;
        let mut closed = false;
        // Socket buffers take a few MB; far more than that must not be queued.
        while sent < 64 << 20 {
            if !t.data(1, chunk.clone()).await {
                closed = true;
                break;
            }
            sent += CHUNK;
        }
        assert!(closed, "{} MB queued for a socket nobody reads", sent >> 20);
        assert_eq!(t.count(), 0);
        // Data for a closed tunnel is dropped without waiting.
        assert!(t.data(1, chunk).await);
    }

    #[test]
    fn parse_forwards() {
        assert_eq!(Forward::parse("3389"), Some(Forward { local_port: 3389, host: "localhost".into(), port: 3389 }));
        assert_eq!(Forward::parse("8080:80"), Some(Forward { local_port: 8080, host: "localhost".into(), port: 80 }));
        assert_eq!(Forward::parse("2222:192.168.1.9:22").unwrap().to_string(), "2222:192.168.1.9:22");
        assert_eq!(Forward::parse("0:80"), None);
        assert_eq!(Forward::parse("a:b:c:d"), None);
        assert_eq!(Forward::parse("1::22"), None);
    }
}
