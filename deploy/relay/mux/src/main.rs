//! HTTP/1.1 WebSocket router for the private relay and the RustDesk WS listeners.
use std::{
    env,
    io::{self, Read, Write},
    net::{Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs},
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, Mutex, RwLock,
    },
    thread,
    time::{Duration, Instant},
};
const HEADER_LIMIT: usize = 8192;
const CHUNK: usize = 8192;
const HANDSHAKE: Duration = Duration::from_secs(5);
const IDLE: Duration = Duration::from_secs(300);
const STACK: usize = 192 * 1024;
fn invalid(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}
#[derive(Clone, Copy, Debug, PartialEq)]
enum Route {
    EasyTier,
    Id,
    Relay,
}
fn classify(headers: &[u8]) -> io::Result<Route> {
    let text = std::str::from_utf8(headers).map_err(|_| invalid("invalid HTTP header"))?;
    let mut lines = text.split("\r\n");
    let mut request = lines.next().unwrap_or("").split(' ');
    let (Some("GET"), Some(target), Some("HTTP/1.1"), None) = (
        request.next(),
        request.next(),
        request.next(),
        request.next(),
    ) else {
        return Err(invalid("expected WebSocket GET"));
    };
    let (mut upgrade, mut connection) = (false, false);
    for line in lines.filter(|l| !l.is_empty()) {
        let (name, value) = line
            .split_once(':')
            .ok_or_else(|| invalid("invalid header"))?;
        if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(invalid("invalid header name"));
        }
        if name.eq_ignore_ascii_case("transfer-encoding")
            || (name.eq_ignore_ascii_case("content-length") && value.trim() != "0")
        {
            return Err(invalid("unexpected WebSocket request body"));
        }
        if name.eq_ignore_ascii_case("upgrade") {
            upgrade |= value.trim().eq_ignore_ascii_case("websocket");
        }
        if name.eq_ignore_ascii_case("connection") {
            connection |= value
                .split(',')
                .any(|v| v.trim().eq_ignore_ascii_case("upgrade"));
        }
    }
    if !upgrade || !connection {
        return Err(invalid("expected WebSocket upgrade"));
    }
    match target.split('?').next() {
        Some("/" | "/easytier") => Ok(Route::EasyTier),
        Some("/ws/id") => Ok(Route::Id),
        Some("/ws/relay") => Ok(Route::Relay),
        _ => Err(invalid("unknown WebSocket path")),
    }
}
fn preface(stream: &mut TcpStream) -> io::Result<(Route, Vec<u8>)> {
    let until = Instant::now() + HANDSHAKE;
    let mut bytes = Vec::with_capacity(HEADER_LIMIT);
    let mut buf = [0; 1024];
    loop {
        let left = HEADER_LIMIT - bytes.len();
        if left == 0 {
            return Err(invalid("header too large"));
        }
        let remaining = until
            .checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::TimedOut)?;
        stream.set_read_timeout(Some(remaining))?;
        let limit = left.min(buf.len());
        let n = stream.read(&mut buf[..limit])?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        let prev = bytes.len();
        bytes.extend_from_slice(&buf[..n]);
        if !b"GET ".starts_with(&bytes[..4.min(bytes.len())]) {
            return Err(invalid("unknown transport"));
        }
        let start = prev.saturating_sub(3);
        if let Some(i) = bytes[start..].windows(4).position(|w| w == b"\r\n\r\n") {
            let end = start + i;
            let route = classify(&bytes[..end])?;
            let mut forwarded = Vec::with_capacity(bytes.len() + 96);
            let headers =
                std::str::from_utf8(&bytes[..end]).map_err(|_| invalid("invalid header"))?;
            for line in headers.split("\r\n") {
                let name = line.split_once(':').map(|(name, _)| name).unwrap_or("");
                if ["Forwarded", "X-Forwarded-For", "X-Real-IP"]
                    .iter()
                    .any(|h| name.eq_ignore_ascii_case(h))
                {
                    continue;
                }
                forwarded.extend_from_slice(line.as_bytes());
                forwarded.extend_from_slice(b"\r\n");
            }
            let ip = stream.peer_addr()?.ip();
            write!(
                forwarded,
                "X-Real-IP: {ip}\r\nX-Forwarded-For: {ip}\r\n\r\n"
            )?;
            forwarded.extend_from_slice(&bytes[end + 4..]);
            return Ok((route, forwarded));
        }
    }
}

// Refresh the three fixed Docker DNS names outside the session threads. A resolver
// stall cannot extend a client's connect deadline or accumulate resolver threads.
#[derive(Default)]
struct Targets {
    addrs: RwLock<[Vec<SocketAddr>; 3]>,
}
impl Targets {
    fn from_env() -> Arc<Self> {
        let names = [
            env::var("EASYTIER_BACKEND").unwrap_or_else(|_| "easytier:11011".into()),
            env::var("RUSTDESK_ID_BACKEND").unwrap_or_default(),
            env::var("RUSTDESK_RELAY_BACKEND").unwrap_or_default(),
        ];
        let targets = Arc::new(Self::default());
        let copy = targets.clone();
        thread::spawn(move || loop {
            for (i, name) in names.iter().enumerate() {
                if name.is_empty() {
                    continue;
                }
                let ips = name
                    .to_socket_addrs()
                    .map(|it| it.take(8).collect())
                    .unwrap_or_default();
                copy.addrs.write().unwrap()[i] = ips;
            }
            thread::sleep(Duration::from_secs(5));
        });
        targets
    }
    fn connect(&self, route: Route) -> io::Result<TcpStream> {
        let list = self.addrs.read().unwrap()[route as usize].clone();
        let until = Instant::now() + HANDSHAKE;
        for addr in list {
            let left = until
                .checked_duration_since(Instant::now())
                .ok_or(io::ErrorKind::TimedOut)?;
            if let Ok(s) = TcpStream::connect_timeout(&addr, left) {
                return Ok(s);
            }
        }
        Err(io::ErrorKind::ConnectionRefused.into())
    }
}
fn pump(mut from: TcpStream, mut to: TcpStream, active: &Mutex<Instant>) -> io::Result<()> {
    let mut buf = [0; CHUNK];
    loop {
        match from.read(&mut buf) {
            Ok(0) => return to.shutdown(Shutdown::Write),
            Ok(n) => {
                to.write_all(&buf[..n])?;
                *active.lock().unwrap() = Instant::now();
            }
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                if active.lock().unwrap().elapsed() >= IDLE {
                    return Err(io::ErrorKind::TimedOut.into());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
fn serve(mut client: TcpStream, targets: &Targets) -> io::Result<()> {
    let (route, bytes) = preface(&mut client)?;
    let mut upstream = targets.connect(route)?;
    for s in [&client, &upstream] {
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        s.set_write_timeout(Some(Duration::from_secs(10)))?;
        s.set_nodelay(true)?;
    }
    upstream.write_all(&bytes)?;
    let active = Mutex::new(Instant::now());
    let copy = |from: &TcpStream, to: &TcpStream| -> io::Result<()> {
        let result = pump(from.try_clone()?, to.try_clone()?, &active);
        if result.is_err() {
            let _ = from.shutdown(Shutdown::Both);
            let _ = to.shutdown(Shutdown::Both);
        }
        result
    };
    thread::scope(|scope| {
        let reverse = thread::Builder::new()
            .stack_size(STACK)
            .spawn_scoped(scope, || copy(&upstream, &client))?;
        let forward = copy(&client, &upstream);
        reverse
            .join()
            .map_err(|_| io::Error::other("stream worker panicked"))??;
        forward
    })
}
struct Slot(Arc<AtomicUsize>);
impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}
fn main() -> io::Result<()> {
    let cap = env::var("MUX_MAX_CONNECTIONS")
        .unwrap_or_else(|_| "64".into())
        .parse::<usize>()
        .map_err(|_| invalid("invalid connection limit"))?;
    if !(1..=128).contains(&cap) {
        return Err(invalid("limit must be 1..128"));
    }
    let listener =
        TcpListener::bind(env::var("MUX_LISTEN").unwrap_or_else(|_| "0.0.0.0:8443".into()))?;
    let targets = Targets::from_env();
    let active = Arc::new(AtomicUsize::new(0));
    for incoming in listener.incoming() {
        let client = match incoming {
            Ok(c) => c,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if active.load(Ordering::Relaxed) >= cap {
            continue;
        }
        active.fetch_add(1, Ordering::Relaxed);
        let slot = Slot(active.clone());
        let targets = targets.clone();
        thread::Builder::new().stack_size(STACK).spawn(move || {
            let _slot = slot;
            let _ = serve(client, &targets);
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(path: &str) -> Vec<u8> {
        format!("GET {path} HTTP/1.1\r\nHost: relay.example.com\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n\r\n").into_bytes()
    }
    #[test]
    fn routes_only_known_websocket_upgrades() {
        for (path, route) in [
            ("/", Route::EasyTier),
            ("/easytier", Route::EasyTier),
            ("/ws/id", Route::Id),
            ("/ws/relay?x=1", Route::Relay),
        ] {
            assert_eq!(classify(&request(path)).unwrap(), route);
        }
        assert!(classify(&request("/ws/id-other")).is_err());
        assert!(classify(b"GET / HTTP/1.1\r\n\r\n").is_err());
    }
    #[test]
    fn backends_receive_verified_source_and_fragmented_pipelined_bytes() {
        for (path, route) in [
            ("/easytier", Route::EasyTier),
            ("/ws/id", Route::Id),
            ("/ws/relay", Route::Relay),
        ] {
            let backend = TcpListener::bind("127.0.0.1:0").unwrap();
            let entry = TcpListener::bind("127.0.0.1:0").unwrap();
            let targets = Targets::default();
            targets.addrs.write().unwrap()[route as usize] = vec![backend.local_addr().unwrap()];
            let mut header = request(path);
            header.truncate(header.len() - 2);
            let mut bytes = header.clone();
            bytes.extend_from_slice(b"X-Real-IP: forged\r\nX-Forwarded-For: forged\r\nForwarded: forged\r\n\r\n\x81\x01\xff");
            let mut expected = header;
            expected.extend_from_slice(
                b"X-Real-IP: 127.0.0.1\r\nX-Forwarded-For: 127.0.0.1\r\n\r\n\x81\x01\xff",
            );
            thread::scope(|scope| {
                scope.spawn(|| serve(entry.accept().unwrap().0, &targets).unwrap());
                scope.spawn(|| {
                    let mut s = backend.accept().unwrap().0;
                    let mut received = Vec::new();
                    s.read_to_end(&mut received).unwrap();
                    assert_eq!(received, expected);
                    s.write_all(b"reply").unwrap();
                });
                let mut s = TcpStream::connect(entry.local_addr().unwrap()).unwrap();
                s.write_all(&bytes[..2]).unwrap();
                s.write_all(&bytes[2..]).unwrap();
                s.shutdown(Shutdown::Write).unwrap();
                let mut reply = Vec::new();
                s.read_to_end(&mut reply).unwrap();
                assert_eq!(reply, b"reply");
            });
        }
    }
    #[test]
    fn bounds_unterminated_header() {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut s = TcpStream::connect(l.local_addr().unwrap()).unwrap();
        s.write_all(b"GET ").unwrap();
        s.write_all(&vec![b'x'; HEADER_LIMIT]).unwrap();
        assert!(preface(&mut l.accept().unwrap().0).is_err());
    }
}
