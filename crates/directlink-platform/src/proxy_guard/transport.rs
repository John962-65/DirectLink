use super::{MihomoController, Tun};
use anyhow::{anyhow, ensure, Context, Result};
use directories::BaseDirs;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Bytes, client::conn::http1, header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use serde::Deserialize;
use std::{
    fs,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Path, PathBuf},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    runtime::Runtime,
};
use zeroize::Zeroizing;

#[derive(Clone, Hash, PartialEq, Eq)]
enum Address {
    Http(SocketAddr),
    Ipc(PathBuf),
}
pub(super) struct Endpoint {
    addr: Address,
    secret: Zeroizing<String>,
}
impl Endpoint {
    pub(super) fn kind(&self) -> &'static str {
        match self.addr {
            Address::Http(_) => "HTTP",
            #[cfg(unix)]
            Address::Ipc(_) => "Unix Socket",
            #[cfg(windows)]
            Address::Ipc(_) => "Named Pipe",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "kebab-case")]
struct Config {
    external_controller: String,
    #[cfg(unix)]
    external_controller_unix: String,
    #[cfg(any(windows, test))]
    external_controller_pipe: String,
    secret: Zeroizing<String>,
}

fn local_http(s: &str) -> Option<Address> {
    let s = s.strip_prefix("http://").unwrap_or(s).trim_end_matches('/');
    let addr: SocketAddr =
        if let Some(port) = s.strip_prefix("localhost:").or_else(|| s.strip_prefix(':')) {
            (Ipv4Addr::LOCALHOST, port.parse().ok()?).into()
        } else {
            s.parse().ok()?
        };
    let ip = match addr.ip() {
        IpAddr::V4(a) if a.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
        IpAddr::V6(a) if a.is_unspecified() => std::net::Ipv6Addr::LOCALHOST.into(),
        a if a.is_loopback() => a,
        _ => return None,
    };
    (addr.port() != 0).then_some(Address::Http(SocketAddr::new(ip, addr.port())))
}

fn read_config(path: &Path) -> Option<Config> {
    if !fs::metadata(path).ok()?.is_file() {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    const LIMIT: usize = 8 * 1024 * 1024;
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(LIMIT as u64 + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() > LIMIT {
        return None;
    }
    // Parser diagnostics may quote the input, including the secret.
    serde_yaml_ng::from_slice(&bytes).ok()
}

#[cfg(unix)]
fn local_socket(path: &Path) -> Option<Address> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let m = fs::symlink_metadata(path).ok()?;
    (path.is_absolute()
        && m.file_type().is_socket()
        && (m.uid() == 0 || m.uid() == unsafe { libc::geteuid() }))
    .then(|| Address::Ipc(path.to_owned()))
}
#[cfg(any(windows, test))]
fn local_pipe(path: &Path) -> Option<Address> {
    let s = path.to_str()?.strip_prefix(r"\\.\pipe\")?;
    (!s.is_empty() && !s.contains(['\\', '/'])).then(|| Address::Ipc(path.to_owned()))
}
#[cfg(windows)]
fn verge_pipes() -> Vec<Address> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Storage::FileSystem::{FindClose, FindFirstFileW, FindNextFileW, WIN32_FIND_DATAW},
    };
    let pattern: Vec<u16> = r"\\.\pipe\*".encode_utf16().chain([0]).collect();
    // FindFirstFileW initializes the record on success. cFileName is bounded by the record.
    let mut data: WIN32_FIND_DATAW = unsafe { std::mem::zeroed() };
    let handle = unsafe { FindFirstFileW(pattern.as_ptr(), &mut data) };
    if handle == INVALID_HANDLE_VALUE {
        return vec![];
    }
    let mut result = Vec::new();
    loop {
        let end = data
            .cFileName
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(data.cFileName.len());
        let name = std::ffi::OsString::from_wide(&data.cFileName[..end]);
        if name.to_string_lossy().starts_with("verge-mihomo-") {
            if let Some(addr) = local_pipe(&Path::new(r"\\.\pipe\").join(name)) {
                result.push(addr);
            }
        }
        if unsafe { FindNextFileW(handle, &mut data) } == 0 {
            break;
        }
    }
    unsafe { FindClose(handle) };
    result
}
fn add(endpoints: &mut Vec<Endpoint>, addr: Option<Address>, secret: &str) {
    if let Some(addr) = addr {
        if !endpoints
            .iter()
            .any(|e| e.addr == addr && e.secret.as_str() == secret)
        {
            endpoints.push(Endpoint {
                addr,
                secret: Zeroizing::new(secret.to_owned()),
            });
        }
    }
}

fn configured(
    roots: &[PathBuf],
    pipes: Vec<Address>,
    ipc: impl Fn(&Config) -> Option<Address>,
) -> Vec<Endpoint> {
    let mut endpoints = Vec::new();
    let mut verge_secrets = Vec::new();
    for root in roots {
        for (folder, verge) in [
            ("io.github.clash-verge-rev.clash-verge-rev", true),
            ("clash-verge", true),
            ("mihomo", false),
            ("clash", false),
        ] {
            for file in ["clash-verge.yaml", "config.yaml", "config.yml"] {
                let Some(cfg) = read_config(&root.join(folder).join(file)) else {
                    continue;
                };
                add(&mut endpoints, ipc(&cfg), &cfg.secret);
                add(
                    &mut endpoints,
                    local_http(&cfg.external_controller),
                    &cfg.secret,
                );
                if verge
                    && !pipes.is_empty()
                    && !cfg.secret.is_empty()
                    && !verge_secrets.contains(&cfg.secret)
                {
                    verge_secrets.push(cfg.secret);
                }
            }
        }
    }
    for pipe in pipes {
        add(&mut endpoints, Some(pipe.clone()), "");
        for secret in &verge_secrets {
            add(&mut endpoints, Some(pipe.clone()), secret);
        }
    }
    endpoints
}

pub(super) fn discover() -> Vec<Endpoint> {
    let base = BaseDirs::new();
    let mut roots = Vec::new();
    if let Some(base) = &base {
        for path in [
            base.config_dir().to_owned(),
            base.data_dir().to_owned(),
            base.home_dir().join(".config"),
        ] {
            if !roots.contains(&path) {
                roots.push(path);
            }
        }
    }
    #[cfg(windows)]
    let mut endpoints = configured(&roots, verge_pipes(), |cfg| {
        local_pipe(Path::new(&cfg.external_controller_pipe))
    });
    #[cfg(unix)]
    let mut endpoints = configured(&roots, vec![], |cfg| {
        local_socket(Path::new(&cfg.external_controller_unix))
    });
    #[cfg(unix)]
    {
        if let Some(base) = &base {
            if let Some(dir) = base.runtime_dir() {
                for name in ["mihomo.sock", "verge-mihomo.sock", "clash-verge-rev.sock"] {
                    add(&mut endpoints, local_socket(&dir.join(name)), "");
                }
            }
        }
        for path in [
            "/tmp/verge/verge-mihomo.sock",
            "/tmp/verge-mihomo.sock",
            "/tmp/mihomo.sock",
            "/tmp/clash.sock",
            "/var/run/mihomo.sock",
            "/var/run/clash-verge-rev.sock",
        ] {
            add(&mut endpoints, local_socket(Path::new(path)), "");
        }
        if let Ok(entries) = fs::read_dir("/tmp/verge") {
            for f in entries.flatten().take(128) {
                if f.file_name().to_string_lossy().starts_with("verge-mihomo") {
                    add(&mut endpoints, local_socket(&f.path()), "");
                }
            }
        }
    }
    for port in [9090, 9097] {
        add(
            &mut endpoints,
            Some(Address::Http((Ipv4Addr::LOCALHOST, port).into())),
            "",
        );
    }
    endpoints
}
macro_rules! error_kind {
    ($name:ident, $message:literal) => {
        #[derive(Debug)]
        pub(super) struct $name;
        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str($message)
            }
        }
        impl std::error::Error for $name {}
    };
}
error_kind!(Rejected, "controller authentication failed");
error_kind!(Incompatible, "unsupported controller response");
error_kind!(Connected, "controller did not confirm update");

pub(super) struct Client<'a> {
    pub endpoint: Endpoint,
    pub runtime: &'a Runtime,
}
impl Client<'_> {
    pub(super) fn get(&self, path: &'static str) -> Result<Bytes> {
        self.request(Method::GET, path, vec![])
    }
    fn request(&self, method: Method, path: &'static str, body: Vec<u8>) -> Result<Bytes> {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(header::HOST, "localhost")
            .header(header::CONTENT_TYPE, "application/json");
        if !self.endpoint.secret.is_empty() {
            let text = Zeroizing::new(format!("Bearer {}", self.endpoint.secret.as_str()));
            let mut value = header::HeaderValue::from_str(&text).map_err(|_| Rejected)?;
            value.set_sensitive(true);
            req = req.header(header::AUTHORIZATION, value);
        }
        let req = req.body(Full::new(Bytes::from(body)))?;
        self.runtime.block_on(async {
            tokio::time::timeout(Duration::from_secs(2), async {
                match &self.endpoint.addr {
                    Address::Http(addr) => exchange(TcpStream::connect(addr).await?, req).await,
                    #[cfg(unix)]
                    Address::Ipc(path) => {
                        let stream = tokio::net::UnixStream::connect(path).await?;
                        let mut req = req;
                        // Check the connected socket before sending a configured bearer.
                        if !self.endpoint.secret.is_empty()
                            && !stream.peer_cred().is_ok_and(|c| {
                                c.uid() == 0 || c.uid() == unsafe { libc::geteuid() }
                            })
                        {
                            req.headers_mut().remove(header::AUTHORIZATION);
                        }
                        exchange(stream, req).await
                    }
                    #[cfg(windows)]
                    Address::Ipc(path) => {
                        let pipe = loop {
                            match tokio::net::windows::named_pipe::ClientOptions::new().open(path) {
                                Ok(pipe) => break pipe,
                                Err(e) if e.raw_os_error() == Some(231) => {
                                    tokio::time::sleep(Duration::from_millis(20)).await
                                }
                                Err(e) => return Err(e.into()),
                            }
                        };
                        use std::os::windows::io::AsRawHandle;
                        let mut req = req;
                        if !self.endpoint.secret.is_empty()
                            && !crate::windows::trusted_pipe_server(pipe.as_raw_handle())
                                .unwrap_or(false)
                        {
                            req.headers_mut().remove(header::AUTHORIZATION);
                        }
                        exchange(pipe, req).await
                    }
                }
            })
            .await
            .context("controller timeout")?
        })
    }
}
async fn exchange<S: AsyncRead + AsyncWrite + Unpin + Send + 'static>(
    stream: S,
    request: Request<Full<Bytes>>,
) -> Result<Bytes> {
    let (mut sender, conn) = http1::handshake(TokioIo::new(stream)).await?;
    let driver = tokio::spawn(conn);
    // Abort on timeout as well as on successful completion.
    struct Driver(tokio::task::JoinHandle<Result<(), hyper::Error>>);
    impl Drop for Driver {
        fn drop(&mut self) {
            self.0.abort();
        }
    }
    let _driver = Driver(driver);
    let resp = sender.send_request(request).await?;
    if matches!(
        resp.status(),
        StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
    ) {
        return Err(Rejected.into());
    }
    ensure!(resp.status().is_success(), Connected);
    Ok(Limited::new(resp.into_body(), 1024 * 1024)
        .collect()
        .await
        .map_err(|_| anyhow!(Incompatible))?
        .to_bytes())
}
impl MihomoController for Client<'_> {
    fn read(&self) -> Result<Tun> {
        #[derive(Deserialize)]
        struct View {
            tun: Tun,
        }
        serde_json::from_slice::<View>(&self.get("/configs")?)
            .map(|v| v.tun)
            .map_err(|_| Incompatible.into())
    }
    fn patch(&self, enable: bool, list: &[String]) -> Result<()> {
        let body = serde_json::json!({"tun":{"enable":enable,"route-exclude-address":list}});
        self.request(Method::PATCH, "/configs", serde_json::to_vec(&body)?)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    fn serve<S: Read + Write>(s: S, step: usize, auth: &str) {
        let mut reader = BufReader::new(s);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        assert!(line.starts_with(if step == 2 {
            "PATCH /configs "
        } else {
            "GET /configs "
        }));
        let mut length = 0;
        let mut authorized = false;
        loop {
            line.clear();
            assert!(reader.read_line(&mut line).unwrap() > 0);
            if line == "\r\n" {
                break;
            }
            if let Some(n) = line.to_ascii_lowercase().strip_prefix("content-length: ") {
                length = n.trim().parse().unwrap();
            }
            authorized |= line.trim_end() == format!("authorization: Bearer {auth}");
        }
        assert!(authorized);
        let mut body = vec![0; length];
        reader.read_exact(&mut body).unwrap();
        let data = if step == 2 {
            let v: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(
                v,
                serde_json::json!({"tun":{"enable":true,"route-exclude-address":["192.0.2.0/24","10.144.0.0/16"]}})
            );
            "{}"
        } else if step == 3 {
            r#"{"tun":{"enable":true,"route-exclude-address":["192.0.2.0/24","10.144.0.0/16"]}}"#
        } else {
            r#"{"tun":{"enable":true,"route-exclude-address":["192.0.2.0/24"]}}"#
        };
        write!(
            reader.get_mut(),
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            data.len(),
            data
        )
        .unwrap();
    }
    fn exercise(addr: Address, auth: String) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let c = Client {
            endpoint: Endpoint {
                addr,
                secret: Zeroizing::new(auth),
            },
            runtime: &runtime,
        };
        super::super::reconcile(&c, &["10.144.0.0/16".parse().unwrap()]).unwrap();
    }
    #[test]
    fn service_pipe_uses_only_distinct_verge_credentials_even_if_name_differs() {
        let root = tempfile::tempdir().unwrap();
        let configured_name = r"\\.\pipe\verge-mihomo-config";
        let service = local_pipe(Path::new(r"\\.\pipe\verge-mihomo-production-test")).unwrap();
        let secrets: Vec<_> = (0..3).map(|_| uuid::Uuid::new_v4().to_string()).collect();
        for (folder, file, key) in [
            ("clash-verge", "config.yaml", 0),
            ("clash-verge", "config.yml", 0),
            (
                "io.github.clash-verge-rev.clash-verge-rev",
                "config.yaml",
                1,
            ),
            ("mihomo", "config.yaml", 2),
        ] {
            let dir = root.path().join(folder);
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join(file),
                format!(
                    "external-controller-pipe: '{configured_name}'\nsecret: '{}'\n",
                    secrets[key]
                ),
            )
            .unwrap();
        }
        let candidates = configured(
            &[root.path().to_owned()],
            vec![service.clone(), service.clone()],
            |cfg| local_pipe(Path::new(&cfg.external_controller_pipe)),
        );
        let values: Vec<_> = candidates
            .iter()
            .filter(|e| e.addr == service)
            .map(|e| e.secret.as_str())
            .collect();
        assert_eq!(values.len(), 3);
        assert!(
            values.contains(&"")
                && values.contains(&secrets[0].as_str())
                && values.contains(&secrets[1].as_str())
        );
        let explicit = local_pipe(Path::new(configured_name)).unwrap();
        assert_eq!(candidates.iter().filter(|e| e.addr == explicit).count(), 3);
    }
    #[test]
    fn authenticated_chunked_http() {
        let l = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let addr = l.local_addr().unwrap();
        let auth = uuid::Uuid::new_v4().to_string();
        std::thread::scope(|s| {
            s.spawn(|| {
                for n in 0..4 {
                    serve(l.accept().unwrap().0, n, &auth);
                }
            });
            exercise(Address::Http(addr), auth.clone());
        });
        assert!(local_http("198.51.100.10:9090").is_none());
    }
    #[cfg(unix)]
    #[test]
    fn local_ipc_stream() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("test.sock");
        let l = std::os::unix::net::UnixListener::bind(&path).unwrap();
        let auth = uuid::Uuid::new_v4().to_string();
        std::thread::scope(|s| {
            s.spawn(|| {
                for n in 0..4 {
                    serve(l.accept().unwrap().0, n, &auth);
                }
            });
            exercise(local_socket(&path).unwrap(), auth.clone());
        });
    }
    #[cfg(windows)]
    #[test]
    fn named_pipe_authenticated_incremental_patch() {
        use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader as AsyncReader};
        use tokio::net::windows::named_pipe::ServerOptions;
        let path = PathBuf::from(format!(r"\\.\pipe\verge-mihomo-{}", uuid::Uuid::new_v4()));
        let auth = uuid::Uuid::new_v4().to_string();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async {
                    let mut next = ServerOptions::new()
                        .first_pipe_instance(true)
                        .create(&path)
                        .unwrap();
                    tx.send(()).unwrap();
                    for step in 0..4 {
                        next.connect().await.unwrap();
                        let server = std::mem::replace(
                            &mut next,
                            ServerOptions::new().create(&path).unwrap(),
                        );
                        let mut io = AsyncReader::new(server);
                        let mut request = Vec::new();
                        let mut length = 0;
                        loop {
                            let mut line = String::new();
                            assert!(io.read_line(&mut line).await.unwrap() > 0);
                            request.extend(line.bytes());
                            if line == "\r\n" {
                                break;
                            }
                            if let Some(n) =
                                line.to_ascii_lowercase().strip_prefix("content-length: ")
                            {
                                length = n.trim().parse().unwrap();
                            }
                        }
                        let mut payload = vec![0; length];
                        io.read_exact(&mut payload).await.unwrap();
                        request.extend(payload);
                        let mut wire = MockPipe {
                            input: std::io::Cursor::new(request),
                            output: Vec::new(),
                        };
                        serve(&mut wire, step, &auth);
                        io.get_mut().write_all(&wire.output).await.unwrap();
                        io.get_mut().flush().await.unwrap();
                    }
                });
            });
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
            exercise(local_pipe(&path).unwrap(), auth.clone());
        });
    }
    struct MockPipe {
        input: std::io::Cursor<Vec<u8>>,
        output: Vec<u8>,
    }
    impl Read for MockPipe {
        fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
            self.input.read(b)
        }
    }
    impl Write for MockPipe {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.output.write(b)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn pipe_wire_mock_accepts_only_minimal_patch() {
        let auth = uuid::Uuid::new_v4().to_string();
        let payload=serde_json::to_vec(&serde_json::json!({"tun":{"enable":true,"route-exclude-address":["192.0.2.0/24","10.144.0.0/16"]}})).unwrap();
        let mut data = format!(
            "PATCH /configs HTTP/1.1\r\nauthorization: Bearer {auth}\r\ncontent-length: {}\r\n\r\n",
            payload.len()
        )
        .into_bytes();
        data.extend(payload);
        let mut pipe = MockPipe {
            input: std::io::Cursor::new(data),
            output: vec![],
        };
        serve(&mut pipe, 2, &auth);
        assert!(pipe.output.starts_with(b"HTTP/1.1 200"));
    }
}
