mod session;
mod blobs;
mod transport;
use anyhow::{anyhow, bail, Result};
use iroh::{Endpoint, EndpointId, EndpointAddr, SecretKey, endpoint::{presets, Connection}};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::HashMap, fs, io::{Read, Write}, os::unix::fs::{MetadataExt, OpenOptionsExt}, path::Path, sync::Arc, time::{Duration, SystemTime, UNIX_EPOCH}};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    sync::{Mutex, Semaphore},
    time::timeout,
};

const ALPN: &[u8] = b"blood-mcp/stdio-json/v1";
const PAIR_ALPN: &[u8] = b"blood-mcp/pair/v1";
const MAX: usize = 524288;
const MAX_RESPONSE: usize = 4 * 1024 * 1024;
const DEADLINE: Duration = Duration::from_secs(20);
const PER_PEER: usize = 2;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Request { token: String, protocol: String, message: Value }
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply { status: u16, message: Option<Value> }

#[derive(Clone, Deserialize)]
struct PeerBind { id: String, client_id: String, label: String }
#[derive(Deserialize)]
struct PeerFile { peers: Vec<PeerBind> }

fn private_read(path: &str) -> Result<Vec<u8>> {
    let mut f = fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let m = f.metadata()?;
    if !m.is_file() || m.nlink() != 1 || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 || m.len() > 8192 {
        bail!("private regular file required");
    }
    let mut raw = Vec::new();
    (&mut f).take(8193).read_to_end(&mut raw)?;
    if raw.len() > 8192 { bail!("private file exceeds limit") }
    Ok(raw)
}
fn key(path: &str) -> Result<SecretKey> {
    let raw = private_read(path)?;
    let decoded = hex::decode(std::str::from_utf8(&raw)?.trim())?;
    let bytes: [u8; 32] = decoded.try_into().map_err(|_| anyhow!("invalid key length"))?;
    Ok(SecretKey::from_bytes(&bytes))
}
fn keygen(path: &str) -> Result<()> {
    let key = SecretKey::generate();
    let mut out = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    out.write_all(hex::encode(key.to_bytes()).as_bytes())?;
    out.sync_all()?;
    println!("{}", key.public());
    Ok(())
}
fn valid_host(host: &str) -> bool {
    !host.is_empty() && host.len() <= 253 && host.contains('.') && host.bytes().all(|x| x.is_ascii_alphanumeric() || x == b'-' || x == b'.')
}
fn valid_token(t: &str) -> bool {
    !t.is_empty() && t.len() <= 8192 && t.bytes().all(|x| x.is_ascii_alphanumeric() || b"-_.".contains(&x))
}
fn valid_protocol(p: &str) -> bool {
    ["2026-07-28", "2025-06-18", "2025-03-26", "2025-11-25", "2024-11-05"].contains(&p)
}
fn valid_message(m: &Value) -> bool {
    let Some(o) = m.as_object() else { return false };
    if o.get("jsonrpc").and_then(Value::as_str) != Some("2.0") { return false }
    if !o.keys().all(|k| ["jsonrpc", "id", "method", "params"].contains(&k.as_str())) { return false }
    let method = o.get("method").and_then(Value::as_str).unwrap_or("");
    [
        "initialize", "notifications/initialized", "ping", "tools/list", "tools/call",
        "notifications/cancelled", "server/discover", "resources/list", "resources/read",
        "resources/templates/list",
    ].contains(&method)
}
fn refused(code: u16) -> Reply { Reply { status: code, message: None } }
fn is_mutating_call(message: &Value) -> bool {
    match message.get("method").and_then(Value::as_str) {
        Some("initialize" | "ping" | "tools/list" | "resources/list" | "resources/read" | "server/discover") => false,
        Some("tools/call") => !matches!(message.pointer("/params/name").and_then(Value::as_str),
            Some("workspace_list" | "workspace_read" | "workspace_history" | "workspace_search" |
                "workspace_diff" | "workspace_preview" | "workspace_symbols" | "workspace_callers" |
                "workspace_diagnostics" | "agent_status" | "agent_guidance_status")),
        _ => true,
    }
}
fn sha256_hex(data: &[u8]) -> String { hex::encode(Sha256::digest(data)) }
fn urlencoding(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) { out.push(b as char); }
        else { out.push_str(&format!("%{b:02X}")); }
    }
    out
}

fn load_peers(path: &str) -> Result<Vec<PeerBind>> {
    let raw = private_read(path)?;
    let file: PeerFile = serde_json::from_slice(&raw)?;
    if file.peers.len() > 32 { bail!("too many peers") }
    let _ = Path::new(path);
    Ok(file.peers)
}

async fn forward_unix(sock: &str, host: &str, peer: &str, req: Request) -> Reply {
    if !valid_token(&req.token) || !valid_message(&req.message) || !valid_protocol(&req.protocol) {
        return refused(400);
    }
    let body = match serde_json::to_vec(&req.message) { Ok(b) => b, Err(_) => return refused(400) };
    let mut stream = match timeout(DEADLINE, UnixStream::connect(sock)).await {
        Ok(Ok(s)) => s,
        _ => return refused(502),
    };
    let head = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nMCP-Protocol-Version: {}\r\nX-Blood-Iroh-Peer: {peer}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        req.token, req.protocol, body.len()
    );
    if stream.write_all(head.as_bytes()).await.is_err() || stream.write_all(&body).await.is_err() {
        return refused(502);
    }
    let mut raw = Vec::new();
    if timeout(DEADLINE, stream.read_to_end(&mut raw)).await.ok().and_then(|r| r.ok()).is_none() {
        return refused(504);
    }
    let text = String::from_utf8_lossy(&raw);
    let Some(split) = text.find("\r\n\r\n") else { return refused(502) };
    let status = text.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(502);
    if status != 200 { return refused(status) }
    match serde_json::from_str::<Value>(&text[split + 4..]) {
        Ok(message) => Reply { status, message: Some(message) },
        Err(_) => refused(502),
    }
}

struct Live {
    server_id: String,
    peers: Mutex<Vec<PeerBind>>,
    counts: Mutex<HashMap<String, usize>>,
    conns: Mutex<Vec<(String, Connection)>>,
}

async fn handle(conn: Connection, state: Arc<Live>, host: Arc<String>, sock: Arc<String>, path: Arc<String>) -> Result<()> {
    if conn.alpn() != ALPN { conn.close(1u32.into(), b"denied"); return Ok(()) }
    let peer = conn.remote_id().to_string();
    if let Ok(peers) = load_peers(&path) { *state.peers.lock().await = peers; }
    {
        let peers = state.peers.lock().await;
        if !peers.iter().any(|p| p.id == peer) {
            conn.close(1u32.into(), b"denied");
            return Ok(());
        }
    }
    {
        let mut counts = state.counts.lock().await;
        let n = counts.entry(peer.clone()).or_insert(0);
        if *n >= PER_PEER { conn.close(1u32.into(), b"peer limit"); return Ok(()) }
        *n += 1;
    }
    state.conns.lock().await.push((peer.clone(), conn.clone()));
    for _ in 0..256 {
        // Reload bindings so revocation takes effect on the next request.
        if let Ok(peers) = load_peers(&path) { *state.peers.lock().await = peers; }
        if !state.peers.lock().await.iter().any(|p| p.id == peer) {
            conn.close(1u32.into(), b"revoked");
            break;
        }
        let pair = timeout(DEADLINE, conn.accept_bi()).await;
        let Ok(Ok((mut send, mut recv))) = pair else { break };
        if recv.is_0rtt() { conn.close(1u32.into(), b"denied"); break }
        let parsed = timeout(DEADLINE, recv.read_to_end(MAX)).await;
        if let Ok(Ok(bytes)) = &parsed {
            if let Some(raw) = bytes.strip_prefix(blobs::PREFIX) {
                let request = blobs::serve(raw, &path, &sock, &host, &peer, &state.server_id);
                let out = timeout(DEADLINE, request).await.ok().and_then(Result::ok).unwrap_or_default();
                if !matches!(timeout(DEADLINE, send.write_all(&out)).await, Ok(Ok(())))
                    || send.finish().is_err() { break }
                continue;
            }
        }
        let reply = match parsed {
            Ok(Ok(bytes)) => match serde_json::from_slice::<Request>(&bytes) {
                Ok(req) => timeout(DEADLINE, forward_unix(&sock, &host, &peer, req)).await.unwrap_or_else(|_| refused(504)),
                Err(_) => refused(400),
            },
            _ => refused(400),
        };
        let out = serde_json::to_vec(&reply)?;
        if out.len() > MAX_RESPONSE { break }
        if !matches!(timeout(DEADLINE, send.write_all(&out)).await, Ok(Ok(()))) || send.finish().is_err() { break }
    }
    {
        let mut counts = state.counts.lock().await;
        if let Some(n) = counts.get_mut(&peer) { *n = n.saturating_sub(1); }
    }
    state.conns.lock().await.retain(|(_, c)| c.stable_id() != conn.stable_id());
    conn.close(0u32.into(), b"closed");
    Ok(())
}

async fn endpoint(k: SecretKey, server: bool, local: bool, pair: bool) -> Result<Endpoint> {
    let mut b = if local { Endpoint::builder(presets::Minimal) } else { Endpoint::builder(presets::N0) };
    b = b.secret_key(k).max_tls_tickets(0).keylog(false);
    // bind_addr replaces defaults only for its own address family.
    if local { b = b.clear_ip_transports().bind_addr("127.0.0.1:0")?; }
    if server {
        let alpns = if pair { vec![ALPN.to_vec(), PAIR_ALPN.to_vec()] } else { vec![ALPN.to_vec()] };
        b = b.alpns(alpns);
    }
    Ok(b.bind().await?)
}

async fn server(args: &[String]) -> Result<()> {
    if args.len() != 5 { bail!("serve KEY PEERS_JSON HOST local|relay UNIX_SOCKET") }
    if !valid_host(&args[2]) { bail!("invalid host") }
    let local = match args[3].as_str() { "local" => true, "relay" => false, _ => bail!("invalid mode") };
    let peers = load_peers(&args[1])?;
    let ep = endpoint(key(&args[0])?, true, local, true).await?;
    let state = Arc::new(Live {
        server_id: ep.id().to_string(),
        peers: Mutex::new(peers),
        counts: Mutex::new(HashMap::new()),
        conns: Mutex::new(Vec::new()),
    });
    let host = Arc::new(args[2].clone());
    let sock = Arc::new(args[4].clone());
    let path = Arc::new(args[1].clone());
    if !local { timeout(DEADLINE, ep.online()).await?; }
    let public_addr = if local {
        let port = ep.bound_sockets().iter().find(|x| x.is_ipv4()).ok_or_else(|| anyhow!("no IPv4 socket"))?.port();
        EndpointAddr::new(ep.id()).with_ip_addr(std::net::SocketAddr::from(([127, 0, 0, 1], port)))
    } else { ep.addr() };
    println!("{}", serde_json::to_string(&public_addr)?);
    std::io::stdout().flush()?;
    let handshakes = Arc::new(Semaphore::new(8));
    let watch = state.clone();
    let watch_path = path.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(400)).await;
            if let Ok(peers) = load_peers(&watch_path) {
                *watch.peers.lock().await = peers.clone();
                let mut conns = watch.conns.lock().await;
                conns.retain(|(id, conn)| {
                    if peers.iter().any(|p| p.id == *id) { true } else { conn.close(1u32.into(), b"revoked"); false }
                });
            }
        }
    });
    while let Some(incoming) = ep.accept().await {
        let Ok(permit) = handshakes.clone().try_acquire_owned() else { incoming.refuse(); continue };
        let (st, h, s, p) = (state.clone(), host.clone(), sock.clone(), path.clone());
        tokio::spawn(async move {
            let _permit = permit;
            if let Ok(Ok(conn)) = timeout(DEADLINE, async { incoming.accept()?.await }).await {
                if conn.alpn() == PAIR_ALPN {
                    let _ = handle_pair(conn, p).await;
                } else {
                    let _ = handle(conn, st, h, s, p).await;
                }
            }
        });
    }
    Ok(())
}

async fn handle_pair(conn: Connection, path: Arc<String>) -> Result<()> {
    let pair = timeout(DEADLINE, conn.accept_bi()).await;
    let Ok(Ok((mut send, mut recv))) = pair else { conn.close(1u32.into(), b"denied"); return Ok(()) };
    if recv.is_0rtt() { conn.close(1u32.into(), b"denied"); return Ok(()) }
    let bytes = timeout(DEADLINE, recv.read_to_end(4096)).await??;
    let ticket = String::from_utf8(bytes).unwrap_or_default();
    let dir = Path::new(path.as_str()).parent().unwrap_or(Path::new("."));
    let pending = dir.join("pair.pending");
    let raw = fs::read(&pending).unwrap_or_default();
    let text = String::from_utf8_lossy(&raw);
    let mut lines = text.lines();
    let hash = lines.next().unwrap_or("");
    let client = lines.next().unwrap_or("");
    let label = lines.next().unwrap_or("");
    let exp: u64 = lines.next().unwrap_or("0").parse().unwrap_or(0);
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    if hash != sha256_hex(ticket.trim().as_bytes()) || now > exp || client.is_empty() {
        send.write_all(b"denied").await?;
        send.finish()?;
        conn.close(1u32.into(), b"denied");
        return Ok(());
    }
    let _ = fs::remove_file(&pending);
    let peer = conn.remote_id().to_string();
    let mut peers = load_peers(&path).unwrap_or_default();
    peers.retain(|p| p.id != peer);
    peers.push(PeerBind { id: peer, client_id: client.to_string(), label: label.to_string() });
    let encoded = json!({"peers": peers.iter().map(|p| json!({"id": p.id, "client_id": p.client_id, "label": p.label})).collect::<Vec<_>>()});
    fs::write(path.as_str(), serde_json::to_vec(&encoded)?)?;
    let _ = fs::set_permissions(path.as_str(), std::os::unix::fs::PermissionsExt::from_mode(0o600));
    send.write_all(b"paired").await?;
    send.finish()?;
    // Let the client read the reply before the enrollment connection closes.
    let _ = timeout(DEADLINE, conn.closed()).await;
    Ok(())
}

fn mint_pair(state: &str, client: &str, label: &str) -> Result<()> {
    let mut raw = [0u8; 16];
    fs::File::open("/dev/urandom")?.read_exact(&mut raw)?;
    let ticket = hex::encode(raw);
    let exp = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() + 300;
    let pending = Path::new(state).join("pair.pending");
    fs::write(&pending, format!("{}\n{client}\n{label}\n{exp}\n", sha256_hex(ticket.as_bytes())))?;
    fs::set_permissions(&pending, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    println!("{ticket}");
    Ok(())
}

async fn dispatch(conn: &Connection, token: &str, protocol: &str, message: Value) -> Result<Reply> {
    transport::sample(conn);
    let (mut send, mut recv) = timeout(DEADLINE, conn.open_bi()).await??;
    let b = serde_json::to_vec(&Request { token: token.to_string(), protocol: protocol.to_string(), message })?;
    if b.len() > MAX { bail!("request too large") }
    timeout(DEADLINE, send.write_all(&b)).await??;
    send.finish()?;
    let response = timeout(DEADLINE, recv.read_to_end(MAX_RESPONSE)).await??;
    Ok(serde_json::from_slice::<Reply>(&response)?)
}

async fn connect_peer(ep: &Endpoint, addr: EndpointAddr, alpn: &[u8]) -> Result<Connection> {
    let conn = match timeout(DEADLINE, ep.connect(addr.clone(), alpn)).await {
        Ok(Ok(c)) => c,
        Ok(Err(_)) => bail!("dial failed"),
        Err(_) => bail!("dial deadline"),
    };
    if conn.remote_id() != addr.id || conn.alpn() != alpn { bail!("peer mismatch") }
    Ok(conn)
}

async fn stdio(args: &[String], signed: bool) -> Result<()> {
    if signed && args.len()!=7 { bail!("wake-stdio KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay STATE SIGNED_INTENT") }
    if !signed && args.len() != 5 { bail!("stdio KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay") }
    let addr: EndpointAddr = serde_json::from_slice(&private_read(&args[1])?)?;
    let expected: EndpointId = args[2].parse()?;
    if addr.id != expected { bail!("server public ID mismatch") }
    let local = match args[4].as_str() { "local" => true, "relay" => false, _ => bail!("invalid mode") };
    let client = key(&args[0])?;
    let wake = if signed { Some(session::authorize(args, client.public(), expected)?) } else { None };
    let ep = endpoint(client, false, local, false).await?;
    if !local { timeout(DEADLINE, ep.online()).await?; }
    let mut conn = match wake {
        Some(intent) => session::reconnect(intent, args, &ep, addr.clone()).await?,
        None => connect_peer(&ep, addr.clone(), ALPN).await?,
    };
    let mut reader = BufReader::new(tokio::io::stdin());
    let mut stdout = tokio::io::stdout();
    let mut protocol = "2025-06-18".to_string();
    loop {
        let mut raw = Vec::new();
        let n = (&mut reader).take((MAX + 1) as u64).read_until(b'\n', &mut raw).await?;
        if n == 0 { break }
        if n > MAX || !raw.ends_with(b"\n") { bail!("oversized or incomplete request") }
        let message: Value = serde_json::from_slice(&raw)?;
        let id = message.get("id").cloned();
        if message.get("method").and_then(Value::as_str) == Some("server/discover") {
            protocol = "2026-07-28".to_string();
        }
        if let Some(meta) = message.pointer("/params/_meta/io.modelcontextprotocol/protocolVersion").and_then(Value::as_str) {
            if valid_protocol(meta) { protocol = meta.to_string(); }
        }
        let token = std::str::from_utf8(&private_read(&args[3])?)?.trim().to_string();
        if !valid_token(&token) { bail!("invalid credential") }
        let initializing = message.get("method").and_then(Value::as_str) == Some("initialize");
        let mut out = dispatch(&conn, &token, &protocol, message.clone()).await;
        if out.is_err() {
            // Reconnect once for reads/handshake only. Never automatically replay writes.
            if !is_mutating_call(&message) {
                if let Ok(fresh) = connect_peer(&ep, addr.clone(), ALPN).await {
                    conn = fresh;
                    out = dispatch(&conn, &token, &protocol, message).await;
                }
            }
        }
        if initializing {
            if let Ok(Reply { status: 200, message: Some(m) }) = &out {
                if let Some(p) = m.pointer("/result/protocolVersion").and_then(Value::as_str) {
                    if !valid_protocol(p) { bail!("unsupported negotiated protocol") }
                    protocol = p.to_string();
                }
            }
        }
        if let Some(id) = id {
            let value = match out {
                Ok(Reply { status: 200, message: Some(m) }) if m.get("id") == Some(&id) => m,
                _ => json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"request refused or connection unavailable"}}),
            };
            stdout.write_all(&serde_json::to_vec(&value)?).await?;
            stdout.write_all(b"\n").await?;
            stdout.flush().await?;
        }
    }
    conn.close(0u32.into(), b"done");
    ep.close().await;
    Ok(())
}

async fn enroll(args: &[String]) -> Result<()> {
    if args.len() != 5 { bail!("enroll KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TICKET_FILE local|relay") }
    let addr: EndpointAddr = serde_json::from_slice(&private_read(&args[1])?)?;
    let expected: EndpointId = args[2].parse()?;
    if addr.id != expected { bail!("server public ID mismatch") }
    let local = match args[4].as_str() { "local" => true, "relay" => false, _ => bail!("invalid mode") };
    let ep = endpoint(key(&args[0])?, false, local, false).await?;
    let conn = connect_peer(&ep, addr, PAIR_ALPN).await?;
    let ticket = private_read(&args[3])?;
    let (mut send, mut recv) = timeout(DEADLINE, conn.open_bi()).await??;
    timeout(DEADLINE, send.write_all(&ticket)).await??;
    send.finish()?;
    let reply = timeout(DEADLINE, recv.read_to_end(64)).await??;
    if reply != b"paired" { bail!("pairing refused") }
    conn.close(0u32.into(), b"paired");
    ep.close().await;
    println!("paired");
    Ok(())
}

#[derive(Deserialize)]
struct BrokerCfg {
    token_url: String,
    client_id: String,
    client_secret_file: String,
    refresh_token_file: String,
    access_token_file: String,
    audience: String,
    scope: String,
    renew_before_secs: u64,
}

async fn broker(path: &str) -> Result<()> {
    let cfg: BrokerCfg = serde_json::from_slice(&private_read(path)?)?;
    if !cfg.token_url.starts_with("https://") && !cfg.token_url.starts_with("http://127.0.0.1:") {
        bail!("token url must be pinned https or loopback test issuer");
    }
    let client = reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(DEADLINE).build()?;
    loop {
        let secret = String::from_utf8(private_read(&cfg.client_secret_file)?)?.trim().to_string();
        let refresh = String::from_utf8(private_read(&cfg.refresh_token_file)?)?.trim().to_string();
        let form = format!(
            "grant_type=refresh_token&refresh_token={}&client_id={}&client_secret={}&audience={}&scope={}",
            urlencoding(&refresh), urlencoding(&cfg.client_id), urlencoding(&secret), urlencoding(&cfg.audience), urlencoding(&cfg.scope)
        );
        let res = client.post(&cfg.token_url)
            .header("content-type", "application/x-www-form-urlencoded")
            .body(form)
            .send().await?;
        if !res.status().is_success() { bail!("token renewal failed") }
        let body: Value = res.json().await?;
        let token = body.get("access_token").and_then(Value::as_str).ok_or_else(|| anyhow!("missing access_token"))?;
        if !valid_token(token) { bail!("issuer returned an unusable token") }
        let tmp = format!("{}.new", cfg.access_token_file);
        {
            let mut out = fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(&tmp)?;
            out.write_all(token.as_bytes())?;
            out.sync_all()?;
        }
        fs::rename(&tmp, &cfg.access_token_file)?;
        if let Some(next) = body.get("refresh_token").and_then(Value::as_str) {
            let rtmp = format!("{}.new", cfg.refresh_token_file);
            fs::write(&rtmp, next)?;
            fs::set_permissions(&rtmp, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
            fs::rename(&rtmp, &cfg.refresh_token_file)?;
        }
        let wait = cfg.renew_before_secs.max(30);
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keygen") if a.len() == 2 => keygen(&a[1]),
        Some("blob-stage") if a.len() == 2 => blobs::stage(&a[1]).await,
        Some("blob-fetch") => blobs::fetch(&a[1..]).await,
        Some("serve") => server(&a[1..]).await,
        Some("stdio") => stdio(&a[1..], false).await,
        Some("wake-stdio") => stdio(&a[1..], true).await,
        Some("pair") if a.len() == 4 => mint_pair(&a[1], &a[2], &a[3]),
        Some("enroll") => enroll(&a[1..]).await,
        Some("broker") if a.len() == 2 => broker(&a[1]).await,
        _ => bail!("use blob-stage | blob-fetch | keygen | serve | stdio | wake-stdio | pair | enroll | broker"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn local_endpoint_has_only_loopback_sockets() {
        let ep = endpoint(SecretKey::generate(), true, true, false).await.unwrap();
        assert!(!ep.bound_sockets().is_empty());
        assert!(ep.bound_sockets().iter().all(|addr| addr.ip().is_loopback()));
        ep.close().await;
    }

    #[test]
    fn fixed_request_schema_denies_target_and_headers() {
        let valid = json!({"token":"fake.token","protocol":"2026-07-28","message":{"jsonrpc":"2.0","id":1,"method":"server/discover"}});
        assert!(serde_json::from_value::<Request>(valid.clone()).is_ok());
        for field in ["url", "target", "host", "headers", "path", "port", "method"] {
            let mut v = valid.clone();
            v[field] = json!("untrusted");
            assert!(serde_json::from_value::<Request>(v).is_err());
        }
        assert!(!valid_message(&json!({"jsonrpc":"2.0","method":"CONNECT"})));
        assert!(valid_message(&json!({"jsonrpc":"2.0","id":1,"method":"resources/list"})));
        assert!(valid_protocol("2026-07-28"));
        assert!(!valid_protocol("unknown"));
        assert!(!valid_token("x\r\ny"));
    }
    #[test]
    fn mutating_tools_are_never_replayed() {
        for name in ["workspace_apply", "workspace_revert", "propose", "workspace_branch", "agent_guidance_submit", "blood_test", "blood_build", "blood_wasm"] {
            let msg = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name": name, "arguments": {}}});
            assert!(is_mutating_call(&msg), "{name}");
        }
        let cancel = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"task_status","arguments":{"job":"00","cancel":true}}});
        assert!(is_mutating_call(&cancel));
        let read = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workspace_list","arguments":{}}});
        assert!(!is_mutating_call(&read));
        let preview = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"workspace_preview","arguments":{}}});
        assert!(!is_mutating_call(&preview));
    }
}
