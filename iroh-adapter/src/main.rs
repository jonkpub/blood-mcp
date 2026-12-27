use anyhow::{anyhow, bail, Result};
use iroh::{Endpoint, EndpointId, EndpointAddr, SecretKey, endpoint::{presets, Connection}};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{fs, io::{Write, Read}, os::unix::fs::{MetadataExt, OpenOptionsExt}, sync::Arc, time::Duration};
use tokio::{io::{AsyncBufReadExt, AsyncWriteExt, BufReader}, sync::Semaphore, time::timeout};

const ALPN: &[u8] = b"blood-mcp/stdio-json/v1";
const BACKEND: &str = "http://127.0.0.1:8716/mcp";
const MAX: usize = 524288;
const MAX_RESPONSE: usize = 4*1024*1024;
const DEADLINE: Duration = Duration::from_secs(20);

#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request { token: String, protocol: String, message: Value }
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply { status: u16, message: Option<Value> }

fn private_read(path:&str) -> Result<Vec<u8>> {
    // Linux O_NOFOLLOW; parent directory must be controlled by service owner.
    let mut f=fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(path)?;
    let m=f.metadata()?;
    if !m.is_file() || m.nlink()!=1 || m.uid()!=unsafe {libc::geteuid()} || m.mode()&0o077!=0 || m.len()>8192 { bail!("private regular file required"); }
    let mut raw=Vec::new();
    (&mut f).take(8193).read_to_end(&mut raw)?;
    if raw.len()>8192 {bail!("private file exceeds limit")}
    Ok(raw)
}
fn key(path:&str) -> Result<SecretKey> {
    let raw=private_read(path)?;
    let decoded=hex::decode(std::str::from_utf8(&raw)?.trim())?;
    let bytes:[u8;32]=decoded.try_into().map_err(|_|anyhow!("invalid key length"))?;
    Ok(SecretKey::from_bytes(&bytes))
}
fn keygen(path:&str)->Result<()> {
    let key=SecretKey::generate();
    let mut out=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
    out.write_all(hex::encode(key.to_bytes()).as_bytes())?;
    out.sync_all()?;
    println!("{}",key.public());
    Ok(())
}
fn valid_host(host:&str)->bool {
    !host.is_empty() && host.len()<=253 && host.contains('.') && host.bytes().all(|x|x.is_ascii_alphanumeric() || x==b'-' || x==b'.')
}
fn valid_token(t:&str)->bool {
    !t.is_empty() && t.len()<=8192 && t.bytes().all(|x|x.is_ascii_alphanumeric() || b"-_.".contains(&x))
}
fn valid_protocol(p:&str)->bool {["2025-06-18","2025-03-26","2025-11-25","2024-11-05"].contains(&p)}
fn valid_message(m:&Value)->bool {
    let Some(o)=m.as_object() else{return false};
    if o.get("jsonrpc").and_then(Value::as_str)!=Some("2.0") || !o.keys().all(|k|["jsonrpc","id","method","params"].contains(&k.as_str())) {return false}
    let method=o.get("method").and_then(Value::as_str).unwrap_or("");
    ["initialize","notifications/initialized","ping","tools/list","tools/call","notifications/cancelled"].contains(&method)
}
fn refused(code:u16)->Reply {Reply{status:code,message:None}}
async fn forward(client:&reqwest::Client,host:&str,req:Request)->Reply {
    if !valid_token(&req.token)||!valid_message(&req.message)|| !valid_protocol(&req.protocol) {return refused(400)}
    // No user-supplied URL, method, path, headers, host or target. No redirects or proxy.
    let res=client.post(BACKEND)
        .header("Host",host)
        .header("Accept","application/json, text/event-stream")
        .header("MCP-Protocol-Version",&req.protocol)
        .bearer_auth(req.token).json(&req.message).send().await;
    let Ok(mut response)=res else{return refused(502)};
    let status=response.status().as_u16();
    if status==202 || status==204 {return refused(status)}
    if status!=200 {return refused(status)}
    let kind=response.headers().get("content-type").and_then(|v|v.to_str().ok()).unwrap_or("");
    if !kind.starts_with("application/json") {return refused(502)}
    let mut b=Vec::new();
    loop {
        match response.chunk().await {
            Ok(Some(x)) if b.len()+x.len()<=MAX_RESPONSE=>b.extend_from_slice(&x),
            Ok(None)=>break,
            _=>return refused(502),
        }
    }
    match serde_json::from_slice(&b) {
        Ok(message)=>Reply{status,message:Some(message)},
        Err(_)=>refused(502),
    }
}
async fn handle(conn:Connection, allowed:Arc<Vec<EndpointId>>, host:Arc<String>,client:reqwest::Client)->Result<()> {
    // Router/accepting await completes handshake; no early data APIs. Only pinned peers.
    if conn.alpn()!=ALPN || !allowed.contains(&conn.remote_id()) {eprintln!("refused identity or ALPN");conn.close(1u32.into(),b"denied");return Ok(())}
    for _ in 0..256 {
        let pair=timeout(DEADLINE,conn.accept_bi()).await;
        let Ok(Ok((mut send,mut recv)))=pair else{break};
        if recv.is_0rtt(){eprintln!("refused early data");conn.close(1u32.into(),b"denied");return Ok(())}
        let parsed=timeout(DEADLINE,recv.read_to_end(MAX)).await;
        let reply=match parsed {
            Ok(Ok(bytes)) => match serde_json::from_slice::<Request>(&bytes) {
                Ok(req)=>timeout(DEADLINE,forward(&client,&host,req)).await.unwrap_or_else(|_|refused(504)),
                Err(_)=>refused(400)
            },
            _=>refused(400)
        };
        let out=serde_json::to_vec(&reply)?;
        if out.len()>MAX_RESPONSE {conn.close(1u32.into(),b"bounds");return Ok(())}
        timeout(DEADLINE,send.write_all(&out)).await??;
        send.finish()?;
    }
    conn.close(0u32.into(),b"closed");Ok(())
}
async fn endpoint(k:SecretKey,server:bool,local:bool)->Result<Endpoint>{
    let mut b=if local {Endpoint::builder(presets::Minimal)} else {Endpoint::builder(presets::N0)};
    b=b.secret_key(k).max_tls_tickets(0).keylog(false);
    if local {b=b.bind_addr("127.0.0.1:0")?;}
    if server {b=b.alpns(vec![ALPN.to_vec()])}
    Ok(b.bind().await?)
}
async fn server(args:&[String])->Result<()> {
    if args.len()!=4{bail!("serve KEY ALLOWLIST HOST local|relay")}
    let ids=String::from_utf8(private_read(&args[1])?)?;
    if ids.len()>8192{bail!("allowlist too large")}
    let allowed:Vec<EndpointId>=ids.lines().filter(|l|!l.trim().is_empty()).map(|x|x.trim().parse()).collect::<Result<_,_>>()?;
    if allowed.is_empty() || allowed.len()>32 || !valid_host(&args[2]){bail!("invalid allowlist/host")}
    let local=match args[3].as_str(){"local"=>true,"relay"=>false,_=>bail!("invalid mode")};
    let ep=endpoint(key(&args[0])?,true,local).await?;
    let host=Arc::new(args[2].clone());let allowed=Arc::new(allowed);
    let client=reqwest::Client::builder().no_proxy().redirect(reqwest::redirect::Policy::none()).timeout(DEADLINE).build()?;
    if !local{timeout(DEADLINE,ep.online()).await?;}
    let public_addr=if local {
        let port=ep.bound_sockets().iter().find(|x|x.is_ipv4()).ok_or_else(||anyhow!("no IPv4 socket"))?.port();
        EndpointAddr::new(ep.id()).with_ip_addr(std::net::SocketAddr::from(([127,0,0,1],port)))
    } else {ep.addr()};
    println!("{}",serde_json::to_string(&public_addr)?);
    std::io::stdout().flush()?;
    let sem=Arc::new(Semaphore::new(8));
    while let Some(incoming)=ep.accept().await {
        let Ok(permit)=sem.clone().try_acquire_owned() else{incoming.refuse();continue};
        let (a,h,c)=(allowed.clone(),host.clone(),client.clone());
        tokio::spawn(async move {
            let _permit=permit;
            if let Ok(Ok(conn))=timeout(DEADLINE,async{incoming.accept()?.await}).await{
                let _=handle(conn,a,h,c).await;
            }
        });
    }
    Ok(())
}
async fn dispatch(ep:&Endpoint,addr:EndpointAddr,token:&str,protocol:&str,message:Value)->Result<Reply>{
    // EndpointAddr pins server public key. Await handshake; no into_0rtt.
    let conn=match timeout(DEADLINE,ep.connect(addr.clone(),ALPN)).await {
        Ok(Ok(c))=>c,
        Ok(Err(_))=>bail!("dial failed"),
        Err(_)=>bail!("dial deadline"),
    };
    if conn.remote_id()!=addr.id || conn.alpn()!=ALPN {bail!("peer mismatch")}
    let (mut send,mut recv)=timeout(DEADLINE,conn.open_bi()).await??;
    let b=serde_json::to_vec(&Request{token:token.to_string(),protocol:protocol.to_string(),message})?;
    if b.len()>MAX {bail!("request too large")}
    timeout(DEADLINE,send.write_all(&b)).await??;
    send.finish()?;
    let response=timeout(DEADLINE,recv.read_to_end(MAX_RESPONSE)).await??;
    let out=serde_json::from_slice::<Reply>(&response)?;
    conn.close(0u32.into(),b"done");
    Ok(out)
}
async fn stdio(args:&[String])->Result<()> {
    if args.len()!=5{bail!("stdio KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay")}
    let addr:EndpointAddr=serde_json::from_slice(&private_read(&args[1])?)?;
    let expected:EndpointId=args[2].parse()?;
    if addr.id!=expected {bail!("server public ID mismatch")}
    let local=match args[4].as_str(){"local"=>true,"relay"=>false,_=>bail!("invalid mode")};
    let ep=endpoint(key(&args[0])?,false,local).await?;
    if !local{timeout(DEADLINE,ep.online()).await?;}
    let mut reader=BufReader::new(tokio::io::stdin());let mut stdout=tokio::io::stdout();
    use tokio::io::AsyncReadExt;
    let mut protocol="2025-06-18".to_string();
    loop {
        let mut raw=Vec::new();
        // Cap before reading newline; a malformed oversized line closes the process.
        let n=(&mut reader).take((MAX+1) as u64).read_until(b'\n',&mut raw).await?;
        if n==0{break}
        if n>MAX || !raw.ends_with(b"\n"){bail!("oversized or incomplete request")}
        let message:Value=serde_json::from_slice(&raw)?;
        let id=message.get("id").cloned();
        let token=std::str::from_utf8(&private_read(&args[3])?)?.trim().to_string();
        if !valid_token(&token){bail!("invalid credential")}
        let initializing=message.get("method").and_then(Value::as_str)==Some("initialize");
        let out=dispatch(&ep,addr.clone(),&token,&protocol,message).await;
        if out.is_err(){eprintln!("transport request failed");}
        if initializing {
            if let Ok(Reply{status:200,message:Some(m)})=&out {
                if let Some(p)=m.pointer("/result/protocolVersion").and_then(Value::as_str) {
                    if !valid_protocol(p){bail!("unsupported negotiated protocol")}
                    protocol=p.to_string();
                }
            }
        }
        // Only emit JSON-RPC responses for request messages (not notifications).
        if let Some(id)=id {
            let value=match out {
                Ok(Reply{status:200,message:Some(m)}) if m.get("id")==Some(&id)=>m,
                _=>json!({"jsonrpc":"2.0","id":id,"error":{"code":-32000,"message":"request refused or connection unavailable"}})
            };
            stdout.write_all(&serde_json::to_vec(&value)?).await?;
            stdout.write_all(b"\n").await?;stdout.flush().await?;
        }
    }
    ep.close().await;Ok(())
}
#[tokio::main]
async fn main()->Result<()> {
    let _=rustls::crypto::ring::default_provider().install_default();
    let a:Vec<String>=std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keygen") if a.len()==2=>keygen(&a[1]),
        Some("serve")=>server(&a[1..]).await,
        Some("stdio")=>stdio(&a[1..]).await,
        _=>bail!("use keygen KEY | serve KEY ALLOWLIST HOST local|relay | stdio KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_request_schema_denies_target_and_headers() {
        let valid=json!({"token":"fake.token","protocol":"2025-06-18","message":{"jsonrpc":"2.0","id":1,"method":"tools/list"}});
        assert!(serde_json::from_value::<Request>(valid.clone()).is_ok());
        for field in ["url","target","host","headers","path","port","method"] {
            let mut v=valid.clone();v[field]=json!("untrusted");
            assert!(serde_json::from_value::<Request>(v).is_err());
        }
        assert!(!valid_message(&json!({"jsonrpc":"2.0","method":"CONNECT"})));
        assert!(!valid_message(&json!({"jsonrpc":"2.0","method":"tools/list","target":"http://other.invalid"})));
        assert!(!valid_protocol("unknown"));
        assert!(!valid_token("x\r\ny"));
        assert_eq!(BACKEND,"http://127.0.0.1:8716/mcp");
    }
}
