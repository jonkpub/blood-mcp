//! Pull-only Bao ranges inside the authenticated Blood protocol. No provider ALPN.
use super::*;
use anyhow::ensure;
use bao_tree::{ChunkNum, ChunkRanges};
use iroh_blobs::{Hash, store::mem::MemStore};
use std::os::unix::fs::DirBuilderExt;

pub const PREFIX: &[u8] = b"blood-blob-v1\0";
const PART: usize = 256 * 1024;
const MAX_WIRE: usize = PART + 8192;
const LIMIT: usize = 16 * 1024 * 1024;

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct Grant {
    server: String,
    peer: String,
    client_id: String,
    label: String,
    project: String,
    revision: String,
    path: String,
    anchor_sha256: String,
    kind: String,
    hash: String,
    sha256: String,
    size: usize,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Pull {
    token: String,
    grant: Grant,
    index: usize,
}

fn digest(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Grant {
    fn validate(&self) -> Result<Hash> {
        ensure!((1..=LIMIT).contains(&self.size));
        ensure!(
            digest(&self.hash, 64)
                && digest(&self.sha256, 64)
                && digest(&self.anchor_sha256, 64)
                && digest(&self.revision, 40)
        );
        ensure!(
            self.kind == "artifact" || (self.kind == "file" && self.sha256 == self.anchor_sha256)
        );
        ensure!(
            self.path.len() <= 220
                && self.path.split('/').all(|s| !matches!(s, "" | "." | "..")
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)))
        );
        Ok(self.hash.parse()?)
    }
    fn count(&self) -> usize {
        self.size.div_ceil(PART)
    }
}

fn ranges(i: usize) -> ChunkRanges {
    let first = ChunkNum::full_chunks((i * PART) as u64);
    ChunkRanges::from(first..first + (PART / 1024) as u64)
}

// Only owner-controlled absolute roots. Reject aliases including symlink ancestors.
pub(super) fn directory(p: &Path) -> Result<fs::File> {
    ensure!(p.is_absolute() && p.canonicalize()?.as_os_str() == p.as_os_str());
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(p)?;
    let m = f.metadata()?;
    ensure!(m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0);
    Ok(f)
}
fn mkdir(p: &Path) -> Result<()> {
    if !p.try_exists()? {
        fs::DirBuilder::new().mode(0o700).create(p)?;
    }
    directory(p)?;
    Ok(())
}
fn read(p: &Path) -> Result<Vec<u8>> {
    let f = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(p)?;
    let m = f.metadata()?;
    ensure!(
        m.is_file()
            && m.nlink() == 1
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
    );
    let mut buf = Vec::new();
    f.take((MAX_WIRE + 1) as u64).read_to_end(&mut buf)?;
    ensure!(buf.len() <= MAX_WIRE);
    Ok(buf)
}
pub(super) fn save(p: &Path, data: &[u8]) -> Result<()> {
    let tmp = p.with_extension(format!("tmp-{}", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    f.write_all(data)?;
    f.sync_all()?;
    fs::rename(tmp, p)?;
    directory(p.parent().unwrap())?.sync_all()?;
    Ok(())
}

pub async fn stage(state: &str) -> Result<()> {
    let root = Path::new(state);
    let lock = directory(root)?;
    lock.try_lock()?;
    let mut data = Vec::new();
    std::io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_end(&mut data)?;
    ensure!(
        (1..=LIMIT).contains(&data.len()),
        "expected nonempty input up to 16 MiB"
    );
    let store = MemStore::new();
    let tag = store.add_slice(&data).await?;
    let hash = tag.hash;
    let cas = root.join("blobs");
    mkdir(&cas)?;
    let dir = cas.join(hash.to_string());
    mkdir(&dir)?;
    for i in 0..data.len().div_ceil(PART) {
        let mut buf = Vec::new();
        store.export_bao(hash, ranges(i)).write(&mut buf).await?;
        ensure!(buf.len() <= MAX_WIRE);
        save(&dir.join(i.to_string()), &buf)?;
    }
    directory(&cas)?.sync_all()?;
    lock.sync_all()?;
    println!(
        "{}",
        json!({"hash":hash.to_string(),"sha256":sha256_hex(&data),"size":data.len()})
    );
    Ok(())
}

pub async fn serve(
    raw: &[u8],
    peers: &str,
    sock: &str,
    host: &str,
    peer: &str,
    server: &str,
) -> Result<Vec<u8>> {
    ensure!(raw.len() <= 16384);
    let Pull {
        grant: g,
        token,
        index,
    } = serde_json::from_slice(raw)?;
    g.validate()?;
    ensure!(
        index <= g.count()
            && g.server == server
            && g.peer == peer
            && g.project == format!("https://{host}/mcp")
    );
    let root = Path::new(peers).parent().ok_or_else(|| anyhow!("state"))?;
    directory(root)?;
    let check = || -> Result<()> {
        let bindings = load_peers(peers)?;
        let mut entries = bindings.iter().filter(|p| p.id == peer);
        let b = entries.next().ok_or_else(|| anyhow!("binding"))?;
        ensure!(entries.next().is_none() && b.client_id == g.client_id && b.label == g.label);
        let grants: Vec<Grant> =
            serde_json::from_slice(&private_read(root.join("blobs.json").to_str().unwrap())?)?;
        ensure!(grants.contains(&g));
        Ok(())
    };
    check()?;
    // Blood remains authoritative for bearer, peer tuple, path policy and current main.
    let req = Request {
        token,
        protocol: "2026-07-28".into(),
        message: json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}},"name":"workspace_read","arguments":{"path":g.path,"revision":"main"}}}),
    };
    let reply = forward_unix(sock, host, peer, req).await;
    ensure!(reply.status == 200);
    let result = reply.message.ok_or_else(|| anyhow!("backend"))?;
    ensure!(result.get("error").is_none() && result["result"]["isError"] != true);
    let body: Value = serde_json::from_str(
        result["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or(""),
    )?;
    ensure!(body["revision"] == g.revision && body["sha256"] == g.anchor_sha256);
    check()?;
    if index == g.count() {
        return Ok(b"authorized".to_vec());
    }
    let cas = root.join("blobs");
    directory(&cas)?;
    let dir = cas.join(&g.hash);
    directory(&dir)?;
    read(&dir.join(index.to_string()))
}

async fn request(conn: &Connection, pull: &Pull) -> Result<Vec<u8>> {
    transport::sample(conn);
    let mut wire = PREFIX.to_vec();
    serde_json::to_writer(&mut wire, pull)?;
    let (mut tx, mut rx) = conn.open_bi().await?;
    tx.write_all(&wire).await?;
    tx.finish()?;
    let buf = rx.read_to_end(MAX_WIRE).await?;
    ensure!(!buf.is_empty(), "blob request denied");
    Ok(buf)
}

async fn verify(
    store: &MemStore,
    hash: Hash,
    size: usize,
    index: usize,
    buf: Vec<u8>,
) -> Result<()> {
    ensure!(buf.starts_with(&(size as u64).to_le_bytes()));
    let rest = store
        .import_bao_reader(hash, ranges(index), bytes::Bytes::from(buf))
        .await?;
    ensure!(rest.is_empty(), "trailing Bao bytes");
    Ok(())
}

pub async fn fetch(a: &[String]) -> Result<()> {
    ensure!(
        a.len() == 7,
        "blob-fetch KEY SERVER_ADDR_JSON SERVER_PUBLIC_ID TOKEN_FILE local|relay GRANT CACHE"
    );
    let addr: EndpointAddr = serde_json::from_slice(&private_read(&a[1])?)?;
    let grant: Grant = serde_json::from_slice(&private_read(&a[5])?)?;
    let hash = grant.validate()?;
    let secret = key(&a[0])?;
    ensure!(
        addr.id.to_string() == a[2]
            && grant.server == a[2]
            && grant.peer == secret.public().to_string(),
        "pin mismatch"
    );
    let cache = Path::new(&a[6]);
    let lock = directory(cache)?;
    lock.try_lock()?;
    let receipt = serde_json::to_vec(&grant)?;
    let id = sha256_hex(&receipt);
    let dest = cache.join(&id);
    ensure!(!dest.try_exists()?, "receipt already present");
    let partial = cache.join(format!("{id}-partial"));
    mkdir(&partial)?;
    let local = match a[4].as_str() {
        "local" => true,
        "relay" => false,
        _ => bail!("invalid mode"),
    };
    let ep = endpoint(secret, false, local, false).await?;
    if !local {
        timeout(DEADLINE, ep.online()).await?;
    }
    let conn = connect_peer(&ep, addr, ALPN).await?;
    let result = async {
        let store = MemStore::new();
        let mut pull = Pull {
            token: String::from_utf8(private_read(&a[3])?)?.trim().to_owned(),
            grant,
            index: 0,
        };
        ensure!(valid_token(&pull.token));
        let count = pull.grant.count();
        for index in 0..count {
            let file = partial.join(index.to_string());
            let cached = file.try_exists()?;
            pull.index = index;
            let buf = if cached {
                read(&file)?
            } else {
                timeout(DEADLINE, request(&conn, &pull)).await??
            };
            verify(&store, hash, pull.grant.size, index, buf.clone()).await?;
            if !cached {
                save(&file, &buf)?;
            }
        }
        let data = store.get_bytes(hash).await?;
        ensure!(
            data.len() == pull.grant.size
                && Hash::new(&data) == hash
                && sha256_hex(&data) == pull.grant.sha256
        );
        pull.index = count;
        ensure!(timeout(DEADLINE, request(&conn, &pull)).await?? == b"authorized");
        save(&partial.join("data"), &data)?;
        save(&partial.join("grant.json"), &receipt)?;
        fs::rename(&partial, &dest)?;
        lock.sync_all()?;
        println!("{id}");
        Ok(())
    }
    .await;
    conn.close(0u32.into(), b"complete");
    ep.close().await;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_one_explicit_range_is_representable() {
        let h = "a".repeat(64);
        let mut pull = json!({"token":"test","index":0,"grant":{
            "server":h,"peer":h,"client_id":"id","label":"label","project":"https://example.invalid/mcp",
            "revision":"a".repeat(40),"path":"baseline/file","anchor_sha256":h,
            "kind":"file","hash":h,"sha256":h,"size":LIMIT
        }});
        let valid = serde_json::from_value::<Pull>(pull.clone()).unwrap();
        assert!(valid.grant.validate().is_ok());
        for field in [
            "get_many",
            "observe",
            "collection",
            "push",
            "list",
            "upload",
            "ranges",
        ] {
            let mut extra = pull.clone();
            extra[field] = json!(true);
            assert!(serde_json::from_value::<Pull>(extra).is_err());
            extra = pull.clone();
            extra["grant"][field] = json!(true);
            assert!(serde_json::from_value::<Pull>(extra).is_err());
        }
        for size in [0, LIMIT + 1] {
            pull["grant"]["size"] = json!(size);
            assert!(
                serde_json::from_value::<Pull>(pull.clone())
                    .unwrap()
                    .grant
                    .validate()
                    .is_err()
            );
        }
    }
}
