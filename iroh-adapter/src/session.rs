//! Single-owner, signed stdio reconnect. No resident timers or provider credentials.
use super::*;
use anyhow::ensure;
use iroh::Signature;
use std::path::PathBuf;

#[derive(Deserialize, Serialize, PartialEq, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Action {
    Reconnect,
    Resume,
    Restore,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    session: String,
    principal: String,
    operation: String,
    action: Action,
    epoch: u64,
    checkpoint: u64,
    nonce: String,
    expires: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Signed {
    intent: Intent,
    signature: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct State {
    session: String,
    signer: String,
    peer: String,
    server: String,
    mode: String,
    checkpoint: u64,
    epoch: u64,
    operation: String,
    digest: String,
    attempts: u8,
    connected: bool,
}

fn now() -> Result<u64> {
    Ok(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())
}

fn opaque(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl State {
    fn accept(&mut self, signed: &Signed, at: u64) -> Result<()> {
        let i = &signed.intent;
        ensure!(opaque(&i.session) && opaque(&i.operation) && opaque(&i.nonce));
        ensure!(
            i.session == self.session
                && i.principal == self.signer
                && i.checkpoint == self.checkpoint
        );
        ensure!(i.expires > at && i.expires - at <= 120 && i.epoch > 0);
        let signer: EndpointId = self.signer.parse()?;
        ensure!(
            signer.to_string() == self.signer
                && self.signer != self.peer
                && self.signer != self.server
        );
        let mut msg = b"blood-mcp-wake-v1\0".to_vec();
        serde_json::to_writer(&mut msg, i)?;
        signer.verify(
            &msg,
            &Signature::try_from(hex::decode(&signed.signature)?.as_slice())?,
        )?;
        let digest = sha256_hex(&msg);
        if i.epoch == self.epoch {
            ensure!(
                self.digest == digest && self.operation == i.operation && !self.connected,
                "already handled or conflicting intent"
            );
        } else {
            ensure!(
                i.epoch > self.epoch && self.operation != i.operation,
                "stale intent"
            );
            self.epoch = i.epoch;
            self.operation = i.operation.clone();
            self.digest = digest;
            self.attempts = 0;
            self.connected = false;
        }
        Ok(())
    }
}

// A provider must reconcile its own durable operation ID before external effects.
// Neither managed cloud currently has a lifecycle implementation here.
trait Provider {
    fn available_action(&self) -> Action;
    fn ensure_live(&self, _intent: &Intent) -> Result<()>;
}
struct Live;
impl Provider for Live {
    fn available_action(&self) -> Action {
        Action::Reconnect
    }
    fn ensure_live(&self, _: &Intent) -> Result<()> {
        Ok(())
    }
}

fn prepare(provider: &impl Provider, i: &Intent) -> Result<()> {
    ensure!(
        provider.available_action() == i.action,
        "unsupported lifecycle action"
    );
    ensure!(
        i.action != Action::Restore || i.checkpoint > 0,
        "no durable checkpoint"
    );
    provider.ensure_live(i)
}

const MAX_ATTEMPTS: u8 = 5;
fn delay(attempt: u8) -> Duration {
    if attempt == 0 {
        return Duration::ZERO;
    }
    let ceiling = 250u64 << attempt.min(4);
    let mut buf = [0; 2];
    // Jitter is only for scheduling. Fall back to the upper bound on error.
    let jitter = if fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut buf))
        .is_ok()
    {
        u16::from_ne_bytes(buf) as u64 % (ceiling / 2)
    } else {
        ceiling / 2
    };
    Duration::from_millis(ceiling / 2 + jitter)
}

struct Journal {
    _lock: fs::File,
    path: PathBuf,
    state: State,
}

impl Journal {
    fn open(root: &Path) -> Result<Self> {
        let lock = blobs::directory(root)?;
        lock.try_lock()?;
        let path = root.join("session.json");
        let state = serde_json::from_slice(&private_read(
            path.to_str().ok_or_else(|| anyhow!("state path"))?,
        )?)?;
        Ok(Self {
            _lock: lock,
            path,
            state,
        })
    }
    fn save(&self) -> Result<()> {
        blobs::save(&self.path, &serde_json::to_vec(&self.state)?)
    }
    fn reserve(&mut self) -> Result<()> {
        ensure!(
            !self.state.connected && self.state.attempts < MAX_ATTEMPTS,
            "retry budget exhausted"
        );
        self.state.attempts += 1;
        self.save()
    }
}

pub struct Wake(Journal, Signed);

pub fn authorize(args: &[String], peer: EndpointId, server: EndpointId) -> Result<Wake> {
    let mut journal = Journal::open(Path::new(&args[5]))?;
    let s = &journal.state;
    ensure!(s.peer == peer.to_string() && s.server == server.to_string() && s.mode == args[4]);
    let signed: Signed = serde_json::from_slice(&private_read(&args[6])?)?;
    journal.state.accept(&signed, now()?)?;
    ensure!(
        signed.intent.action == Action::Reconnect,
        "no provider lifecycle capability"
    );
    Ok(Wake(journal, signed))
}

pub async fn reconnect(
    wake: Wake,
    args: &[String],
    ep: &Endpoint,
    addr: EndpointAddr,
) -> Result<Connection> {
    let Wake(mut journal, signed) = wake;
    let i = &signed.intent;
    let lifetime = Duration::from_secs(i.expires.saturating_sub(now()?).min(120));
    timeout(lifetime,async {
        while journal.state.attempts<MAX_ATTEMPTS {
            tokio::time::sleep(delay(journal.state.attempts)).await;
            ensure!(now()?<i.expires);
            journal.reserve()?;
            prepare(&Live,i)?;
            let Ok(conn)=connect_peer(ep,addr.clone(),ALPN).await else {continue};
            let token=String::from_utf8(private_read(&args[3])?)?;
            ensure!(valid_token(token.trim()));
            let meta=json!({"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}});
            let probe=json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":meta}});
            let Ok(reply)=dispatch(&conn,token.trim(),"2026-07-28",probe).await else {
                conn.close(1u32.into(),b"retry");
                continue;
            };
            ensure!(reply.status==200 && reply.message.is_some_and(|m|m["id"]==1 && m["result"]["tools"].is_array() && m.get("error").is_none()),"authorization refused");
            ensure!(now()?<i.expires);
            journal.state.connected=true;
            journal.save()?;
            return Ok(conn)
        }
        bail!("reconnect exhausted")
    }).await?
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(key: &SecretKey, i: Intent) -> Signed {
        let mut bytes = b"blood-mcp-wake-v1\0".to_vec();
        serde_json::to_writer(&mut bytes, &i).unwrap();
        Signed {
            intent: i,
            signature: hex::encode(key.sign(&bytes).to_bytes()),
        }
    }

    #[test]
    fn sleep_crash_replay_and_fencing() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let key = SecretKey::generate();
        let session = key.public().to_string()[..32].to_owned();
        let root = std::env::temp_dir()
            .canonicalize()?
            .join(format!("wake-{session}"));
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let s = State {
            session: session.clone(),
            signer: key.public().to_string(),
            server: "server".into(),
            peer: "peer".into(),
            mode: "local".into(),
            checkpoint: 7,
            epoch: 9,
            attempts: 0,
            operation: String::new(),
            digest: String::new(),
            connected: false,
        };
        let path = root.join("session.json");
        blobs::save(&path, &serde_json::to_vec(&s)?)?;
        let make = |epoch, checkpoint| Intent {
            session: session.clone(),
            principal: s.signer.clone(),
            operation: "1".repeat(32),
            nonce: "b".repeat(32),
            action: Action::Reconnect,
            epoch,
            checkpoint,
            expires: 110,
        };
        let signed = sign(&key, make(10, 7));
        {
            let mut j = Journal::open(&root)?;
            assert!(Journal::open(&root).is_err());
            assert!(j.state.accept(&signed, 110).is_err());
            assert!(j.state.accept(&sign(&key, make(8, 7)), 20).is_err());
            assert!(j.state.accept(&sign(&key, make(10, 6)), 20).is_err());
            assert!(
                j.state
                    .accept(&sign(&SecretKey::generate(), make(10, 7)), 20)
                    .is_err()
            );
            j.state.accept(&signed, 20)?;
            j.reserve()?;
        }
        {
            let mut j = Journal::open(&root)?;
            j.state.accept(&signed, 21)?;
            assert_eq!(j.state.attempts, 1);
            j.reserve()?;
            j.state.connected = true;
            j.save()?;
        }
        {
            let mut j = Journal::open(&root)?;
            assert!(j.state.accept(&signed, 25).is_err());
            assert_eq!(j.state.checkpoint, 7);
            assert_eq!(j.state.attempts, 2);
            j.state.connected = false;
            j.state.attempts = MAX_ATTEMPTS;
            assert!(j.reserve().is_err());
        }
        fs::remove_file(path)?;
        fs::remove_dir(root)?;
        Ok(())
    }

    #[test]
    fn lifecycle_requires_matching_capability_and_restore_checkpoint() {
        struct Mock(Action);
        impl Provider for Mock {
            fn available_action(&self) -> Action {
                self.0
            }
            fn ensure_live(&self, _: &Intent) -> Result<()> {
                Ok(())
            }
        }
        let mut i = Intent {
            session: String::new(),
            principal: String::new(),
            operation: String::new(),
            nonce: String::new(),
            action: Action::Resume,
            epoch: 1,
            checkpoint: 0,
            expires: 1,
        };
        assert!(prepare(&Live, &i).is_err());
        assert!(prepare(&Mock(Action::Resume), &i).is_ok());
        i.action = Action::Restore;
        assert!(prepare(&Live, &i).is_err());
        assert!(prepare(&Mock(Action::Restore), &i).is_err());
        i.checkpoint = 1;
        assert!(prepare(&Mock(Action::Restore), &i).is_ok());
        for n in 1..MAX_ATTEMPTS {
            assert!((250..=4000).contains(&delay(n).as_millis()));
        }
    }
}
