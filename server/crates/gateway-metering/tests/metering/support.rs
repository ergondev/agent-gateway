use std::hash::{BuildHasher, RandomState};
use std::net::{Ipv4Addr, TcpListener};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use chrono::{DateTime, Utc};
use deadpool_postgres::{Manager, Pool, Runtime};
use gateway_core::{ProviderKind, Track};
use gateway_metering::{
    Attribution, CircuitBreaker, InMemoryMeteringStore, LedgerStore, Meter, MeteringError,
    Modality, PostgresMeteringStore, PriceCatalog, Refusal, RunawayLimits, RunawayStore,
    ScopeFilter, ScopeStatus, TurnRequest, Usage,
};
use tokio::time::{sleep, Instant};
use tokio_postgres::NoTls;

pub trait Store: LedgerStore + RunawayStore {}
impl<T: LedgerStore + RunawayStore> Store for T {}

/// Two gateway replicas that share their state.
pub type Replicas = [Arc<dyn Store>; 2];

/// Makes one test for each store from an `async fn(Replicas)`.
macro_rules! on_each_store {
    ($($scenario:ident),+ $(,)?) => {
        mod in_memory {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $scenario() {
                super::$scenario(crate::support::in_memory()).await;
            })+
        }
        mod postgres {
            $(#[tokio::test(flavor = "multi_thread")]
            async fn $scenario() {
                if let Some(replicas) = crate::support::postgres().await {
                    super::$scenario(replicas).await;
                }
            })+
        }
    };
}
pub(crate) use on_each_store;

pub fn in_memory() -> Replicas {
    let store: Arc<dyn Store> = Arc::new(InMemoryMeteringStore::new());
    [store.clone(), store]
}

/// A new database on the test server, with one pool for each replica.
pub async fn postgres() -> Option<Replicas> {
    let database = new_database().await?;
    let replicas = [(); 2].map(|()| PostgresMeteringStore::from_pool(database.pool()));
    replicas[0].run_migrations().await.unwrap();
    Some(replicas.map(|replica| Arc::new(replica) as Arc<dyn Store>))
}

pub struct Database {
    server: &'static Server,
    name: String,
}

impl Database {
    pub fn pool(&self) -> Pool {
        self.server.pool(&self.name)
    }

    pub fn config(&self) -> tokio_postgres::Config {
        self.server.config(&self.name)
    }
}

pub async fn new_database() -> Option<Database> {
    static COUNT: AtomicU32 = AtomicU32::new(0);
    static SERVER: OnceLock<Option<Server>> = OnceLock::new();
    let server = SERVER.get_or_init(Server::start).as_ref()?;
    let name = format!("test_{}", COUNT.fetch_add(1, Ordering::Relaxed));
    let pool = server.pool("postgres");
    let deadline = Instant::now() + Duration::from_secs(60);
    let client = loop {
        match pool.get().await {
            Ok(client) => break client,
            Err(error) if Instant::now() > deadline => {
                let log = std::fs::read_to_string(&server.log);
                panic!("the test Postgres does not answer: {error}\n{log:?}");
            }
            Err(_) => sleep(Duration::from_millis(50)).await,
        }
    };
    let create = format!("CREATE DATABASE {name}");
    client.batch_execute(&create).await.unwrap();
    Some(Database { server, name })
}

/// A throwaway Postgres for this test process.
struct Server {
    port: u16,
    password: String,
    log: PathBuf,
    /// Its input closes when this process ends in any way, and that stops the server.
    _shell: Child,
}

const RUN_SERVER: &str = r#"
trap '' INT TERM HUP
"$1/postgres" -D "$2/data" -p "$3" -c listen_addresses=127.0.0.1 -c unix_socket_directories= \
    -c max_connections=1000 -c fsync=off >"$2/log" 2>&1 &
read -r _
kill -QUIT $!
wait
rm -r "$2"
"#;

impl Server {
    fn start() -> Option<Self> {
        let Some(bin) = postgres_bin() else {
            assert!(
                std::env::var_os("CI").is_none(),
                "CI must run the Postgres tests, but this machine has no Postgres"
            );
            eprintln!("skipped: set GATEWAY_TEST_PG_BIN to the bin folder of Postgres");
            return None;
        };
        let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("pg-{}", std::process::id()));
        // Other users of the machine must not reach the server, because its superuser can run programs.
        std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
        let password = format!("{:x}", RandomState::new().hash_one("password"));
        std::fs::write(dir.join("password"), &password).unwrap();
        let initdb = Command::new(bin.join("initdb"))
            .args(["--auth=scram-sha-256", "--username=postgres"])
            .args(["--encoding=UTF8", "--no-locale", "--no-sync", "--pwfile"])
            .arg(dir.join("password"))
            .arg("-D")
            .arg(dir.join("data"))
            .output()
            .unwrap();
        assert!(initdb.status.success(), "{initdb:?}");

        let free = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = free.local_addr().unwrap().port();
        drop(free);
        let shell = Command::new("sh")
            .args(["-c", RUN_SERVER, "sh"])
            .arg(bin)
            .arg(&dir)
            .arg(port.to_string())
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        Some(Self {
            port,
            password,
            log: dir.join("log"),
            _shell: shell,
        })
    }

    fn config(&self, database: &str) -> tokio_postgres::Config {
        let mut config = tokio_postgres::Config::new();
        config
            .host(Ipv4Addr::LOCALHOST.to_string())
            .port(self.port)
            .user("postgres")
            .password(&self.password)
            .dbname(database);
        config
    }

    fn pool(&self, database: &str) -> Pool {
        Pool::builder(Manager::new(self.config(database), NoTls))
            .max_size(8)
            .runtime(Runtime::Tokio1)
            .build()
            .unwrap()
    }
}

/// The folder from the environment, or the newest Postgres of a Debian or Ubuntu package.
fn postgres_bin() -> Option<PathBuf> {
    if let Some(bin) = std::env::var_os("GATEWAY_TEST_PG_BIN") {
        return Some(bin.into());
    }
    std::fs::read_dir("/usr/lib/postgresql")
        .ok()?
        .filter_map(|version| version.ok()?.file_name().to_str()?.parse::<u32>().ok())
        .max()
        .map(|version| format!("/usr/lib/postgresql/{version}/bin").into())
}

/// An input token costs 2 micros, an output token 10, and a character of speech 80. Local models are free.
/// An input token of claude-haiku-5-5 costs 1 micro, or 5 when the prompt has more than 100 tokens.
pub fn prices() -> PriceCatalog {
    PriceCatalog::empty()
        .overlay_toml(
            r#"
            [[prices]]
            provider = "anthropic"
            models = ["claude-*"]
            rates = [
                { unit = "input_token", usd_micros = 2, per = 1 },
                { unit = "output_token", usd_micros = 10, per = 1 },
            ]

            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-5-5"]
            rates = [{ unit = "input_token", usd_micros = 1, per = 1 }]

            [[prices]]
            provider = "anthropic"
            models = ["claude-haiku-5-5"]
            min_prompt_tokens = 101
            rates = [{ unit = "input_token", usd_micros = 5, per = 1 }]

            [[prices]]
            provider = "elevenlabs"
            models = ["eleven_v4"]
            rates = [{ unit = "tts_character", usd_micros = 80, per = 1 }]

            [[prices]]
            provider = "local_llm"
            models = ["*"]
            rates = [{ unit = "input_token", usd_micros = 0, per = 1 }]
            "#,
        )
        .unwrap()
}

pub fn meter(store: &Arc<dyn Store>, limits: &RunawayLimits) -> Meter {
    let breaker = CircuitBreaker::new(store.clone(), limits.clone());
    Meter::new(prices(), store.clone(), breaker)
}

/// Limits that never open a circuit.
pub fn no_limits() -> RunawayLimits {
    RunawayLimits {
        turns: 0,
        tokens: 0,
        usd_micros: 0,
        identical_turns: 0,
        failed_turns: 0,
        active_turns: 0,
        session_turns: 0,
        session_tokens: 0,
        session_usd_micros: 0,
        session_active_turns: 0,
        ..RunawayLimits::default()
    }
}

/// All scopes that the breaker knows.
pub async fn scopes(breaker: &CircuitBreaker, now: DateTime<Utc>) -> Vec<ScopeStatus> {
    let all = ScopeFilter::default();
    breaker.scopes(&all, None, 1_000, now).await.unwrap()
}

pub fn input(input_tokens: u64) -> Usage {
    Usage {
        input_tokens,
        ..Usage::default()
    }
}

/// A text turn of app "billing" that expects to read this many tokens.
pub fn text(session: &str, input_tokens: u64) -> TurnRequest {
    TurnRequest {
        attribution: Attribution {
            app_id: "billing".into(),
            project: None,
            issue_id: None,
            agent_id: None,
            session_id: Some(session.into()),
            provider: ProviderKind::Anthropic,
            account_id: None,
            model: "claude-opus-5-6".into(),
            modality: Modality::Text,
            track: Track::DirectHttp,
        },
        estimate: input(input_tokens),
        fingerprint: None,
    }
}

pub fn speech(session: &str, tts_characters: u64) -> TurnRequest {
    let mut turn = text(session, 0);
    turn.attribution.provider = ProviderKind::ElevenLabs;
    turn.attribution.model = "eleven_v4".into();
    turn.attribution.modality = Modality::Tts;
    turn.estimate.tts_characters = tts_characters;
    turn
}

pub fn utc(time: &str) -> DateTime<Utc> {
    time.parse().unwrap()
}

/// 10:00 ICT on 25 December 2026.
pub fn morning() -> DateTime<Utc> {
    utc("2026-12-25T03:00:00Z")
}

#[track_caller]
pub fn refusal<T>(result: Result<T, MeteringError>) -> Refusal {
    match result {
        Err(MeteringError::Refused(refusal)) => *refusal,
        Err(error) => panic!("a store error, not a refusal: {error}"),
        Ok(_) => panic!("the turn was not refused"),
    }
}
