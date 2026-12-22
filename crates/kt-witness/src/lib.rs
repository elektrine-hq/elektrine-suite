pub mod dns_witness;

use axum::{
    Json, Router,
    extract::{Request, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    middleware,
    response::IntoResponse,
    routing::{get, post},
};
use data_encoding::{BASE64, HEXLOWER};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, RwLock, Semaphore};
use tokio::time::Sleep;
use zeroize::{Zeroize, Zeroizing};

const MAX_ADD_CHECKPOINT_BYTES: usize = 64 * 1024;
const MAX_PROOF_HASHES: usize = 64;
const MAX_CONCURRENT_ADD_CHECKPOINT: usize = 32;
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 128;
const DEFAULT_HTTP_IO_TIMEOUT: Duration = Duration::from_secs(15);
const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

#[cfg(unix)]
const O_NOFOLLOW_FLAG: i32 = {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "arm")))]
    {
        0x10000
    }
    #[cfg(all(
        target_os = "linux",
        any(target_arch = "powerpc", target_arch = "powerpc64")
    ))]
    {
        0x100000
    }
    #[cfg(all(
        target_os = "linux",
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0x20000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly",
        target_os = "linux"
    )))]
    {
        0
    }
};

pub fn validate_c2sp_name(name: &str) -> Result<(), &'static str> {
    if name.is_empty() {
        return Err("C2SP name must be non-empty");
    }
    if name
        .chars()
        .any(|c| c == '+' || c.is_whitespace() || c.is_control())
    {
        return Err("C2SP name must not contain spaces, '+', or control characters");
    }
    Ok(())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogStateEntry {
    pub tree_size: u64,
    pub root_hash_b64: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub log_signature_b64: Option<String>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PersistedWitnessState {
    pub logs: BTreeMap<String, LogStateEntry>,
}

#[derive(Clone)]
pub struct WitnessConfig {
    pub witness_name: String,
    pub signing_seed: [u8; 32],
    pub pinned_logs: BTreeMap<String, [u8; 32]>,
    pub state_file: Option<PathBuf>,
}

impl Drop for WitnessConfig {
    fn drop(&mut self) {
        self.signing_seed.zeroize();
    }
}

type PersistHook =
    Arc<dyn Fn(Option<PathBuf>, PersistedWitnessState) -> Result<(), String> + Send + Sync>;

#[derive(Clone, Debug, Default)]
pub struct AntiRollbackPolicy {
    /// Minimum allowed tree_size per log origin (or `"*"` wildcard for all pinned logs).
    pub min_tree_sizes: BTreeMap<String, u64>,
    /// When true, refuse startup if `state_file` is configured but missing or has no logs.
    pub require_existing_state: bool,
    /// Optional peer-seeded verified log states (`origin -> LogStateEntry`) to prevent
    /// host disk snapshot rollback or deletion amnesia on boot.
    pub peer_floor_logs: BTreeMap<String, LogStateEntry>,
}

pub struct WitnessRuntime {
    pub witness_name: String,
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub pinned_logs: BTreeMap<String, VerifyingKey>,
    pub state_file: Option<PathBuf>,
    pub state: Arc<RwLock<PersistedWitnessState>>,
    pub dns_witness_obs: Arc<RwLock<Option<dns_witness::DnsWitnessObservation>>>,
    pub sev_snp_report_b64: Option<String>,
    pub min_tree_sizes: BTreeMap<String, u64>,
    add_checkpoint_semaphore: Arc<Semaphore>,
    persist_hook: PersistHook,
}

impl WitnessRuntime {
    pub fn checkpoint_semaphore(&self) -> &Semaphore {
        &self.add_checkpoint_semaphore
    }

    #[cfg(test)]
    fn with_persist_hook(mut self_arc: Arc<Self>, hook: PersistHook) -> Arc<Self> {
        Arc::get_mut(&mut self_arc)
            .expect("exclusive runtime in test")
            .persist_hook = hook;
        self_arc
    }

    pub fn new(config: WitnessConfig) -> Result<Arc<Self>, String> {
        Self::new_with_anti_rollback(config, AntiRollbackPolicy::default())
    }

    pub fn new_with_anti_rollback(
        config: WitnessConfig,
        anti_rollback: AntiRollbackPolicy,
    ) -> Result<Arc<Self>, String> {
        validate_c2sp_name(&config.witness_name).map_err(|_| {
            "witness_name must be a valid C2SP name without spaces, '+', or control characters"
                .to_string()
        })?;
        let signing_key = SigningKey::from_bytes(&config.signing_seed);
        let verifying_key = signing_key.verifying_key();

        let mut pinned_logs = BTreeMap::new();
        for (origin, pk_bytes) in &config.pinned_logs {
            validate_c2sp_name(origin)
                .map_err(|_| format!("invalid C2SP log origin '{origin}'"))?;
            let vk = VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| format!("invalid Ed25519 log public key for origin {origin}"))?;
            pinned_logs.insert(origin.clone(), vk);
        }

        let mut initial_state = if let Some(ref path) = config.state_file {
            match std::fs::symlink_metadata(path) {
                Ok(meta) => {
                    if meta.file_type().is_symlink() {
                        return Err(format!(
                            "refusing symlink state file {}",
                            path.display()
                        ));
                    }
                    let raw = read_regular_file_nofollow(path)
                        .map_err(|e| format!("failed to read state file {}: {e}", path.display()))?;
                    serde_json::from_str::<PersistedWitnessState>(&raw)
                        .map_err(|e| format!("failed to parse state file {}: {e}", path.display()))?
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    if anti_rollback.require_existing_state {
                        return Err(format!(
                            "refusing startup: state file {} is missing while KT_WITNESS_REQUIRE_EXISTING_STATE is enabled (possible host disk deletion rollback)",
                            path.display()
                        ));
                    }
                    PersistedWitnessState::default()
                }
                Err(e) => {
                    return Err(format!(
                        "failed to stat state file {}: {e}",
                        path.display()
                    ));
                }
            }
        } else {
            PersistedWitnessState::default()
        };

        if anti_rollback.require_existing_state
            && config.state_file.is_some()
            && initial_state.logs.is_empty()
            && anti_rollback.peer_floor_logs.is_empty()
        {
            return Err(
                "refusing startup: state file contains no witnessed log entries while KT_WITNESS_REQUIRE_EXISTING_STATE is enabled"
                    .to_string(),
            );
        }

        let mut min_tree_sizes = BTreeMap::new();
        let mut peer_seeded = false;
        let wildcard_floor = anti_rollback.min_tree_sizes.get("*").copied().unwrap_or(0);
        for (origin, log_vk) in &pinned_logs {
            let mut static_floor = wildcard_floor;
            if let Some(&specific) = anti_rollback.min_tree_sizes.get(origin) {
                static_floor = static_floor.max(specific);
            }
            let mut floor = static_floor;
            let mut peer_satisfies_static_floor = false;
            if let Some(peer_entry) = anti_rollback.peer_floor_logs.get(origin)
                && verify_peer_log_entry_signature(origin, peer_entry, log_vk)
            {
                if static_floor > 0 && peer_entry.tree_size >= static_floor {
                    peer_satisfies_static_floor = true;
                }
                floor = floor.max(peer_entry.tree_size);
                match initial_state.logs.get(origin) {
                    Some(local) if local.tree_size == peer_entry.tree_size => {
                        if local.root_hash_b64 != peer_entry.root_hash_b64 {
                            return Err(format!(
                                "refusing startup: equivocation detected for origin '{origin}' at tree_size {}: local root '{}' disagrees with verified peer root '{}'",
                                local.tree_size, local.root_hash_b64, peer_entry.root_hash_b64
                            ));
                        }
                    }
                    Some(local) if local.tree_size > peer_entry.tree_size => {}
                    _ => {
                        initial_state.logs.insert(origin.clone(), peer_entry.clone());
                        peer_seeded = true;
                    }
                }
            }
            if static_floor > 0 && !peer_satisfies_static_floor {
                match initial_state.logs.get(origin) {
                    None => {
                        return Err(format!(
                            "refusing startup: missing persisted state for origin '{origin}' while static min_tree_size floor {static_floor} is configured and no verified peer supplies tree_size >= {static_floor}"
                        ));
                    }
                    Some(local) if local.tree_size < static_floor => {
                        return Err(format!(
                            "refusing startup: persisted state for origin '{origin}' has tree_size {} < configured static min_tree_size floor {static_floor} (possible rollback)",
                            local.tree_size
                        ));
                    }
                    Some(_) => {}
                }
            }
            if floor > 0 {
                min_tree_sizes.insert(origin.clone(), floor);
            }
        }

        if peer_seeded
            && let Some(ref state_path) = config.state_file
        {
            persist_state_to_path(Some(state_path.clone()), &initial_state)?;
        }

        let public_key_b64 = BASE64.encode(verifying_key.as_bytes());
        let report_data = attestation_report_data(&config.witness_name, &public_key_b64);
        let sev_snp_report_b64 = read_sev_snp_report(&report_data);

        Ok(Arc::new(Self {
            witness_name: config.witness_name.clone(),
            signing_key,
            verifying_key,
            pinned_logs,
            state_file: config.state_file.clone(),
            state: Arc::new(RwLock::new(initial_state)),
            dns_witness_obs: Arc::new(RwLock::new(None)),
            sev_snp_report_b64,
            min_tree_sizes,
            add_checkpoint_semaphore: Arc::new(Semaphore::new(MAX_CONCURRENT_ADD_CHECKPOINT)),
            persist_hook: Arc::new(|path, snapshot| persist_state_to_path(path, &snapshot)),
        }))
    }

    pub fn min_tree_size_for(&self, origin: &str) -> u64 {
        self.min_tree_sizes.get(origin).copied().unwrap_or(0)
    }

    pub fn public_key_b64(&self) -> String {
        BASE64.encode(self.verifying_key.as_bytes())
    }

    pub fn c2sp_verifier_key(&self) -> String {
        let kid = c2sp_key_id(&self.witness_name, self.verifying_key.as_bytes(), 0x04);
        let mut raw = Vec::with_capacity(33);
        raw.push(0x04);
        raw.extend_from_slice(self.verifying_key.as_bytes());
        format!(
            "{}+{}+{}",
            self.witness_name,
            HEXLOWER.encode(&kid),
            BASE64.encode(&raw)
        )
    }

    fn persist_state_path(&self) -> Option<PathBuf> {
        self.state_file.clone()
    }
}

fn fsync_parent_dir(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dir = std::fs::File::open(parent).map_err(|e| {
            format!(
                "failed to open parent dir {} for fsync: {e}",
                parent.display()
            )
        })?;
        dir.sync_all()
            .map_err(|e| format!("failed to fsync parent dir {}: {e}", parent.display()))?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn persist_state_to_path(
    state_file: Option<PathBuf>,
    state: &PersistedWitnessState,
) -> Result<(), String> {
    let Some(ref path) = state_file else {
        return Ok(());
    };
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("failed to create state dir: {e}"))?;
    }
    let encoded =
        serde_json::to_vec_pretty(state).map_err(|e| format!("failed to serialize state: {e}"))?;
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix)
        .map_err(|e| format!("CSPRNG failed for temp state file: {e}"))?;
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = path.with_extension(format!("json.{suffix_hex}.tmp"));
    let write_res = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
        }
        let mut file = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create temp state file: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to set state file permissions: {e}"))?;
        }
        file.write_all(&encoded)
            .map_err(|e| format!("failed to write temp state file: {e}"))?;
        file.sync_all()
            .map_err(|e| format!("failed to sync temp state file: {e}"))?;
        drop(file);
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to atomically replace state file: {e}"))?;
        fsync_parent_dir(path)?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub fn build_router(runtime: Arc<WitnessRuntime>) -> Router {
    build_router_with_timeout(runtime, DEFAULT_REQUEST_TIMEOUT)
}

pub fn build_router_with_timeout(runtime: Arc<WitnessRuntime>, req_timeout: Duration) -> Router {
    Router::new()
        .route("/add-checkpoint", post(handle_add_checkpoint))
        .route("/pubkey", get(handle_pubkey))
        .route("/attestation", get(handle_attestation))
        .route("/dns-witness", get(handle_dns_witness))
        .route("/healthz", get(handle_healthz))
        .layer(middleware::from_fn(
            move |req, next: middleware::Next| async move {
                match tokio::time::timeout(req_timeout, next.run(req)).await {
                    Ok(resp) => resp,
                    Err(_) => (StatusCode::REQUEST_TIMEOUT, "request timed out\n").into_response(),
                }
            },
        ))
        .layer(axum::extract::DefaultBodyLimit::max(
            MAX_ADD_CHECKPOINT_BYTES,
        ))
        .with_state(runtime)
}

struct DeadlineTcpStream {
    inner: TcpStream,
    _permit: OwnedSemaphorePermit,
    io_timeout: Duration,
    conn_deadline: Pin<Box<Sleep>>,
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_sleep: Option<Pin<Box<Sleep>>>,
}

impl DeadlineTcpStream {
    fn new(
        inner: TcpStream,
        permit: OwnedSemaphorePermit,
        io_timeout: Duration,
        conn_timeout: Duration,
    ) -> Self {
        Self {
            inner,
            _permit: permit,
            io_timeout,
            conn_deadline: Box::pin(tokio::time::sleep(conn_timeout)),
            read_sleep: None,
            write_sleep: None,
        }
    }

    fn poll_overall_deadline(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.conn_deadline.as_mut().poll(cx).is_ready() {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "connection overall deadline exceeded",
            ));
        }
        Ok(())
    }
}

impl AsyncRead for DeadlineTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if let Err(err) = self.poll_overall_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(res) => {
                if buf.filled().len() > before {
                    self.read_sleep = None;
                }
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout = self.io_timeout;
                let sleep = self
                    .read_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection read timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for DeadlineTcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if let Err(err) = self.poll_overall_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(res) => {
                self.write_sleep = None;
                Poll::Ready(res)
            }
            Poll::Pending => {
                let timeout = self.io_timeout;
                let sleep = self
                    .write_sleep
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep(timeout)));
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "connection write timeout",
                    )));
                }
                Poll::Pending
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.poll_overall_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let Err(err) = self.poll_overall_deadline(cx) {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct BoundedListener {
    inner: TcpListener,
    conn_sem: Arc<Semaphore>,
    io_timeout: Duration,
    conn_timeout: Duration,
}

impl axum::serve::Listener for BoundedListener {
    type Io = DeadlineTcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            let permit = match self.conn_sem.clone().acquire_owned().await {
                Ok(p) => p,
                Err(_) => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    continue;
                }
            };
            match self.inner.accept().await {
                Ok((stream, addr)) => {
                    return (
                        DeadlineTcpStream::new(stream, permit, self.io_timeout, self.conn_timeout),
                        addr,
                    );
                }
                Err(_) => {
                    drop(permit);
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.inner.local_addr()
    }
}

pub async fn serve_with_limits<F>(
    listener: TcpListener,
    runtime: Arc<WitnessRuntime>,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    serve_with_limits_and_timeouts(
        listener,
        runtime,
        MAX_CONCURRENT_HTTP_CONNECTIONS,
        DEFAULT_HTTP_IO_TIMEOUT,
        DEFAULT_REQUEST_TIMEOUT,
        shutdown,
    )
    .await
}

pub async fn serve_with_limits_and_timeouts<F>(
    listener: TcpListener,
    runtime: Arc<WitnessRuntime>,
    max_connections: usize,
    io_timeout: Duration,
    request_timeout: Duration,
    shutdown: F,
) -> io::Result<()>
where
    F: Future<Output = ()> + Send + 'static,
{
    let bounded = BoundedListener {
        inner: listener,
        conn_sem: Arc::new(Semaphore::new(max_connections.max(1))),
        io_timeout,
        conn_timeout: request_timeout,
    };
    let app = build_router_with_timeout(runtime, request_timeout);
    axum::serve(bounded, app)
        .with_graceful_shutdown(shutdown)
        .await
}

async fn handle_healthz(State(rt): State<Arc<WitnessRuntime>>) -> impl IntoResponse {
    Json(serde_json::json!({
        "ok": true,
        "witness_name": rt.witness_name
    }))
}

pub fn peer_floor_signing_payload(
    witness_name: &str,
    logs: &BTreeMap<String, LogStateEntry>,
) -> String {
    peer_floor_signing_payload_with_nonce(witness_name, logs, None)
}

pub fn peer_floor_signing_payload_with_nonce(
    witness_name: &str,
    logs: &BTreeMap<String, LogStateEntry>,
    nonce: Option<&str>,
) -> String {
    let mut out = format!("elektrine-kt-peer-floor-v1\n{witness_name}\n");
    if let Some(n) = nonce {
        out.push_str(&format!("nonce={n}\n"));
    }
    for (origin, entry) in logs {
        out.push_str(&format!(
            "{origin}\t{}\t{}\n",
            entry.tree_size, entry.root_hash_b64
        ));
    }
    out
}

fn valid_peer_floor_nonce(raw: &str) -> bool {
    (16..=64).contains(&raw.len()) && raw.bytes().all(|b| b.is_ascii_hexdigit())
}

async fn handle_pubkey(
    State(rt): State<Arc<WitnessRuntime>>,
    uri: axum::http::Uri,
) -> impl IntoResponse {
    let logs = rt.state.read().await.logs.clone();
    let nonce = uri
        .query()
        .and_then(|q| q.split('&').find_map(|pair| pair.strip_prefix("nonce=")))
        .map(|s| s.trim())
        .filter(|s| valid_peer_floor_nonce(s));
    let payload = peer_floor_signing_payload_with_nonce(&rt.witness_name, &logs, nonce);
    let floor_sig = rt.signing_key.sign(payload.as_bytes());
    let mut body = serde_json::json!({
        "witness_name": rt.witness_name,
        "public_key_b64": rt.public_key_b64(),
        "c2sp_verifier_key": rt.c2sp_verifier_key(),
        "peer_floor_signature_b64": BASE64.encode(&floor_sig.to_bytes()),
        "logs": logs
    });
    if let Some(n) = nonce
        && let Some(obj) = body.as_object_mut()
    {
        obj.insert("peer_floor_nonce".to_string(), serde_json::Value::String(n.to_string()));
    }
    Json(body)
}

pub fn attestation_binding_string(witness_name: &str, public_key_b64: &str) -> String {
    format!("elektrine-kt-witness-v1:{witness_name}:{public_key_b64}")
}

pub fn attestation_report_data(witness_name: &str, public_key_b64: &str) -> [u8; 64] {
    let binding = attestation_binding_string(witness_name, public_key_b64);
    Sha512::digest(binding.as_bytes()).into()
}

#[cfg(target_os = "linux")]
fn read_sev_snp_report(report_data: &[u8; 64]) -> Option<String> {
    use std::os::unix::io::AsRawFd;

    unsafe extern "C" {
        fn ioctl(fd: core::ffi::c_int, request: core::ffi::c_ulong, ...) -> core::ffi::c_int;
    }

    #[repr(C)]
    struct SnpReportReq {
        user_data: [u8; 64],
        vmpl: u32,
        rsvd: [u8; 28],
    }

    #[repr(C)]
    struct SnpReportResp {
        data: [u8; 4000],
    }

    #[repr(C)]
    struct SnpGuestRequestIoctl {
        msg_version: u8,
        req_data: u64,
        resp_data: u64,
        exitinfo2: u64,
    }

    const SNP_GET_REPORT: core::ffi::c_ulong = 0xC020_5300;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/sev-guest")
        .ok()?;

    let mut req = SnpReportReq {
        user_data: *report_data,
        vmpl: 0,
        rsvd: [0u8; 28],
    };
    let mut resp = SnpReportResp { data: [0u8; 4000] };
    let mut ioctl_arg = SnpGuestRequestIoctl {
        msg_version: 1,
        req_data: (&mut req as *mut SnpReportReq) as u64,
        resp_data: (&mut resp as *mut SnpReportResp) as u64,
        exitinfo2: 0,
    };

    // SAFETY: `ioctl_arg` points to stack-allocated POD structs sized per Linux `sev-guest` UAPI.
    let rc = unsafe { ioctl(file.as_raw_fd(), SNP_GET_REPORT, &mut ioctl_arg) };
    if rc != 0 {
        return None;
    }

    let status = u32::from_le_bytes(resp.data[0..4].try_into().ok()?);
    let size = u32::from_le_bytes(resp.data[4..8].try_into().ok()?) as usize;
    if status != 0 || !(1184..=3968).contains(&size) {
        return None;
    }
    Some(BASE64.encode(&resp.data[32..32 + 1184]))
}

#[cfg(not(target_os = "linux"))]
fn read_sev_snp_report(_report_data: &[u8; 64]) -> Option<String> {
    None
}

fn normalize_abs_path(path: &Path) -> Option<String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut parts: Vec<String> = Vec::new();
    for comp in abs.components() {
        match comp {
            std::path::Component::RootDir => parts.clear(),
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                parts.pop();
            }
            std::path::Component::Normal(seg) => {
                parts.push(seg.to_string_lossy().into_owned());
            }
            std::path::Component::Prefix(_) => return None,
        }
    }
    if parts.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", parts.join("/")))
    }
}

fn unescape_proc_mount_field(raw: &str) -> String {
    raw.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

fn find_mount_for_path<'a, 'b>(
    target: &str,
    mounts: &'a [(String, &'b str, &'b str)],
) -> Option<&'a (String, &'b str, &'b str)> {
    let mut best: Option<&'a (String, &'b str, &'b str)> = None;
    let mut best_len: usize = 0;
    for entry in mounts {
        let mp = entry.0.as_str();
        let matches = if mp == "/" {
            target.starts_with('/')
        } else {
            target == mp
                || (target.starts_with(mp) && target.as_bytes().get(mp.len()) == Some(&b'/'))
        };
        if matches && mp.len() >= best_len {
            best = Some(entry);
            best_len = mp.len();
        }
    }
    best
}

pub fn is_path_on_volatile_mount(path: &Path, proc_mounts: &str) -> bool {
    let Some(target) = normalize_abs_path(path) else {
        return false;
    };
    let mounts: Vec<(String, &str, &str)> = proc_mounts
        .lines()
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let _src = cols.next()?;
            let mp = unescape_proc_mount_field(cols.next()?);
            let fstype = cols.next()?;
            let opts = cols.next()?;
            Some((mp, fstype, opts))
        })
        .collect();
    let Some((_, fstype, opts)) = find_mount_for_path(&target, &mounts) else {
        return false;
    };
    if matches!(*fstype, "tmpfs" | "ramfs") {
        return true;
    }
    if *fstype == "overlay" {
        let Some(upper_raw) = opts.split(',').find_map(|o| o.strip_prefix("upperdir=")) else {
            return false;
        };
        let upper_candidates = [
            Some(upper_raw.to_string()),
            upper_raw.strip_prefix("/newroot").map(|rest| {
                if rest.is_empty() {
                    "/".to_string()
                } else {
                    rest.to_string()
                }
            }),
        ];
        for cand in upper_candidates.into_iter().flatten() {
            let Some(norm) = normalize_abs_path(Path::new(&cand)) else {
                continue;
            };
            let Some((_, u_fs, _)) = find_mount_for_path(&norm, &mounts) else {
                continue;
            };
            if matches!(*u_fs, "tmpfs" | "ramfs") {
                return true;
            }
        }
    }
    false
}

pub fn is_state_ram_only(state_file: Option<&Path>) -> bool {
    let Some(path) = state_file else {
        return true;
    };
    #[cfg(target_os = "linux")]
    {
        match std::fs::read_to_string("/proc/mounts") {
            Ok(proc_mounts) => is_path_on_volatile_mount(path, &proc_mounts),
            Err(_) => false,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = path;
        false
    }
}

async fn handle_attestation(State(rt): State<Arc<WitnessRuntime>>) -> impl IntoResponse {
    let logs = rt.state.read().await.logs.clone();
    let pk_b64 = rt.public_key_b64();
    let report_data = attestation_report_data(&rt.witness_name, &pk_b64);
    Json(serde_json::json!({
        "version": "kt-witness-attest-v1",
        "witness_name": rt.witness_name,
        "public_key_b64": pk_b64,
        "c2sp_verifier_key": rt.c2sp_verifier_key(),
        "report_data_binding": attestation_binding_string(&rt.witness_name, &pk_b64),
        "report_data_sha512_hex": HEXLOWER.encode(&report_data),
        "sev_snp_report_present": rt.sev_snp_report_b64.is_some(),
        "sev_snp_report": rt.sev_snp_report_b64,
        "ram_only": is_state_ram_only(rt.state_file.as_deref()),
        "anti_rollback_floors": rt.min_tree_sizes,
        "logs": logs
    }))
}

async fn handle_dns_witness(State(rt): State<Arc<WitnessRuntime>>) -> impl IntoResponse {
    let guard = rt.dns_witness_obs.read().await;
    match guard.as_ref() {
        Some(obs) => (
            StatusCode::OK,
            [(
                axum::http::header::CACHE_CONTROL,
                HeaderValue::from_static("no-store"),
            )],
            Json(serde_json::to_value(obs).unwrap_or_else(|_| serde_json::json!({}))),
        )
            .into_response(),
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "status": "pending",
                "witness_name": rt.witness_name,
                "witness_pubkey_b64": rt.public_key_b64()
            })),
        )
            .into_response(),
    }
}

pub fn spawn_dns_witness_loop(rt: Arc<WitnessRuntime>, cfg: dns_witness::DnsWitnessConfig) {
    if !cfg.enabled {
        return;
    }
    let client = match dns_witness::build_dns_witness_http_client(cfg.timeout) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("warning: dns-witness disabled ({err})");
            return;
        }
    };
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(cfg.interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut rekor_state = dns_witness::RekorAnchorState::default();
        loop {
            ticker.tick().await;
            let mut obs = dns_witness::run_dns_witness_sweep(
                &client,
                &cfg,
                &rt.witness_name,
                &rt.signing_key,
            )
            .await;
            if obs.status == "alert" {
                eprintln!(
                    "ALERT: dns-witness '{}' detected mismatch for {}: {:?}",
                    obs.witness_name, obs.domain, obs.alerts
                );
            }
            rekor_state
                .maybe_anchor(&client, &cfg, &mut obs, &rt.signing_key)
                .await;
            let mut guard = rt.dns_witness_obs.write().await;
            *guard = Some(obs);
        }
    });
}

async fn handle_add_checkpoint(
    State(rt): State<Arc<WitnessRuntime>>,
    req: Request,
) -> impl IntoResponse {
    // Fast-fail load shedding when commit slots are already saturated, WITHOUT holding a
    // permit across the untrusted body read (prevents slow-body semaphore exhaustion).
    if rt.add_checkpoint_semaphore.available_permits() == 0 {
        return text_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent requests\n",
        );
    }

    let Ok(body) = axum::body::to_bytes(req.into_body(), MAX_ADD_CHECKPOINT_BYTES).await else {
        return text_resp(StatusCode::PAYLOAD_TOO_LARGE, "request too large\n");
    };
    let Ok(text) = std::str::from_utf8(&body) else {
        return text_resp(StatusCode::BAD_REQUEST, "invalid utf-8\n");
    };

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);

    let parsed = match parse_add_checkpoint(text) {
        Ok(p) => p,
        Err(err) => return witness_error_to_response(err),
    };

    match process_add_checkpoint_parsed(&rt, parsed, now_sec, true).await {
        Ok(cosig_line) => text_resp(StatusCode::OK, &format!("{cosig_line}\n")),
        Err(err) => witness_error_to_response(err),
    }
}

fn witness_error_to_response(err: WitnessError) -> (StatusCode, HeaderMap, String) {
    match err {
        WitnessError::BadRequest(msg) => text_resp(StatusCode::BAD_REQUEST, &format!("{msg}\n")),
        WitnessError::Forbidden(msg) => text_resp(StatusCode::FORBIDDEN, &format!("{msg}\n")),
        WitnessError::Conflict(actual_old_size) => {
            let mut headers = HeaderMap::new();
            headers.insert(
                "content-type",
                HeaderValue::from_static("text/x.tlog.size; charset=utf-8"),
            );
            (
                StatusCode::CONFLICT,
                headers,
                format!("{actual_old_size}\n"),
            )
        }
        WitnessError::Unprocessable(msg) => {
            text_resp(StatusCode::UNPROCESSABLE_ENTITY, &format!("{msg}\n"))
        }
        WitnessError::ServiceUnavailable(msg) => {
            text_resp(StatusCode::SERVICE_UNAVAILABLE, &format!("{msg}\n"))
        }
        WitnessError::Internal(msg) => {
            text_resp(StatusCode::INTERNAL_SERVER_ERROR, &format!("{msg}\n"))
        }
    }
}

fn text_resp(status: StatusCode, body: &str) -> (StatusCode, HeaderMap, String) {
    let mut headers = HeaderMap::new();
    headers.insert(
        "content-type",
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    (status, headers, body.to_string())
}

#[derive(Debug, PartialEq, Eq)]
pub enum WitnessError {
    BadRequest(&'static str),
    Forbidden(&'static str),
    Conflict(u64),
    Unprocessable(&'static str),
    ServiceUnavailable(&'static str),
    Internal(&'static str),
}

struct ParsedAddCheckpoint {
    old_size: u64,
    proof: Vec<[u8; 32]>,
    origin: String,
    tree_size: u64,
    root_hash: [u8; 32],
    root_hash_b64: String,
    checkpoint_body: String,
    signatures: Vec<(String, Vec<u8>)>,
}

fn parse_add_checkpoint(text: &str) -> Result<ParsedAddCheckpoint, WitnessError> {
    if text.contains('\r') {
        return Err(WitnessError::BadRequest(
            "carriage returns are forbidden in C2SP signed notes",
        ));
    }
    let (header_part, note_part) = text.split_once("\n\n").ok_or(WitnessError::BadRequest(
        "missing blank line before checkpoint",
    ))?;

    let mut header_lines = header_part.split('\n');
    let old_line = header_lines
        .next()
        .ok_or(WitnessError::BadRequest("missing old size line"))?;
    let old_size_str = old_line
        .strip_prefix("old ")
        .ok_or(WitnessError::BadRequest("first line must be 'old <size>'"))?;
    let old_size =
        parse_canonical_u64(old_size_str).ok_or(WitnessError::BadRequest("invalid old size"))?;

    let mut proof = Vec::new();
    for line in header_lines {
        if proof.len() >= MAX_PROOF_HASHES {
            return Err(WitnessError::BadRequest("consistency proof too long"));
        }
        if line.is_empty() || line.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(WitnessError::BadRequest("malformed proof hash line"));
        }
        let decoded = BASE64
            .decode(line.as_bytes())
            .map_err(|_| WitnessError::BadRequest("invalid base64 proof hash"))?;
        let arr: [u8; 32] = decoded
            .try_into()
            .map_err(|_| WitnessError::BadRequest("proof hash must be 32 bytes"))?;
        proof.push(arr);
    }

    let (body_part, sig_part) = note_part
        .split_once("\n\n")
        .ok_or(WitnessError::BadRequest(
            "missing signature separator in checkpoint",
        ))?;

    let body_lines: Vec<&str> = body_part.split('\n').collect();
    if body_lines.len() < 3 {
        return Err(WitnessError::BadRequest(
            "checkpoint body has fewer than 3 lines",
        ));
    }
    let origin = body_lines[0].to_string();
    validate_c2sp_name(&origin)
        .map_err(|_| WitnessError::BadRequest("invalid checkpoint origin"))?;

    let tree_size = parse_canonical_u64(body_lines[1])
        .ok_or(WitnessError::BadRequest("invalid checkpoint tree_size"))?;
    let root_hash_b64 = body_lines[2].to_string();
    if root_hash_b64.bytes().any(|b| b.is_ascii_whitespace()) {
        return Err(WitnessError::BadRequest("invalid base64 root hash"));
    }
    let root_bytes = BASE64
        .decode(root_hash_b64.as_bytes())
        .map_err(|_| WitnessError::BadRequest("invalid base64 root hash"))?;
    let root_hash: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| WitnessError::BadRequest("root hash must be 32 bytes"))?;

    for ext_line in &body_lines[3..] {
        if ext_line.is_empty() {
            return Err(WitnessError::BadRequest(
                "empty extension line in checkpoint body",
            ));
        }
        if ext_line.chars().any(|c| c.is_control()) {
            return Err(WitnessError::BadRequest(
                "control character in checkpoint extension line",
            ));
        }
        if ext_line.starts_with("\u{2014} ") || ext_line.starts_with("-- ") {
            return Err(WitnessError::BadRequest(
                "checkpoint extension line collides with signature prefix",
            ));
        }
    }

    let checkpoint_body = format!("{body_part}\n");

    let sig_block = sig_part
        .strip_suffix('\n')
        .ok_or(WitnessError::BadRequest("signature block must end with LF"))?;
    if sig_block.is_empty() {
        return Err(WitnessError::BadRequest("checkpoint has no signatures"));
    }

    const MAX_SIGNATURES_PER_CHECKPOINT: usize = 16;
    let mut signatures = Vec::new();
    for line in sig_block.split('\n') {
        if line.is_empty() {
            return Err(WitnessError::BadRequest("blank line in signature block"));
        }
        if signatures.len() >= MAX_SIGNATURES_PER_CHECKPOINT {
            return Err(WitnessError::BadRequest("too many signature lines"));
        }
        let rest = line
            .strip_prefix("\u{2014} ")
            .ok_or(WitnessError::BadRequest("malformed signature line"))?;
        let (name, b64) = rest
            .split_once(' ')
            .ok_or(WitnessError::BadRequest("malformed signature line"))?;
        validate_c2sp_name(name)
            .map_err(|_| WitnessError::BadRequest("invalid signature signer name"))?;
        if b64.is_empty() || b64.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(WitnessError::BadRequest("invalid base64 signature"));
        }
        let raw = BASE64
            .decode(b64.as_bytes())
            .map_err(|_| WitnessError::BadRequest("invalid base64 signature"))?;
        if raw.len() < 5 {
            return Err(WitnessError::BadRequest("signature payload too short"));
        }
        signatures.push((name.to_string(), raw));
    }
    if signatures.is_empty() {
        return Err(WitnessError::BadRequest("checkpoint has no signatures"));
    }

    Ok(ParsedAddCheckpoint {
        old_size,
        proof,
        origin,
        tree_size,
        root_hash,
        root_hash_b64,
        checkpoint_body,
        signatures,
    })
}

pub async fn process_add_checkpoint(
    rt: &WitnessRuntime,
    text: &str,
    now_sec: u64,
) -> Result<String, WitnessError> {
    let parsed = parse_add_checkpoint(text)?;
    process_add_checkpoint_parsed(rt, parsed, now_sec, false).await
}

async fn process_add_checkpoint_parsed(
    rt: &WitnessRuntime,
    parsed: ParsedAddCheckpoint,
    now_sec: u64,
    acquire_permit: bool,
) -> Result<String, WitnessError> {
    let log_vk = rt
        .pinned_logs
        .get(&parsed.origin)
        .ok_or(WitnessError::Forbidden("unknown log origin"))?;

    let verified_log_sig_b64 = verify_log_checkpoint_signature(&parsed, log_vk)?;

    let floor = rt.min_tree_size_for(&parsed.origin);
    if floor > 0 && parsed.tree_size < floor {
        return Err(WitnessError::Unprocessable(
            "anti-rollback floor violation: checkpoint tree_size is below configured minimum",
        ));
    }

    if parsed.tree_size == 0 {
        let empty_root: [u8; 32] = Sha256::digest([]).into();
        if parsed.root_hash != empty_root {
            return Err(WitnessError::Unprocessable(
                "empty tree checkpoint must have SHA-256(\"\") root hash",
            ));
        }
    }

    // Fast path under shared read lock: handle idempotent replays, stale conflicts, and
    // same-size equivocations without acquiring the exclusive write lock or semaphore.
    {
        let state_read = rt.state.read().await;
        match state_read.logs.get(&parsed.origin) {
            None => {
                if parsed.old_size != 0 {
                    return Err(WitnessError::Conflict(0));
                }
                if !parsed.proof.is_empty() {
                    return Err(WitnessError::Unprocessable(
                        "initial checkpoint must have empty consistency proof",
                    ));
                }
            }
            Some(prev) => {
                if parsed.old_size != prev.tree_size || parsed.tree_size < prev.tree_size {
                    return Err(WitnessError::Conflict(prev.tree_size));
                }
                if parsed.tree_size == prev.tree_size {
                    if !parsed.proof.is_empty() {
                        return Err(WitnessError::Unprocessable(
                            "same-size checkpoint must have empty consistency proof",
                        ));
                    }
                    let prev_root_bytes = BASE64
                        .decode(prev.root_hash_b64.as_bytes())
                        .map_err(|_| WitnessError::Internal("corrupted witness state"))?;
                    let prev_root: [u8; 32] = prev_root_bytes
                        .try_into()
                        .map_err(|_| WitnessError::Internal("corrupted witness state"))?;
                    if parsed.root_hash != prev_root {
                        return Err(WitnessError::Unprocessable(
                            "equivocation detected: root hash mismatch at same tree size",
                        ));
                    }
                    drop(state_read);
                    return Ok(sign_c2sp_cosignature_v1(
                        &rt.witness_name,
                        &rt.signing_key,
                        &parsed.checkpoint_body,
                        now_sec,
                    ));
                }
            }
        }
    }

    let owned_permit = if acquire_permit {
        Some(
            rt.add_checkpoint_semaphore
                .clone()
                .try_acquire_owned()
                .map_err(|_| WitnessError::ServiceUnavailable("too many concurrent requests"))?,
        )
    } else {
        None
    };

    let state_lock = Arc::clone(&rt.state);
    let state_path = rt.persist_state_path();
    let persist_hook = Arc::clone(&rt.persist_hook);
    let origin = parsed.origin.clone();
    let old_size = parsed.old_size;
    let tree_size = parsed.tree_size;
    let root_hash = parsed.root_hash;
    let root_hash_b64 = parsed.root_hash_b64.clone();
    let proof = parsed.proof.clone();

    tokio::spawn(async move {
        let _permit = owned_permit;
        let mut state = state_lock.write().await;
        let stored = state.logs.get(&origin).cloned();

        match stored {
            None => {
                if old_size != 0 {
                    return Err(WitnessError::Conflict(0));
                }
                if !proof.is_empty() {
                    return Err(WitnessError::Unprocessable(
                        "initial checkpoint must have empty consistency proof",
                    ));
                }
                let mut next_state = state.clone();
                next_state.logs.insert(
                    origin.clone(),
                    LogStateEntry {
                        tree_size,
                        root_hash_b64: root_hash_b64.clone(),
                        log_signature_b64: Some(verified_log_sig_b64.clone()),
                    },
                );
                let persist_snapshot = next_state.clone();
                tokio::task::spawn_blocking(move || (persist_hook)(state_path, persist_snapshot))
                    .await
                    .map_err(|_| WitnessError::Internal("witness persistence task failed"))?
                    .map_err(|_| WitnessError::Internal("failed to persist witness state"))?;
                *state = next_state;
            }
            Some(prev) => {
                if old_size != prev.tree_size || tree_size < prev.tree_size {
                    return Err(WitnessError::Conflict(prev.tree_size));
                }
                let prev_root_bytes = BASE64
                    .decode(prev.root_hash_b64.as_bytes())
                    .map_err(|_| WitnessError::Internal("corrupted witness state"))?;
                let prev_root: [u8; 32] = prev_root_bytes
                    .try_into()
                    .map_err(|_| WitnessError::Internal("corrupted witness state"))?;

                if tree_size == prev.tree_size {
                    if !proof.is_empty() {
                        return Err(WitnessError::Unprocessable(
                            "same-size checkpoint must have empty consistency proof",
                        ));
                    }
                    if root_hash != prev_root {
                        return Err(WitnessError::Unprocessable(
                            "equivocation detected: root hash mismatch at same tree size",
                        ));
                    }
                } else {
                    if prev.tree_size == 0 {
                        if !proof.is_empty() {
                            return Err(WitnessError::Unprocessable(
                                "checkpoint from empty tree must have empty consistency proof",
                            ));
                        }
                        let empty_root: [u8; 32] = Sha256::digest([]).into();
                        if prev_root != empty_root {
                            return Err(WitnessError::Internal(
                                "corrupted empty-tree witness state",
                            ));
                        }
                    } else if !verify_rfc6962_consistency_proof(
                        prev.tree_size,
                        tree_size,
                        &prev_root,
                        &root_hash,
                        &proof,
                    ) {
                        return Err(WitnessError::Unprocessable(
                            "invalid RFC 6962 Merkle consistency proof",
                        ));
                    }
                    let mut next_state = state.clone();
                    next_state.logs.insert(
                        origin.clone(),
                        LogStateEntry {
                            tree_size,
                            root_hash_b64: root_hash_b64.clone(),
                            log_signature_b64: Some(verified_log_sig_b64.clone()),
                        },
                    );
                    let persist_snapshot = next_state.clone();
                    tokio::task::spawn_blocking(move || {
                        (persist_hook)(state_path, persist_snapshot)
                    })
                    .await
                    .map_err(|_| WitnessError::Internal("witness persistence task failed"))?
                    .map_err(|_| WitnessError::Internal("failed to persist witness state"))?;
                    *state = next_state;
                }
            }
        }

        Ok(())
    })
    .await
    .map_err(|_| WitnessError::Internal("witness commit task failed"))??;

    Ok(sign_c2sp_cosignature_v1(
        &rt.witness_name,
        &rt.signing_key,
        &parsed.checkpoint_body,
        now_sec,
    ))
}

fn verify_log_checkpoint_signature(
    parsed: &ParsedAddCheckpoint,
    log_vk: &VerifyingKey,
) -> Result<String, WitnessError> {
    if log_vk.is_weak() {
        return Err(WitnessError::Forbidden("weak log verifying key"));
    }
    let kid04 = c2sp_key_id(&parsed.origin, log_vk.as_bytes(), 0x04);
    let kid01 = c2sp_key_id(&parsed.origin, log_vk.as_bytes(), 0x01);

    for (name, raw) in &parsed.signatures {
        if name != &parsed.origin || raw.len() != 68 {
            continue;
        }
        let kid = &raw[..4];
        if kid != kid04 && kid != kid01 {
            continue;
        }
        let Ok(sig_arr): Result<[u8; 64], _> = raw[4..68].try_into() else {
            continue;
        };
        let sig = Signature::from_bytes(&sig_arr);
        if log_vk
            .verify_strict(parsed.checkpoint_body.as_bytes(), &sig)
            .is_ok()
        {
            return Ok(BASE64.encode(&sig_arr));
        }
    }
    Err(WitnessError::Unprocessable(
        "invalid primary log checkpoint signature",
    ))
}

fn verify_peer_log_entry_signature(
    origin: &str,
    entry: &LogStateEntry,
    log_vk: &VerifyingKey,
) -> bool {
    if entry.tree_size == 0 || log_vk.is_weak() {
        return false;
    }
    if BASE64
        .decode(entry.root_hash_b64.as_bytes())
        .map(|b| b.len() != 32)
        .unwrap_or(true)
    {
        return false;
    }
    let Some(sig_b64) = entry.log_signature_b64.as_deref() else {
        return false;
    };
    let Ok(sig_raw) = BASE64.decode(sig_b64.trim().as_bytes()) else {
        return false;
    };
    let Ok(sig_arr): Result<[u8; 64], _> = sig_raw.try_into() else {
        return false;
    };
    let sig = Signature::from_bytes(&sig_arr);
    let body = format!("{origin}\n{}\n{}\n", entry.tree_size, entry.root_hash_b64);
    log_vk.verify_strict(body.as_bytes(), &sig).is_ok()
}

fn read_regular_file_nofollow(path: &Path) -> std::io::Result<String> {
    use std::io::Read;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(O_NOFOLLOW_FLAG);
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "state file is not a regular file",
        ));
    }
    let mut out = String::new();
    file.take(4 * 1024 * 1024).read_to_string(&mut out)?;
    Ok(out)
}

pub fn sign_c2sp_cosignature_v1(
    witness_name: &str,
    signing_key: &SigningKey,
    checkpoint_body: &str,
    timestamp_sec: u64,
) -> String {
    let vk = signing_key.verifying_key();
    let kid = c2sp_key_id(witness_name, vk.as_bytes(), 0x04);
    let msg = format!("cosignature/v1\ntime {timestamp_sec}\n{checkpoint_body}");
    let sig = signing_key.sign(msg.as_bytes());
    let mut payload = Vec::with_capacity(4 + 8 + 64);
    payload.extend_from_slice(&kid);
    payload.extend_from_slice(&timestamp_sec.to_be_bytes());
    payload.extend_from_slice(&sig.to_bytes());
    format!("\u{2014} {witness_name} {}", BASE64.encode(&payload))
}

pub fn c2sp_key_id(name: &str, pubkey_32: &[u8; 32], key_type: u8) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update([b'\n', key_type]);
    h.update(pubkey_32);
    let digest = h.finalize();
    [digest[0], digest[1], digest[2], digest[3]]
}

fn parse_canonical_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if s.len() > 1 && s.starts_with('0') {
        return None;
    }
    s.parse::<u64>().ok()
}

fn hash_children(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0x01u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

pub fn verify_rfc6962_consistency_proof(
    first: u64,
    second: u64,
    first_root: &[u8; 32],
    second_root: &[u8; 32],
    proof: &[[u8; 32]],
) -> bool {
    if first == 0 {
        let empty_root: [u8; 32] = Sha256::digest([]).into();
        if first_root != &empty_root {
            return false;
        }
        if second == 0 {
            return proof.is_empty() && second_root == &empty_root;
        }
        return proof.is_empty();
    }
    if first > second {
        return false;
    }
    if first == second {
        return proof.is_empty() && first_root == second_root;
    }
    if proof.is_empty() {
        return false;
    }

    let mut fn_idx = first - 1;
    let mut sn_idx = second - 1;

    while (fn_idx & 1) == 1 {
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    let (mut fr, mut sr, start_idx) = if first.is_power_of_two() {
        (*first_root, *first_root, 0usize)
    } else {
        (proof[0], proof[0], 1usize)
    };

    for c in &proof[start_idx..] {
        if sn_idx == 0 {
            return false;
        }
        if (fn_idx & 1) == 1 || fn_idx == sn_idx {
            fr = hash_children(c, &fr);
            sr = hash_children(c, &sr);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn_idx >>= 1;
            }
        } else {
            sr = hash_children(&sr, c);
        }
        fn_idx >>= 1;
        sn_idx >>= 1;
    }

    sn_idx == 0 && &fr == first_root && &sr == second_root
}

pub fn load_or_generate_key_file(path: &Path) -> Result<[u8; 32], String> {
    use std::io::{Read, Write};

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("failed to create key dir: {e}"))?;
    }

    let mut create_opts = std::fs::OpenOptions::new();
    create_opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        create_opts.mode(0o600).custom_flags(O_NOFOLLOW_FLAG);
    }

    match create_opts.open(path) {
        Ok(mut f) => {
            let mut seed = Zeroizing::new([0u8; 32]);
            let write_res = (|| -> Result<(), String> {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    f.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(|e| format!("failed to set key file permissions: {e}"))?;
                }
                getrandom::fill(&mut *seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
                let encoded = Zeroizing::new(format!("{}\n", BASE64.encode(&*seed)).into_bytes());
                f.write_all(&encoded)
                    .map_err(|e| format!("failed to write key file: {e}"))?;
                f.sync_all()
                    .map_err(|e| format!("failed to sync key file: {e}"))?;
                drop(f);
                fsync_parent_dir(path)?;
                Ok(())
            })();
            if let Err(err) = write_res {
                let _ = std::fs::remove_file(path);
                return Err(err);
            }
            Ok(*seed)
        }
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
            let mut read_opts = std::fs::OpenOptions::new();
            read_opts.read(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                read_opts.custom_flags(O_NOFOLLOW_FLAG);
            }
            let mut f = read_opts
                .open(path)
                .map_err(|e| format!("failed to open key file {}: {e}", path.display()))?;
            let meta = f
                .metadata()
                .map_err(|e| format!("failed to stat key file {}: {e}", path.display()))?;
            if !meta.is_file() {
                return Err(format!("key file {} is not a regular file", path.display()));
            }
            let mut raw = Zeroizing::new(String::new());
            f.read_to_string(&mut raw)
                .map_err(|e| format!("failed to read key file {}: {e}", path.display()))?;
            parse_ed25519_seed_b64(&raw)
        }
        Err(e) => Err(format!("failed to create key file {}: {e}", path.display())),
    }
}

pub fn parse_ed25519_seed_b64(raw: &str) -> Result<[u8; 32], String> {
    let trimmed = raw.trim();
    let decoded = Zeroizing::new(
        BASE64
            .decode(trimmed.as_bytes())
            .map_err(|_| "Ed25519 key must be base64-encoded 32-byte seed".to_string())?,
    );
    if decoded.len() != 32 {
        return Err("Ed25519 key must decode to exactly 32 bytes".to_string());
    }
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&decoded);
    Ok(seed)
}

pub fn parse_pinned_logs_spec(spec: &str) -> Result<BTreeMap<String, [u8; 32]>, String> {
    let mut map = BTreeMap::new();
    for entry in spec.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (origin, pub_b64) = entry
            .split_once('|')
            .ok_or_else(|| format!("invalid log entry '{entry}', expected 'origin|pubkey_b64'"))?;
        let origin_trimmed = origin.trim();
        validate_c2sp_name(origin_trimmed)
            .map_err(|_| format!("invalid C2SP log origin '{origin_trimmed}'"))?;
        let pk_bytes = BASE64
            .decode(pub_b64.trim().as_bytes())
            .map_err(|_| format!("invalid base64 pubkey for origin '{origin_trimmed}'"))?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| format!("log pubkey for '{origin_trimmed}' must be 32 bytes"))?;
        map.insert(origin_trimmed.to_string(), arr);
    }
    Ok(map)
}

/// Parses `KT_WITNESS_MIN_TREE_SIZE` (either a single integer applying to all
/// pinned logs or semicolon-separated `origin=size` pairs).
pub fn parse_min_tree_sizes_spec(raw: &str) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BTreeMap::new();
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(out);
    }
    if let Ok(global_size) = trimmed.parse::<u64>() {
        out.insert("*".to_string(), global_size);
        return Ok(out);
    }
    for item in trimmed.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (origin, size_str) = item
            .split_once('=')
            .ok_or_else(|| format!("invalid min-tree-size entry '{item}' (expected origin=size)"))?;
        let origin = origin.trim();
        validate_c2sp_name(origin)
            .map_err(|_| format!("invalid log origin '{origin}' in min-tree-size"))?;
        let size = size_str
            .trim()
            .parse::<u64>()
            .map_err(|_| format!("invalid integer tree size in '{item}'"))?;
        out.insert(origin.to_string(), size);
    }
    Ok(out)
}

/// Outcome of fetching peer anti-rollback floor state over HTTP.
#[derive(Debug, Clone, Default)]
pub struct PeerFloorFetchReport {
    pub logs: BTreeMap<String, LogStateEntry>,
    pub responded_peers: usize,
}

/// Validates peer-floor startup configuration (M10):
/// - `--require-peer-floor` requires non-empty `peer_floor_urls`.
/// - Whenever `peer_floor_urls` is configured (with or without `--require-peer-floor`),
///   non-empty `pinned_peer_witnesses` (`KT_WITNESS_PEER_PUBKEYS`) is mandatory so
///   unauthenticated peer floor responses can never be accepted.
pub fn validate_peer_floor_config(
    peer_floor_urls: &[String],
    pinned_peer_witnesses: &BTreeMap<String, [u8; 32]>,
    require_peer_floor: bool,
) -> Result<(), String> {
    if require_peer_floor && peer_floor_urls.is_empty() {
        return Err(
            "--require-peer-floor / KT_WITNESS_REQUIRE_PEER_FLOOR requires --peer-floor-urls / KT_WITNESS_PEER_FLOOR_URLS"
                .to_string(),
        );
    }
    if !peer_floor_urls.is_empty() && pinned_peer_witnesses.is_empty() {
        return Err(
            "--peer-floor-urls / KT_WITNESS_PEER_FLOOR_URLS requires non-empty --peer-pubkeys / KT_WITNESS_PEER_PUBKEYS"
                .to_string(),
        );
    }
    Ok(())
}

/// Validates that a peer-floor fetch report covers every pinned log origin (M10).
/// Returns the list of missing pinned origins if any.
pub fn missing_peer_floor_origins(
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    report: &PeerFloorFetchReport,
) -> Vec<String> {
    pinned_logs
        .keys()
        .filter(|origin| !report.logs.contains_key(*origin))
        .cloned()
        .collect()
}

/// Enforces peer-floor coverage when `--require-peer-floor` is enabled.
pub fn validate_peer_floor_coverage(
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    report: &PeerFloorFetchReport,
    require_peer_floor: bool,
) -> Result<(), String> {
    if !require_peer_floor {
        return Ok(());
    }
    let missing = missing_peer_floor_origins(pinned_logs, report);
    if report.responded_peers == 0 || !missing.is_empty() {
        return Err(format!(
            "refusing startup: peer witness anti-rollback floor did not cover all pinned log origins (responded_peers={}, missing={missing:?})",
            report.responded_peers
        ));
    }
    Ok(())
}

async fn fetch_single_peer_floor(
    raw_url: &str,
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    pinned_peer_witnesses: &BTreeMap<String, [u8; 32]>,
    timeout: Duration,
) -> Option<Vec<(String, LogStateEntry)>> {
    let trimmed = raw_url.trim();
    let rest = trimmed.strip_prefix("http://")?;
    let (host_port, base_path) = match rest.split_once('/') {
        Some((hp, p)) => (hp, format!("/{p}")),
        None => (rest, "/pubkey".to_string()),
    };
    let mut nonce_bytes = [0u8; 16];
    getrandom::fill(&mut nonce_bytes).ok()?;
    let nonce_hex: String = nonce_bytes.iter().map(|b| format!("{b:02x}")).collect();
    let path = if base_path.contains('?') {
        format!("{base_path}&nonce={nonce_hex}")
    } else {
        format!("{base_path}?nonce={nonce_hex}")
    };
    tokio::time::timeout(timeout, async {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = TcpStream::connect(host_port).await.ok()?;
        let req = format!(
            "GET {path} HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        );
        stream.write_all(req.as_bytes()).await.ok()?;
        let mut buf = Vec::with_capacity(4096);
        stream.take(256 * 1024).read_to_end(&mut buf).await.ok()?;
        let text = String::from_utf8(buf).ok()?;
        let (head, body) = text.split_once("\r\n\r\n")?;
        if !head.starts_with("HTTP/1.1 200") && !head.starts_with("HTTP/1.0 200") {
            return None;
        }
        let json: serde_json::Value = serde_json::from_str(body).ok()?;
        let logs_obj = json.get("logs")?.as_object()?;
        let mut raw_logs_map: BTreeMap<String, LogStateEntry> = BTreeMap::new();
        for (origin, val) in logs_obj {
            if let Ok(entry) = serde_json::from_value::<LogStateEntry>(val.clone()) {
                raw_logs_map.insert(origin.clone(), entry);
            }
        }
        // When peer witness keys are pinned, require a fresh nonce-bound Ed25519
        // signature from a pinned peer witness over the full peer floor payload
        // so neither the log operator nor an on-path MITM can spoof or replay a
        // stale lower tree size.
        if !pinned_peer_witnesses.is_empty() {
            let peer_name = json.get("witness_name").and_then(|v| v.as_str())?;
            let echoed_nonce = json.get("peer_floor_nonce").and_then(|v| v.as_str())?;
            if echoed_nonce != nonce_hex {
                return None;
            }
            let pk_bytes = pinned_peer_witnesses.get(peer_name)?;
            let peer_vk = VerifyingKey::from_bytes(pk_bytes).ok()?;
            if peer_vk.is_weak() {
                return None;
            }
            let sig_b64 = json
                .get("peer_floor_signature_b64")
                .and_then(|v| v.as_str())?;
            let sig_raw = BASE64.decode(sig_b64.trim().as_bytes()).ok()?;
            let sig_arr: [u8; 64] = sig_raw.try_into().ok()?;
            let sig = Signature::from_bytes(&sig_arr);
            let payload =
                peer_floor_signing_payload_with_nonce(peer_name, &raw_logs_map, Some(&nonce_hex));
            peer_vk.verify_strict(payload.as_bytes(), &sig).ok()?;
        }
        let mut entries = Vec::new();
        for (origin, entry) in raw_logs_map {
            let Some(pk_bytes) = pinned_logs.get(&origin) else {
                continue;
            };
            let Ok(log_vk) = VerifyingKey::from_bytes(pk_bytes) else {
                continue;
            };
            if verify_peer_log_entry_signature(&origin, &entry, &log_vk) {
                entries.push((origin, entry));
            }
        }
        if !pinned_logs.is_empty() && entries.is_empty() {
            return None;
        }
        Some(entries)
    })
    .await
    .ok()
    .flatten()
}

/// Fetches `/pubkey` JSON over HTTP (e.g., over the encrypted WireGuard mesh)
/// from peer `kt-witness` nodes with bounded retries so early-boot WireGuard
/// handshake latency does not silently bypass anti-rollback floor enforcement.
pub async fn fetch_peer_floor_logs_with_retries(
    peer_urls: &[String],
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    timeout: Duration,
    max_attempts: usize,
    retry_delay: Duration,
) -> PeerFloorFetchReport {
    let empty_peers = BTreeMap::new();
    fetch_peer_floor_logs_with_witness_keys(
        peer_urls,
        pinned_logs,
        &empty_peers,
        timeout,
        max_attempts,
        retry_delay,
    )
    .await
}

pub async fn fetch_peer_floor_logs_with_witness_keys(
    peer_urls: &[String],
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    pinned_peer_witnesses: &BTreeMap<String, [u8; 32]>,
    timeout: Duration,
    max_attempts: usize,
    retry_delay: Duration,
) -> PeerFloorFetchReport {
    let attempts = max_attempts.max(1);
    let mut report = PeerFloorFetchReport::default();

    for attempt in 0..attempts {
        let mut merged: BTreeMap<String, LogStateEntry> = BTreeMap::new();
        let mut responded_peers = 0usize;

        for raw_url in peer_urls {
            if let Some(entries) =
                fetch_single_peer_floor(raw_url, pinned_logs, pinned_peer_witnesses, timeout).await
            {
                responded_peers += 1;
                for (origin, entry) in entries {
                    match merged.get(&origin) {
                        Some(cur) if cur.tree_size >= entry.tree_size => {}
                        _ => {
                            merged.insert(origin, entry);
                        }
                    }
                }
            }
        }

        if responded_peers > 0 {
            report.logs = merged;
            report.responded_peers = responded_peers;
            return report;
        }

        if attempt + 1 < attempts && !retry_delay.is_zero() {
            tokio::time::sleep(retry_delay).await;
        }
    }

    report
}

/// Fetches `/pubkey` JSON over HTTP (e.g., over the encrypted WireGuard mesh)
/// from peer `kt-witness` nodes and merges the highest observed `LogStateEntry`
/// per pinned log origin to prevent host disk snapshot rollback amnesia.
pub async fn fetch_peer_floor_logs(
    peer_urls: &[String],
    pinned_logs: &BTreeMap<String, [u8; 32]>,
    timeout: Duration,
) -> BTreeMap<String, LogStateEntry> {
    fetch_peer_floor_logs_with_retries(peer_urls, pinned_logs, timeout, 1, Duration::ZERO)
        .await
        .logs
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_sign_log_note(
        origin: &str,
        tree_size: u64,
        root: &[u8; 32],
        log_sk: &SigningKey,
    ) -> String {
        let body = format!("{origin}\n{tree_size}\n{}\n", BASE64.encode(root));
        let kid = c2sp_key_id(origin, log_sk.verifying_key().as_bytes(), 0x04);
        let sig = log_sk.sign(body.as_bytes());
        let mut raw = Vec::with_capacity(68);
        raw.extend_from_slice(&kid);
        raw.extend_from_slice(&sig.to_bytes());
        format!("{body}\n\u{2014} {origin} {}\n", BASE64.encode(&raw))
    }

    fn test_add_req(old_size: u64, proof: &[[u8; 32]], note: &str) -> String {
        let mut out = format!("old {old_size}\n");
        for h in proof {
            out.push_str(&BASE64.encode(h));
            out.push('\n');
        }
        out.push('\n');
        out.push_str(note);
        out
    }

    #[tokio::test]
    async fn r3_w3_07_empty_tree_rejects_non_empty_sha256_root() {
        let origin = "elektrine.com/kt/r3w307";
        let log_sk = SigningKey::from_bytes(&[0x31u8; 32]);
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.to_string(), *log_sk.verifying_key().as_bytes());

        let rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "witness-test.elektrine.com".to_string(),
            signing_seed: [0x32u8; 32],
            pinned_logs: pinned,
            state_file: None,
        })
        .unwrap();

        let bad_root = [0xABu8; 32];
        let bad_note = test_sign_log_note(origin, 0, &bad_root, &log_sk);
        let res =
            process_add_checkpoint(&rt, &test_add_req(0, &[], &bad_note), 1_763_900_000).await;
        assert!(
            matches!(res, Err(WitnessError::Unprocessable(_))),
            "tree_size == 0 with non-empty root must fail with Unprocessable (422), got: {res:?}"
        );

        let empty_root: [u8; 32] = Sha256::digest([]).into();
        let good_note = test_sign_log_note(origin, 0, &empty_root, &log_sk);
        let ok_res =
            process_add_checkpoint(&rt, &test_add_req(0, &[], &good_note), 1_763_900_010).await;
        assert!(
            ok_res.is_ok(),
            "tree_size == 0 with SHA-256(\"\") root must succeed"
        );
    }

    #[tokio::test]
    async fn r3_w3_07_timeout_during_persistence_keeps_ram_and_disk_consistent() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let origin = "elektrine.com/kt/r3w307-timeout";
        let log_sk = SigningKey::from_bytes(&[0x41u8; 32]);
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.to_string(), *log_sk.verifying_key().as_bytes());

        let state_path = std::env::temp_dir().join(format!(
            "kt-witness-r3-w3-07-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&state_path);

        let rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "witness-timeout.elektrine.com".to_string(),
            signing_seed: [0x42u8; 32],
            pinned_logs: pinned,
            state_file: Some(state_path.clone()),
        })
        .unwrap();
        let rt = WitnessRuntime::with_persist_hook(
            rt,
            Arc::new(|path, snapshot| {
                std::thread::sleep(Duration::from_millis(120));
                persist_state_to_path(path, &snapshot)
            }),
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let app = build_router_with_timeout(Arc::clone(&rt), Duration::from_millis(25));
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let root_a = [0x11u8; 32];
        let body_a = test_add_req(0, &[], &test_sign_log_note(origin, 1, &root_a, &log_sk));
        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                format!(
                    "POST /add-checkpoint HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body_a}",
                    body_a.len()
                )
                .as_bytes(),
            )
            .await
            .unwrap();
        client.flush().await.unwrap();

        let mut resp = String::new();
        client.read_to_string(&mut resp).await.unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 408 "),
            "expected HTTP 408 Request Timeout, got: {resp:?}"
        );

        // MED-14: permit must still be held by the in-flight spawned commit task until persistence completes
        assert_eq!(
            rt.checkpoint_semaphore().available_permits(),
            MAX_CONCURRENT_ADD_CHECKPOINT - 1,
            "owned semaphore permit must remain held by detached commit task after HTTP 408"
        );

        tokio::time::sleep(Duration::from_millis(200)).await;
        assert_eq!(
            rt.checkpoint_semaphore().available_permits(),
            MAX_CONCURRENT_ADD_CHECKPOINT,
            "owned semaphore permit must be released once commit task completes"
        );

        let disk_raw = std::fs::read_to_string(&state_path).expect("state persisted to disk");
        let disk_state: PersistedWitnessState = serde_json::from_str(&disk_raw).unwrap();
        let ram_entry = rt.state.read().await.logs.get(origin).cloned();
        let disk_entry = disk_state.logs.get(origin).cloned();
        assert_eq!(ram_entry, disk_entry);
        assert_eq!(ram_entry.unwrap().tree_size, 1);

        let root_b = [0x22u8; 32];
        let note_b = test_sign_log_note(origin, 1, &root_b, &log_sk);
        assert_eq!(
            process_add_checkpoint(&rt, &test_add_req(0, &[], &note_b), 1_763_900_100).await,
            Err(WitnessError::Conflict(1))
        );
        assert!(matches!(
            process_add_checkpoint(&rt, &test_add_req(1, &[], &note_b), 1_763_900_101).await,
            Err(WitnessError::Unprocessable(_))
        ));

        let _ = std::fs::remove_file(&state_path);
    }

    #[test]
    fn med20_consistency_proof_first_zero_requires_empty_root_hash() {
        let empty_root: [u8; 32] = Sha256::digest([]).into();
        let bogus_root = [0xAAu8; 32];
        let other_root = [0xBBu8; 32];

        assert!(verify_rfc6962_consistency_proof(
            0,
            0,
            &empty_root,
            &empty_root,
            &[]
        ));
        assert!(!verify_rfc6962_consistency_proof(
            0,
            0,
            &empty_root,
            &bogus_root,
            &[]
        ));
        assert!(!verify_rfc6962_consistency_proof(
            0,
            5,
            &bogus_root,
            &other_root,
            &[]
        ));
        assert!(verify_rfc6962_consistency_proof(
            0,
            5,
            &empty_root,
            &other_root,
            &[]
        ));
        assert!(!verify_rfc6962_consistency_proof(
            0,
            5,
            &empty_root,
            &other_root,
            &[bogus_root]
        ));
    }

    #[test]
    fn low10_strict_c2sp_parsing_and_witness_name_validation() {
        let origin = "elektrine.com/kt/low10";
        let log_sk = SigningKey::from_bytes(&[0x51u8; 32]);
        let root = [0x12u8; 32];

        // witness_name forbidding '+'
        assert!(
            WitnessRuntime::new(WitnessConfig {
                witness_name: "bad+name.elektrine.com".to_string(),
                signing_seed: [0x52u8; 32],
                pinned_logs: BTreeMap::new(),
                state_file: None,
            })
            .is_err()
        );

        let good = test_add_req(0, &[], &test_sign_log_note(origin, 1, &root, &log_sk));
        assert!(parse_add_checkpoint(&good).is_ok());

        // CRLF rejected
        let crlf = good.replace('\n', "\r\n");
        assert!(parse_add_checkpoint(&crlf).is_err());

        // "-- " signature prefix rejected
        let ascii_dash = good.replace('\u{2014}', "--");
        assert!(parse_add_checkpoint(&ascii_dash).is_err());

        // Blank line inside signature block rejected
        let blank_sig = format!("{good}\n");
        assert!(parse_add_checkpoint(&blank_sig).is_err());

        // Control character in extension line rejected
        let body_ctrl = format!("{origin}\n1\n{}\next\x07line\n", BASE64.encode(&root));
        let kid = c2sp_key_id(origin, log_sk.verifying_key().as_bytes(), 0x04);
        let sig = log_sk.sign(body_ctrl.as_bytes());
        let mut raw = Vec::with_capacity(68);
        raw.extend_from_slice(&kid);
        raw.extend_from_slice(&sig.to_bytes());
        let note_ctrl = format!("{body_ctrl}\n\u{2014} {origin} {}\n", BASE64.encode(&raw));
        assert!(parse_add_checkpoint(&test_add_req(0, &[], &note_ctrl)).is_err());

        // Extension line starting with "-- " rejected
        let body_dash = format!("{origin}\n1\n{}\n-- spoof\n", BASE64.encode(&root));
        let sig2 = log_sk.sign(body_dash.as_bytes());
        let mut raw2 = Vec::with_capacity(68);
        raw2.extend_from_slice(&kid);
        raw2.extend_from_slice(&sig2.to_bytes());
        let note_dash = format!("{body_dash}\n\u{2014} {origin} {}\n", BASE64.encode(&raw2));
        assert!(parse_add_checkpoint(&test_add_req(0, &[], &note_dash)).is_err());
    }

    #[tokio::test]
    async fn med14_idempotent_replay_does_not_take_write_lock() {
        let origin = "elektrine.com/kt/med14-replay";
        let log_sk = SigningKey::from_bytes(&[0x61u8; 32]);
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.to_string(), *log_sk.verifying_key().as_bytes());

        let rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "witness-med14.elektrine.com".to_string(),
            signing_seed: [0x62u8; 32],
            pinned_logs: pinned,
            state_file: None,
        })
        .unwrap();

        let root = [0x33u8; 32];
        let note = test_sign_log_note(origin, 1, &root, &log_sk);
        process_add_checkpoint(&rt, &test_add_req(0, &[], &note), 1_763_900_000)
            .await
            .unwrap();

        // Hold a shared read guard; if replay tried to acquire write(), this would deadlock!
        let _read_guard = rt.state.read().await;
        let replay = tokio::time::timeout(
            Duration::from_millis(200),
            process_add_checkpoint(&rt, &test_add_req(1, &[], &note), 1_763_900_010),
        )
        .await
        .expect("idempotent replay must complete under read lock without waiting for write lock")
        .expect("idempotent replay must succeed");
        assert!(replay.starts_with("\u{2014} witness-med14.elektrine.com "));
    }

    #[cfg(unix)]
    #[test]
    fn med19_load_or_generate_key_file_atomic_and_rejects_symlink() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!(
            "kt-witness-med19-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();

        let key_path = dir.join("witness.key");
        let seed1 = load_or_generate_key_file(&key_path).unwrap();
        let mode = std::fs::metadata(&key_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let seed2 = load_or_generate_key_file(&key_path).unwrap();
        assert_eq!(seed1, seed2);

        let symlink_path = dir.join("symlink.key");
        std::os::unix::fs::symlink(&key_path, &symlink_path).unwrap();
        assert!(
            load_or_generate_key_file(&symlink_path).is_err(),
            "load_or_generate_key_file must refuse to follow symlinks"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn attestation_endpoint_binds_witness_pubkey_via_sha512_report_data() {
        let mut pinned = BTreeMap::new();
        pinned.insert("elektrine.com/kt/v1".to_string(), [0x11u8; 32]);
        let mut rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "witness-ca.elektrine.com".to_string(),
            signing_seed: [0x22u8; 32],
            pinned_logs: pinned,
            state_file: None,
        })
        .unwrap();
        let fake_report = BASE64.encode(&[0xABu8; 1184]);
        Arc::get_mut(&mut rt).unwrap().sev_snp_report_b64 = Some(fake_report.clone());

        let pk_b64 = rt.public_key_b64();
        let expected_rd = attestation_report_data("witness-ca.elektrine.com", &pk_b64);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(rt)).await;
        });

        let mut stream = TcpStream::connect(addr).await.unwrap();
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(b"GET /attestation HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).await.unwrap();
        server.abort();

        let body = resp.split("\r\n\r\n").nth(1).unwrap();
        let json: serde_json::Value = serde_json::from_str(body).unwrap();
        assert_eq!(json["version"], "kt-witness-attest-v1");
        assert_eq!(json["witness_name"], "witness-ca.elektrine.com");
        assert_eq!(json["public_key_b64"], pk_b64);
        assert_eq!(json["report_data_sha512_hex"], HEXLOWER.encode(&expected_rd));
        assert_eq!(json["sev_snp_report_present"], true);
        assert_eq!(json["sev_snp_report"], fake_report);
        assert_eq!(json["ram_only"], true);
    }

    #[test]
    fn ram_only_detects_tmpfs_and_uki_volatile_overlay_mounts() {
        let uki_mounts = "\
/dev/loop0 / squashfs ro,relatime 0 0
tmpfs /.uki tmpfs rw,nosuid,nodev,noexec,mode=700 0 0
overlay /var overlay rw,nosuid,nodev,noexec,lowerdir=/newroot/var,upperdir=/newroot/.uki/rw/var/upper,workdir=/newroot/.uki/rw/var/work 0 0
tmpfs /run tmpfs rw,nosuid,nodev 0 0
";
        assert!(is_state_ram_only(None));
        assert!(is_path_on_volatile_mount(
            Path::new("/var/lib/kt-witness/state.json"),
            uki_mounts
        ));
        assert!(is_path_on_volatile_mount(
            Path::new("/run/kt-witness/state.json"),
            uki_mounts
        ));

        let disk_mounts = "\
/dev/vda1 / ext4 rw,relatime 0 0
overlay /var overlay rw,lowerdir=/ro/var,upperdir=/var-upper/upper,workdir=/var-upper/work 0 0
";
        assert!(!is_path_on_volatile_mount(
            Path::new("/var/lib/kt-witness/state.json"),
            disk_mounts
        ));
    }

    #[tokio::test]
    async fn anti_rollback_floor_and_peer_seeding_reject_downgraded_or_missing_state() {
        let log_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let origin = "elektrine.com/kt/v1".to_string();
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.clone(), log_key.verifying_key().to_bytes());

        // 1. Missing state fails closed when require_existing_state is enabled.
        let missing_path = std::env::temp_dir().join(format!(
            "kt-witness-missing-{}.json",
            std::process::id()
        ));
        let _ = std::fs::remove_file(&missing_path);
        let err = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-bg.elektrine.com".to_string(),
                signing_seed: [0x33u8; 32],
                pinned_logs: pinned.clone(),
                state_file: Some(missing_path.clone()),
            },
            AntiRollbackPolicy {
                min_tree_sizes: BTreeMap::new(),
                require_existing_state: true,
                peer_floor_logs: BTreeMap::new(),
            },
        )
        .err()
        .expect("missing state must fail closed");
        assert!(err.contains("missing"));

        // 2. Peer floor seeding prevents amnesia/rollback after state deletion (and rejects unsigned/forged peers).
        let peer_root = [0x99u8; 32];
        let peer_root_b64 = BASE64.encode(&peer_root);
        let peer_body = format!("{origin}\n42\n{peer_root_b64}\n");
        let peer_log_sig = BASE64.encode(&log_key.sign(peer_body.as_bytes()).to_bytes());
        let peer_rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "witness-nl.elektrine.com".to_string(),
            signing_seed: [0x44u8; 32],
            pinned_logs: pinned.clone(),
            state_file: None,
        })
        .unwrap();
        {
            let mut st = peer_rt.state.write().await;
            st.logs.insert(
                origin.clone(),
                LogStateEntry {
                    tree_size: 42,
                    root_hash_b64: peer_root_b64,
                    log_signature_b64: Some(peer_log_sig),
                },
            );
        }
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(peer_rt)).await;
        });
        let peer_floors = fetch_peer_floor_logs(
            &[format!("http://{peer_addr}/pubkey")],
            &pinned,
            Duration::from_secs(2),
        )
        .await;
        peer_srv.abort();
        assert_eq!(peer_floors.get(&origin).unwrap().tree_size, 42);

        let rt = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-bg.elektrine.com".to_string(),
                signing_seed: [0x33u8; 32],
                pinned_logs: pinned,
                state_file: None,
            },
            AntiRollbackPolicy {
                min_tree_sizes: parse_min_tree_sizes_spec("elektrine.com/kt/v1=10").unwrap(),
                require_existing_state: false,
                peer_floor_logs: peer_floors,
            },
        )
        .unwrap();
        assert_eq!(rt.min_tree_size_for(&origin), 42);

        // Attempting to cosign a rolled-back tree size (e.g. size=5) must fail with Unprocessable.
        let forged_root = [0x11u8; 32];
        let body = format!("{origin}\n5\n{}\n", BASE64.encode(&forged_root));
        let log_sig = log_key.sign(body.as_bytes());
        let log_kid = c2sp_key_id(&origin, log_key.verifying_key().as_bytes(), 0x01);
        let mut sig_payload = Vec::with_capacity(68);
        sig_payload.extend_from_slice(&log_kid);
        sig_payload.extend_from_slice(&log_sig.to_bytes());
        let req_text = format!(
            "old 0\n\n{body}\n\u{2014} {origin} {}\n",
            BASE64.encode(&sig_payload)
        );
        let res = process_add_checkpoint(&rt, &req_text, 1_700_000_000).await;
        assert_eq!(
            res,
            Err(WitnessError::Unprocessable(
                "anti-rollback floor violation: checkpoint tree_size is below configured minimum"
            ))
        );
    }

    #[tokio::test]
    async fn fetch_peer_floor_logs_with_retries_reports_unreachable_vs_reachable_peers() {
        let origin = "elektrine.com/kt/v1".to_string();
        let log_key = SigningKey::from_bytes(&[0x55u8; 32]);
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.clone(), *log_key.verifying_key().as_bytes());

        // Bind then drop a local port so connect fails immediately.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);

        let unreachable = fetch_peer_floor_logs_with_retries(
            &[format!("http://{closed_addr}/pubkey")],
            &pinned,
            Duration::from_millis(200),
            2,
            Duration::from_millis(10),
        )
        .await;
        assert_eq!(unreachable.responded_peers, 0);
        assert!(unreachable.logs.is_empty());

        let peer_rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "peer-retry.elektrine.com".to_string(),
            signing_seed: [0x66u8; 32],
            pinned_logs: pinned.clone(),
            state_file: None,
        })
        .unwrap();
        let peer_root_b64 = BASE64.encode(&[0x77u8; 32]);
        let peer_body = format!("{origin}\n77\n{peer_root_b64}\n");
        let peer_log_sig = BASE64.encode(&log_key.sign(peer_body.as_bytes()).to_bytes());
        {
            let mut st = peer_rt.state.write().await;
            st.logs.insert(
                origin.clone(),
                LogStateEntry {
                    tree_size: 77,
                    root_hash_b64: peer_root_b64,
                    log_signature_b64: Some(peer_log_sig),
                },
            );
        }
        // Also verify an unsigned/empty peer cannot satisfy peer floor seeding or poison height.
        let rogue_rt = WitnessRuntime::new(WitnessConfig {
            witness_name: "peer-rogue.elektrine.com".to_string(),
            signing_seed: [0x88u8; 32],
            pinned_logs: pinned.clone(),
            state_file: None,
        })
        .unwrap();
        {
            let mut st = rogue_rt.state.write().await;
            st.logs.insert(
                origin.clone(),
                LogStateEntry {
                    tree_size: u64::MAX,
                    root_hash_b64: BASE64.encode(&[0x00u8; 32]),
                    log_signature_b64: None,
                },
            );
        }
        let rogue_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rogue_addr = rogue_listener.local_addr().unwrap();
        let rogue_srv = tokio::spawn(async move {
            let _ = axum::serve(rogue_listener, build_router(rogue_rt)).await;
        });
        let rogue_res = fetch_peer_floor_logs_with_retries(
            &[format!("http://{rogue_addr}/pubkey")],
            &pinned,
            Duration::from_secs(1),
            1,
            Duration::ZERO,
        )
        .await;
        rogue_srv.abort();
        assert_eq!(rogue_res.responded_peers, 0);
        assert!(rogue_res.logs.is_empty());
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = listener.local_addr().unwrap();
        let peer_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, build_router(peer_rt)).await;
        });

        let reachable = fetch_peer_floor_logs_with_retries(
            &[
                format!("http://{closed_addr}/pubkey"),
                format!("http://{peer_addr}/pubkey"),
            ],
            &pinned,
            Duration::from_secs(1),
            2,
            Duration::from_millis(10),
        )
        .await;
        peer_srv.abort();
        assert_eq!(reachable.responded_peers, 1);
        assert_eq!(reachable.logs.get(&origin).unwrap().tree_size, 77);
    }

    #[test]
    fn m9_startup_rejects_missing_or_rolled_back_state_under_static_floor_and_peer_equivocation() {
        let log_key = SigningKey::from_bytes(&[0x71u8; 32]);
        let origin = "elektrine.com/kt/m9".to_string();
        let mut pinned = BTreeMap::new();
        pinned.insert(origin.clone(), *log_key.verifying_key().as_bytes());

        // 1. Static floor > 0 with missing local state and no peer entry -> fail closed
        let err_missing = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-m9.elektrine.com".to_string(),
                signing_seed: [0x72u8; 32],
                pinned_logs: pinned.clone(),
                state_file: None,
            },
            AntiRollbackPolicy {
                min_tree_sizes: parse_min_tree_sizes_spec("elektrine.com/kt/m9=25").unwrap(),
                require_existing_state: false,
                peer_floor_logs: BTreeMap::new(),
            },
        )
        .err()
        .expect("missing state under static floor must fail closed");
        assert!(err_missing.contains("missing persisted state"), "got: {err_missing}");

        // 2. Static floor > 0 with local state below floor -> fail closed
        let state_path = std::env::temp_dir().join(format!(
            "kt-witness-m9-{}-{}.json",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root_a_b64 = BASE64.encode(&[0xAAu8; 32]);
        let root_b_b64 = BASE64.encode(&[0xBBu8; 32]);
        let mut persisted = PersistedWitnessState::default();
        persisted.logs.insert(
            origin.clone(),
            LogStateEntry {
                tree_size: 10,
                root_hash_b64: root_a_b64.clone(),
                log_signature_b64: None,
            },
        );
        persist_state_to_path(Some(state_path.clone()), &persisted).unwrap();

        let err_below = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-m9.elektrine.com".to_string(),
                signing_seed: [0x72u8; 32],
                pinned_logs: pinned.clone(),
                state_file: Some(state_path.clone()),
            },
            AntiRollbackPolicy {
                min_tree_sizes: parse_min_tree_sizes_spec("elektrine.com/kt/m9=25").unwrap(),
                require_existing_state: false,
                peer_floor_logs: BTreeMap::new(),
            },
        )
        .err()
        .expect("state below static floor must fail closed");
        assert!(err_below.contains("< configured static min_tree_size floor"), "got: {err_below}");

        // 3. Local state at same tree_size as verified peer but different root_hash -> fail closed (equivocation)
        let peer_body = format!("{origin}\n10\n{root_b_b64}\n");
        let peer_sig = BASE64.encode(&log_key.sign(peer_body.as_bytes()).to_bytes());
        let mut peer_floors = BTreeMap::new();
        peer_floors.insert(
            origin.clone(),
            LogStateEntry {
                tree_size: 10,
                root_hash_b64: root_b_b64,
                log_signature_b64: Some(peer_sig),
            },
        );
        let err_equiv = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-m9.elektrine.com".to_string(),
                signing_seed: [0x72u8; 32],
                pinned_logs: pinned.clone(),
                state_file: Some(state_path.clone()),
            },
            AntiRollbackPolicy {
                min_tree_sizes: BTreeMap::new(),
                require_existing_state: false,
                peer_floor_logs: peer_floors,
            },
        )
        .err()
        .expect("root mismatch at same tree_size must fail closed");
        assert!(err_equiv.contains("equivocation detected"), "got: {err_equiv}");

        // 4. Local state matching static floor succeeds
        let ok_rt = WitnessRuntime::new_with_anti_rollback(
            WitnessConfig {
                witness_name: "witness-m9.elektrine.com".to_string(),
                signing_seed: [0x72u8; 32],
                pinned_logs: pinned,
                state_file: Some(state_path.clone()),
            },
            AntiRollbackPolicy {
                min_tree_sizes: parse_min_tree_sizes_spec("elektrine.com/kt/m9=10").unwrap(),
                require_existing_state: false,
                peer_floor_logs: BTreeMap::new(),
            },
        );
        assert!(
            ok_rt.is_ok(),
            "state meeting static floor should succeed: {:?}",
            ok_rt.err()
        );

        let _ = std::fs::remove_file(&state_path);
    }

    #[test]
    fn m10_peer_floor_requires_peer_pubkeys_and_full_origin_coverage() {
        let urls = vec!["http://100.64.0.2:8090/pubkey".to_string()];
        let empty_peers = BTreeMap::new();
        let mut valid_peers = BTreeMap::new();
        valid_peers.insert("peer-a.elektrine.com".to_string(), [0x11u8; 32]);

        // Even without require_peer_floor, peer_floor_urls with empty peer pubkeys must fail closed.
        let err = validate_peer_floor_config(&urls, &empty_peers, false).unwrap_err();
        assert!(err.contains("KT_WITNESS_PEER_PUBKEYS"), "got: {err}");
        assert!(validate_peer_floor_config(&urls, &valid_peers, false).is_ok());
        assert!(validate_peer_floor_config(&[], &empty_peers, false).is_ok());
        assert!(validate_peer_floor_config(&[], &valid_peers, true).is_err());

        // When require_peer_floor is enabled, peer_logs must cover ALL pinned origins.
        let mut pinned = BTreeMap::new();
        pinned.insert("elektrine.com/kt/v1".to_string(), [0x01u8; 32]);
        pinned.insert("elektrine.com/kt/v2".to_string(), [0x02u8; 32]);

        let mut partial_logs = BTreeMap::new();
        partial_logs.insert(
            "elektrine.com/kt/v1".to_string(),
            LogStateEntry {
                tree_size: 5,
                root_hash_b64: BASE64.encode(&[0xAAu8; 32]),
                log_signature_b64: None,
            },
        );
        let partial_report = PeerFloorFetchReport {
            logs: partial_logs.clone(),
            responded_peers: 1,
        };
        let cov_err = validate_peer_floor_coverage(&pinned, &partial_report, true).unwrap_err();
        assert!(cov_err.contains("elektrine.com/kt/v2"), "got: {cov_err}");

        let mut full_logs = partial_logs;
        full_logs.insert(
            "elektrine.com/kt/v2".to_string(),
            LogStateEntry {
                tree_size: 3,
                root_hash_b64: BASE64.encode(&[0xBBu8; 32]),
                log_signature_b64: None,
            },
        );
        let full_report = PeerFloorFetchReport {
            logs: full_logs,
            responded_peers: 1,
        };
        assert!(validate_peer_floor_coverage(&pinned, &full_report, true).is_ok());
    }
}
