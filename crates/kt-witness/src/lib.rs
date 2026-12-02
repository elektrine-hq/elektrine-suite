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
use sha2::{Digest, Sha256};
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct LogStateEntry {
    pub tree_size: u64,
    pub root_hash_b64: String,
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

pub struct WitnessRuntime {
    pub witness_name: String,
    pub signing_key: SigningKey,
    pub verifying_key: VerifyingKey,
    pub pinned_logs: BTreeMap<String, VerifyingKey>,
    pub state_file: Option<PathBuf>,
    pub state: Arc<RwLock<PersistedWitnessState>>,
    add_checkpoint_semaphore: Semaphore,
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
        if config.witness_name.trim().is_empty()
            || config.witness_name.contains('\n')
            || config.witness_name.contains(' ')
        {
            return Err("witness_name must be a non-empty C2SP name without spaces".into());
        }
        let signing_key = SigningKey::from_bytes(&config.signing_seed);
        let verifying_key = signing_key.verifying_key();

        let mut pinned_logs = BTreeMap::new();
        for (origin, pk_bytes) in &config.pinned_logs {
            let vk = VerifyingKey::from_bytes(pk_bytes)
                .map_err(|_| format!("invalid Ed25519 log public key for origin {origin}"))?;
            pinned_logs.insert(origin.clone(), vk);
        }

        let initial_state = if let Some(ref path) = config.state_file {
            if path.exists() {
                let raw = std::fs::read_to_string(path)
                    .map_err(|e| format!("failed to read state file {}: {e}", path.display()))?;
                serde_json::from_str::<PersistedWitnessState>(&raw)
                    .map_err(|e| format!("failed to parse state file {}: {e}", path.display()))?
            } else {
                PersistedWitnessState::default()
            }
        } else {
            PersistedWitnessState::default()
        };

        Ok(Arc::new(Self {
            witness_name: config.witness_name.clone(),
            signing_key,
            verifying_key,
            pinned_logs,
            state_file: config.state_file.clone(),
            state: Arc::new(RwLock::new(initial_state)),
            add_checkpoint_semaphore: Semaphore::new(MAX_CONCURRENT_ADD_CHECKPOINT),
            persist_hook: Arc::new(|path, snapshot| persist_state_to_path(path, &snapshot)),
        }))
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
    {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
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
    }
    std::fs::rename(&tmp_path, path)
        .map_err(|e| format!("failed to atomically replace state file: {e}"))?;
    Ok(())
}

pub fn build_router(runtime: Arc<WitnessRuntime>) -> Router {
    build_router_with_timeout(runtime, DEFAULT_REQUEST_TIMEOUT)
}

pub fn build_router_with_timeout(runtime: Arc<WitnessRuntime>, req_timeout: Duration) -> Router {
    Router::new()
        .route("/add-checkpoint", post(handle_add_checkpoint))
        .route("/pubkey", get(handle_pubkey))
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
    read_sleep: Option<Pin<Box<Sleep>>>,
    write_sleep: Option<Pin<Box<Sleep>>>,
}

impl DeadlineTcpStream {
    fn new(inner: TcpStream, permit: OwnedSemaphorePermit, io_timeout: Duration) -> Self {
        Self {
            inner,
            _permit: permit,
            io_timeout,
            read_sleep: None,
            write_sleep: None,
        }
    }
}

impl AsyncRead for DeadlineTcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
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
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct BoundedListener {
    inner: TcpListener,
    conn_sem: Arc<Semaphore>,
    io_timeout: Duration,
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
                        DeadlineTcpStream::new(stream, permit, self.io_timeout),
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

async fn handle_pubkey(State(rt): State<Arc<WitnessRuntime>>) -> impl IntoResponse {
    let logs = rt.state.read().await.logs.clone();
    Json(serde_json::json!({
        "witness_name": rt.witness_name,
        "public_key_b64": rt.public_key_b64(),
        "c2sp_verifier_key": rt.c2sp_verifier_key(),
        "logs": logs
    }))
}

async fn handle_add_checkpoint(
    State(rt): State<Arc<WitnessRuntime>>,
    req: Request,
) -> impl IntoResponse {
    let Ok(_permit) = rt.add_checkpoint_semaphore.try_acquire() else {
        return text_resp(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many concurrent requests\n",
        );
    };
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

    match process_add_checkpoint(&rt, text, now_sec).await {
        Ok(cosig_line) => text_resp(StatusCode::OK, &format!("{cosig_line}\n")),
        Err(WitnessError::BadRequest(msg)) => {
            text_resp(StatusCode::BAD_REQUEST, &format!("{msg}\n"))
        }
        Err(WitnessError::Forbidden(msg)) => text_resp(StatusCode::FORBIDDEN, &format!("{msg}\n")),
        Err(WitnessError::Conflict(actual_old_size)) => {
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
        Err(WitnessError::Unprocessable(msg)) => {
            text_resp(StatusCode::UNPROCESSABLE_ENTITY, &format!("{msg}\n"))
        }
        Err(WitnessError::Internal(msg)) => {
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
    let normalized = text.replace("\r\n", "\n");
    let (header_part, note_part) =
        normalized
            .split_once("\n\n")
            .ok_or(WitnessError::BadRequest(
                "missing blank line before checkpoint",
            ))?;

    let mut header_lines = header_part.lines();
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
        let decoded = BASE64
            .decode(line.trim().as_bytes())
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
    if origin.is_empty() || origin.contains(' ') {
        return Err(WitnessError::BadRequest("invalid checkpoint origin"));
    }
    let tree_size = parse_canonical_u64(body_lines[1])
        .ok_or(WitnessError::BadRequest("invalid checkpoint tree_size"))?;
    let root_hash_b64 = body_lines[2].to_string();
    let root_bytes = BASE64
        .decode(root_hash_b64.as_bytes())
        .map_err(|_| WitnessError::BadRequest("invalid base64 root hash"))?;
    let root_hash: [u8; 32] = root_bytes
        .try_into()
        .map_err(|_| WitnessError::BadRequest("root hash must be 32 bytes"))?;

    let checkpoint_body = format!("{body_part}\n");

    const MAX_SIGNATURES_PER_CHECKPOINT: usize = 16;
    let mut signatures = Vec::new();
    for line in sig_part.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if signatures.len() >= MAX_SIGNATURES_PER_CHECKPOINT {
            return Err(WitnessError::BadRequest("too many signature lines"));
        }
        let rest = trimmed
            .strip_prefix("\u{2014} ")
            .or_else(|| trimmed.strip_prefix("-- "))
            .ok_or(WitnessError::BadRequest("malformed signature line"))?;
        let (name, b64) = rest
            .split_once(' ')
            .ok_or(WitnessError::BadRequest("malformed signature line"))?;
        let raw = BASE64
            .decode(b64.trim().as_bytes())
            .map_err(|_| WitnessError::BadRequest("invalid base64 signature"))?;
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

    let log_vk = rt
        .pinned_logs
        .get(&parsed.origin)
        .ok_or(WitnessError::Forbidden("unknown log origin"))?;

    verify_log_checkpoint_signature(&parsed, log_vk)?;

    if parsed.tree_size == 0 {
        let empty_root: [u8; 32] = Sha256::digest([]).into();
        if parsed.root_hash != empty_root {
            return Err(WitnessError::Unprocessable(
                "empty tree checkpoint must have SHA-256(\"\") root hash",
            ));
        }
    }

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
) -> Result<(), WitnessError> {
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
            return Ok(());
        }
    }
    Err(WitnessError::Unprocessable(
        "invalid primary log checkpoint signature",
    ))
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
    if path.exists() {
        let raw = Zeroizing::new(
            std::fs::read_to_string(path)
                .map_err(|e| format!("failed to read key file {}: {e}", path.display()))?,
        );
        return parse_ed25519_seed_b64(&raw);
    }
    let mut seed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *seed).map_err(|e| format!("CSPRNG failed: {e}"))?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| format!("failed to create key dir: {e}"))?;
    }
    let encoded = Zeroizing::new(format!("{}\n", BASE64.encode(&*seed)).into_bytes());
    let mut rand_suffix = [0u8; 8];
    getrandom::fill(&mut rand_suffix).map_err(|e| format!("CSPRNG failed: {e}"))?;
    let suffix_hex: String = rand_suffix.iter().map(|b| format!("{b:02x}")).collect();
    let tmp_path = path.with_extension(format!("key.{suffix_hex}.tmp"));
    let write_res = (|| -> Result<(), String> {
        use std::io::Write;
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut f = opts
            .open(&tmp_path)
            .map_err(|e| format!("failed to create key file {}: {e}", tmp_path.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            f.set_permissions(std::fs::Permissions::from_mode(0o600))
                .map_err(|e| format!("failed to set key file permissions: {e}"))?;
        }
        f.write_all(&encoded)
            .map_err(|e| format!("failed to write key file: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("failed to sync key file: {e}"))?;
        std::fs::rename(&tmp_path, path)
            .map_err(|e| format!("failed to atomically replace key file: {e}"))?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = std::fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(*seed)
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
        let pk_bytes = BASE64
            .decode(pub_b64.trim().as_bytes())
            .map_err(|_| format!("invalid base64 pubkey for origin '{origin}'"))?;
        let arr: [u8; 32] = pk_bytes
            .try_into()
            .map_err(|_| format!("log pubkey for '{origin}' must be 32 bytes"))?;
        map.insert(origin.trim().to_string(), arr);
    }
    Ok(map)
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
                std::thread::sleep(Duration::from_millis(100));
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

        tokio::time::sleep(Duration::from_millis(200)).await;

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
}
