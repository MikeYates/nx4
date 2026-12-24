use std::error::Error as StdError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

use nx4_engine::document::{
    Document, DocumentError, DocumentMutation, DocumentStore, IdempotencyMutationKind,
    IdempotencyResult, MAX_DOCUMENT_SIZE, MAX_IDEMPOTENCY_COMPONENT_SIZE, MAX_IDENTIFIER_SIZE,
    MAX_REFERENCES_PER_DOCUMENT, PageCursor, RecordRef,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256};

const DEFAULT_BIND: &str = "127.0.0.1:7421";
const DEFAULT_MAX_CLIENTS: usize = 16;
const MAX_CLIENTS: usize = 64;
const MAX_PRINCIPALS: usize = 64;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_REQUEST_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_AUTH_FILE_BYTES: usize = 64 * 1024;
const MAX_TOKEN_BYTES: usize = 128;
const MAX_AGGREGATE_MEMORY_BYTES: usize = 128 * 1024 * 1024;
const REQUEST_MEMORY_FACTOR: usize = 16;
const REQUEST_MEMORY_OVERHEAD: usize = 64 * 1024;
const MAX_API_INDEX_PAGE_SIZE: usize = 1;
const MAX_RESPONSE_BODY_BYTES: usize = 2 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const ABSOLUTE_REQUEST_DEADLINE: Duration = Duration::from_secs(3);
const WORKER_STACK_BYTES: usize = 512 * 1024;
const O_NOFOLLOW_LINUX: i32 = 0x20000;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

struct ServerOptions {
    database_path: String,
    bind: SocketAddr,
    auth_file: String,
    max_clients: usize,
}

struct ServerState {
    store: Mutex<DocumentStore>,
    auth: AuthPolicy,
    active_clients: Arc<AtomicUsize>,
    memory: Arc<MemoryBudget>,
    max_clients: usize,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
enum Permission {
    Read,
    Query,
    Write,
    Delete,
    IndexAdmin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthConfig {
    version: u8,
    database: String,
    principals: Vec<PrincipalConfig>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrincipalConfig {
    id: String,
    token: String,
    permissions: Vec<Permission>,
}

struct Principal {
    id: String,
    token: SecretToken,
    permissions: Vec<Permission>,
}

struct SecretToken {
    bytes: [u8; MAX_TOKEN_BYTES],
    len: usize,
}

struct AuthPolicy {
    principals: Vec<Principal>,
}

struct MemoryBudget {
    reserved: AtomicUsize,
}

struct MemoryReservation {
    budget: Arc<MemoryBudget>,
    bytes: usize,
}

impl SecretToken {
    fn new(value: &str) -> io::Result<Self> {
        let bytes = value.as_bytes();
        if !(32..=MAX_TOKEN_BYTES).contains(&bytes.len())
            || !bytes.iter().all(|byte| (0x21..=0x7e).contains(byte))
        {
            return Err(invalid_auth_config(
                "auth config has an invalid token entry",
            ));
        }
        let mut stored = [0u8; MAX_TOKEN_BYTES];
        stored[..bytes.len()].copy_from_slice(bytes);
        Ok(Self {
            bytes: stored,
            len: bytes.len(),
        })
    }

    fn matches(&self, presented: &[u8]) -> bool {
        let mut difference = self.len ^ presented.len();
        for (index, stored) in self.bytes.iter().enumerate() {
            difference |= usize::from(*stored ^ presented.get(index).copied().unwrap_or_default());
        }
        difference == 0
    }

    fn same_as(&self, other: &Self) -> bool {
        let mut difference = self.len ^ other.len;
        for index in 0..MAX_TOKEN_BYTES {
            difference |= usize::from(self.bytes[index] ^ other.bytes[index]);
        }
        difference == 0
    }
}

impl AuthPolicy {
    fn load(auth_path: &Path, database_path: &Path) -> io::Result<Self> {
        let mut options = OpenOptions::new();
        options.read(true).custom_flags(O_NOFOLLOW_LINUX);
        let file = options
            .open(auth_path)
            .map_err(|_| invalid_auth_config("cannot open the auth config file"))?;
        validate_auth_file_metadata(&file)?;

        let mut bytes = Vec::new();
        file.take((MAX_AUTH_FILE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|_| invalid_auth_config("cannot read the auth config file"))?;
        if bytes.len() > MAX_AUTH_FILE_BYTES {
            return Err(invalid_auth_config("auth config exceeds its size limit"));
        }
        let config: AuthConfig = serde_json::from_slice(&bytes)
            .map_err(|_| invalid_auth_config("auth config JSON is invalid"))?;
        let expected_database = database_path
            .to_str()
            .ok_or_else(|| invalid_auth_config("database path is not valid UTF-8"))?;
        if config.version != 1
            || config.database != expected_database
            || config.principals.is_empty()
            || config.principals.len() > MAX_PRINCIPALS
        {
            return Err(invalid_auth_config(
                "auth config version, database binding, or principal count is invalid",
            ));
        }

        let mut principals = Vec::with_capacity(config.principals.len());
        let mut principal_ids = Vec::with_capacity(config.principals.len());
        for configured in config.principals {
            if !valid_principal_id(&configured.id)
                || principal_ids.iter().any(|id| id == &configured.id)
                || configured.permissions.is_empty()
            {
                return Err(invalid_auth_config(
                    "auth config contains an invalid or duplicate principal",
                ));
            }
            for (index, permission) in configured.permissions.iter().enumerate() {
                if configured.permissions[..index].contains(permission) {
                    return Err(invalid_auth_config(
                        "auth config contains a duplicate permission",
                    ));
                }
            }
            let token = SecretToken::new(&configured.token)?;
            if principals
                .iter()
                .any(|principal: &Principal| principal.token.same_as(&token))
            {
                return Err(invalid_auth_config("auth config contains duplicate tokens"));
            }
            let id = configured.id.clone();
            principal_ids.push(configured.id);
            principals.push(Principal {
                id,
                token,
                permissions: configured.permissions,
            });
        }
        Ok(Self { principals })
    }

    fn authenticate(&self, authorization: Option<&str>) -> Option<&Principal> {
        let presented = authorization
            .and_then(|value| value.strip_prefix("Bearer "))
            .unwrap_or("")
            .as_bytes();
        let mut matched = None;
        for principal in &self.principals {
            if principal.token.matches(presented) {
                matched = Some(principal);
            }
        }
        matched
    }
}

impl MemoryBudget {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            reserved: AtomicUsize::new(0),
        })
    }

    fn reserve(budget: &Arc<Self>, bytes: usize) -> Option<MemoryReservation> {
        let mut current = budget.reserved.load(Ordering::Acquire);
        loop {
            let next = current.checked_add(bytes)?;
            if next > MAX_AGGREGATE_MEMORY_BYTES {
                return None;
            }
            match budget.reserved.compare_exchange_weak(
                current,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(MemoryReservation {
                        budget: Arc::clone(budget),
                        bytes,
                    });
                }
                Err(actual) => current = actual,
            }
        }
    }
}

impl Drop for MemoryReservation {
    fn drop(&mut self) {
        self.budget
            .reserved
            .fetch_sub(self.bytes, Ordering::Release);
    }
}

fn validate_auth_file_metadata(file: &File) -> io::Result<()> {
    let metadata = file
        .metadata()
        .map_err(|_| invalid_auth_config("cannot inspect the auth config file"))?;
    let permissions = metadata.mode() & 0o7777;
    if !metadata.is_file()
        || metadata.len() > MAX_AUTH_FILE_BYTES as u64
        || metadata.uid() != effective_user_id()
        || permissions & !0o600 != 0
        || permissions & 0o400 == 0
    {
        return Err(invalid_auth_config(
            "auth config must be a regular file owned by this user with mode 0600 or 0400",
        ));
    }
    Ok(())
}

fn valid_principal_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    (1..=64).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte))
}

fn invalid_auth_config(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

unsafe extern "C" {
    fn geteuid() -> u32;
}

fn effective_user_id() -> u32 {
    // SAFETY: geteuid has no arguments and cannot fail.
    unsafe { geteuid() }
}

struct ActiveClient(Arc<AtomicUsize>);

impl Drop for ActiveClient {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Release);
    }
}

struct RequestHead {
    method: String,
    target: String,
    content_length: usize,
    content_type: Option<String>,
    authorization: Option<String>,
    idempotency_key: Option<String>,
    initial_body: Vec<u8>,
}

enum RequestParseError {
    BadRequest,
    HeaderTooLarge,
    BodyTooLarge,
    Io(io::Error),
}

struct Response {
    status: u16,
    reason: &'static str,
    content_type: Option<&'static str>,
    body: Vec<u8>,
}

struct CappedJsonWriter {
    bytes: Vec<u8>,
}

impl Write for CappedJsonWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.len() > MAX_RESPONSE_BODY_BYTES.saturating_sub(self.bytes.len()) {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "JSON response exceeds the configured byte limit",
            ));
        }
        self.bytes.try_reserve_exact(bytes.len()).map_err(|_| {
            io::Error::new(io::ErrorKind::OutOfMemory, "response memory is unavailable")
        })?;
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateIndexRequest {
    path: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IndexQueryRequest {
    path: String,
    value: Value,
    limit: usize,
    #[serde(default)]
    cursor: Option<PageCursor>,
}

pub(super) fn run(args: impl Iterator<Item = String>) -> Result<(), Box<dyn StdError>> {
    let Some(options) = parse_options(args)? else {
        return Ok(());
    };
    let database_path = normalize_database_path(&options.database_path)?;
    let auth = AuthPolicy::load(Path::new(&options.auth_file), &database_path)?;
    let mut store = DocumentStore::open(&database_path)?;
    store.validate_idempotency_state()?;
    if fs::canonicalize(&database_path).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path changed during startup",
        )
    })? != database_path
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path changed during startup",
        )
        .into());
    }
    let listener = TcpListener::bind(options.bind)?;
    listener.set_nonblocking(true)?;
    SHUTDOWN_REQUESTED.store(false, Ordering::Release);
    install_signal_handlers();

    let state = Arc::new(ServerState {
        store: Mutex::new(store),
        auth,
        active_clients: Arc::new(AtomicUsize::new(0)),
        memory: MemoryBudget::new(),
        max_clients: options.max_clients,
    });
    println!(
        "NX4 API v1 listening on {} with at most {} active clients",
        listener.local_addr()?,
        options.max_clients
    );

    let mut workers = Vec::<JoinHandle<()>>::new();
    while !SHUTDOWN_REQUESTED.load(Ordering::Acquire) {
        reap_finished_workers(&mut workers);
        match listener.accept() {
            Ok((mut stream, _peer)) => {
                let Some(admission) = try_admit_client(&state) else {
                    drain_ready_request_bytes(&mut stream);
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
                    let _ = write_response(
                        &mut stream,
                        error_response(503, "server_busy", "client capacity is full"),
                    );
                    continue;
                };
                let worker_state = Arc::clone(&state);
                match thread::Builder::new()
                    .name("nx4-http-client".to_owned())
                    .stack_size(WORKER_STACK_BYTES)
                    .spawn(move || {
                        let _admission = admission;
                        handle_connection(stream, worker_state);
                    }) {
                    Ok(worker) => workers.push(worker),
                    Err(_error) => {}
                }
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }

    for worker in workers {
        let _ = worker.join();
    }
    drop(state);
    Ok(())
}

// Draining data already queued by an overloaded client avoids Linux sending a
// TCP reset when the server closes after its bounded 503 response. This never
// waits for more bytes and caps work per rejected connection.
fn drain_ready_request_bytes(stream: &mut TcpStream) {
    const MAX_DRAIN_BYTES: usize = MAX_HEADER_BYTES + MAX_REQUEST_BODY_BYTES;
    if stream.set_nonblocking(true).is_err() {
        return;
    }
    let mut drained = 0usize;
    let mut scratch = [0u8; 8192];
    while drained < MAX_DRAIN_BYTES {
        let size = (MAX_DRAIN_BYTES - drained).min(scratch.len());
        match stream.read(&mut scratch[..size]) {
            Ok(0) => break,
            Ok(read) => drained += read,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
}

fn parse_options(args: impl Iterator<Item = String>) -> io::Result<Option<ServerOptions>> {
    let mut args = args.peekable();
    if args
        .peek()
        .is_some_and(|value| value == "--help" || value == "-h")
    {
        print_server_usage();
        return Ok(None);
    }

    let mut database_path = None;
    let mut bind = DEFAULT_BIND
        .parse::<SocketAddr>()
        .expect("static bind address");
    let mut auth_file = None;
    let mut max_clients = DEFAULT_MAX_CLIENTS;
    while let Some(option) = args.next() {
        match option.as_str() {
            "--db" => database_path = Some(next_option_value(&mut args, "--db")?),
            "--bind" => {
                let text = next_option_value(&mut args, "--bind")?;
                bind = text.parse::<SocketAddr>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--bind must be an IP:port address",
                    )
                })?;
            }
            "--auth-file" => auth_file = Some(next_option_value(&mut args, "--auth-file")?),
            "--token-env" => {
                let _ = next_option_value(&mut args, "--token-env")?;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "--token-env is unsupported; provide a protected --auth-file",
                ));
            }
            "--max-clients" => {
                let text = next_option_value(&mut args, "--max-clients")?;
                max_clients = text.parse::<usize>().map_err(|_| {
                    io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "--max-clients must be an integer",
                    )
                })?;
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "unknown server option; use `nx4 serve --help`",
                ));
            }
        }
    }

    if !bind.ip().is_loopback() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "this pilot accepts loopback bind addresses only",
        ));
    }
    if !(1..=MAX_CLIENTS).contains(&max_clients) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("--max-clients must be between 1 and {MAX_CLIENTS}"),
        ));
    }
    let database_path = database_path
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "--db FILE is required"))?;
    let auth_file = auth_file.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "--auth-file FILE is required; the server does not start without an auth policy",
        )
    })?;
    Ok(Some(ServerOptions {
        database_path,
        bind,
        auth_file,
        max_clients,
    }))
}

fn normalize_database_path(requested: &str) -> io::Result<PathBuf> {
    let requested = PathBuf::from(requested);
    let absolute = if requested.is_absolute() {
        requested
    } else {
        std::env::current_dir()?.join(requested)
    };
    let parent = absolute.parent().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path needs a parent directory",
        )
    })?;
    let file_name = absolute.file_name().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path needs a file name",
        )
    })?;
    let canonical_parent = fs::canonicalize(parent).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "database parent directory is invalid",
        )
    })?;
    let candidate = canonical_parent.join(file_name);
    match fs::symlink_metadata(&candidate) {
        Ok(_) => fs::canonicalize(candidate)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "database path is invalid")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(candidate),
        Err(_) => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "database path is invalid",
        )),
    }
}

fn next_option_value(args: &mut impl Iterator<Item = String>, option: &str) -> io::Result<String> {
    args.next().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{option} requires a value"),
        )
    })
}

fn print_server_usage() {
    println!(
        "usage: nx4 serve --db FILE --auth-file FILE [--bind 127.0.0.1:7421] [--max-clients 16]\n\
         The protected JSON auth file binds principals to this database.\n\
         API v1 uses exact read, query, write, delete, and index_admin permissions.\n\
         Document PUT/DELETE may use one Idempotency-Key (1..=64 token bytes); outcomes are retained per database and principal.\n\
         GET/PUT/DELETE /v1/collections/{{collection}}/documents/{{id}}\n\
         GET /v1/collections/{{collection}}/documents/{{id}}/references/{{index}}\n\
         POST /v1/collections/{{collection}}/indexes\n\
         POST /v1/collections/{{collection}}/query/index\n\
         GET /v1/health"
    );
}

fn try_admit_client(state: &ServerState) -> Option<ActiveClient> {
    let mut current = state.active_clients.load(Ordering::Acquire);
    loop {
        if current >= state.max_clients {
            return None;
        }
        match state.active_clients.compare_exchange_weak(
            current,
            current + 1,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => return Some(ActiveClient(Arc::clone(&state.active_clients))),
            Err(actual) => current = actual,
        }
    }
}

fn reap_finished_workers(workers: &mut Vec<JoinHandle<()>>) {
    let mut index = 0;
    while index < workers.len() {
        if workers[index].is_finished() {
            let worker = workers.swap_remove(index);
            let _ = worker.join();
        } else {
            index += 1;
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<ServerState>) {
    let _header_memory = match MemoryBudget::reserve(&state.memory, MAX_HEADER_BYTES) {
        Some(reservation) => reservation,
        None => {
            let _ = write_response(
                &mut stream,
                error_response(503, "server_busy", "request capacity is full"),
            );
            return;
        }
    };
    let deadline = Instant::now() + ABSOLUTE_REQUEST_DEADLINE;
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let head = match read_request_head(&mut stream, deadline) {
        Ok(head) => head,
        Err(error) => {
            let _ = write_response(&mut stream, parse_error_response(error));
            return;
        }
    };
    let Some(principal) = state.auth.authenticate(head.authorization.as_deref()) else {
        let _ = write_response(
            &mut stream,
            error_response(401, "unauthorized", "a valid bearer token is required"),
        );
        return;
    };
    if required_permission(&head).is_some_and(|required| !principal.permissions.contains(&required))
    {
        let _ = write_response(
            &mut stream,
            error_response(403, "forbidden", "principal lacks the required permission"),
        );
        return;
    }

    let request_memory_bytes = head
        .content_length
        .saturating_mul(REQUEST_MEMORY_FACTOR)
        .saturating_add(REQUEST_MEMORY_OVERHEAD);
    let Some(_request_memory) = MemoryBudget::reserve(&state.memory, request_memory_bytes) else {
        let _ = write_response(
            &mut stream,
            error_response(503, "server_busy", "request memory capacity is full"),
        );
        return;
    };
    let body = match read_request_body(&mut stream, &head, deadline) {
        Ok(body) => body,
        Err(error) => {
            let _ = write_response(&mut stream, parse_error_response(error));
            return;
        }
    };
    let response_memory_bytes = response_memory_estimate(&head, &body);
    let Some(_response_memory) = MemoryBudget::reserve(&state.memory, response_memory_bytes) else {
        let _ = write_response(
            &mut stream,
            error_response(503, "server_busy", "response memory capacity is full"),
        );
        return;
    };
    let response = dispatch_request(&head, &body, &principal.id, &state);
    let _ = write_response(&mut stream, response);
}

fn read_request_head(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<RequestHead, RequestParseError> {
    let mut bytes = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        set_deadline_read_timeout(stream, deadline)?;
        let read = stream.read(&mut chunk).map_err(RequestParseError::Io)?;
        if read == 0 {
            return Err(RequestParseError::BadRequest);
        }
        bytes.extend_from_slice(&chunk[..read]);
        if let Some(marker) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let end = marker + 4;
            if end > MAX_HEADER_BYTES {
                return Err(RequestParseError::HeaderTooLarge);
            }
            break end;
        }
        if bytes.len() > MAX_HEADER_BYTES {
            return Err(RequestParseError::HeaderTooLarge);
        }
    };

    let header_text =
        std::str::from_utf8(&bytes[..header_end - 4]).map_err(|_| RequestParseError::BadRequest)?;
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().ok_or(RequestParseError::BadRequest)?;
    let mut request_parts = request_line.split_ascii_whitespace();
    let method = request_parts.next().ok_or(RequestParseError::BadRequest)?;
    let target = request_parts.next().ok_or(RequestParseError::BadRequest)?;
    let version = request_parts.next().ok_or(RequestParseError::BadRequest)?;
    if request_parts.next().is_some() || version != "HTTP/1.1" || !target.starts_with('/') {
        return Err(RequestParseError::BadRequest);
    }

    let mut host_seen = false;
    let mut content_length = None;
    let mut content_type = None;
    let mut authorization = None;
    let mut idempotency_key = None;
    for line in lines {
        let (name, value) = line.split_once(':').ok_or(RequestParseError::BadRequest)?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        {
            return Err(RequestParseError::BadRequest);
        }
        let value = value.trim_matches([' ', '\t']);
        if value
            .bytes()
            .any(|byte| byte < 0x20 && byte != b'\t' || byte == 0x7f)
        {
            return Err(RequestParseError::BadRequest);
        }
        match name.to_ascii_lowercase().as_str() {
            "host" => {
                if host_seen || value.is_empty() {
                    return Err(RequestParseError::BadRequest);
                }
                host_seen = true;
            }
            "content-length" => {
                if content_length.is_some()
                    || value.is_empty()
                    || !value.bytes().all(|byte| byte.is_ascii_digit())
                {
                    return Err(RequestParseError::BadRequest);
                }
                let length = value
                    .parse::<usize>()
                    .map_err(|_| RequestParseError::BadRequest)?;
                if length > MAX_REQUEST_BODY_BYTES {
                    return Err(RequestParseError::BodyTooLarge);
                }
                content_length = Some(length);
            }
            "content-type" => {
                if content_type.replace(value.to_owned()).is_some() {
                    return Err(RequestParseError::BadRequest);
                }
            }
            "authorization" => {
                if authorization.replace(value.to_owned()).is_some() {
                    return Err(RequestParseError::BadRequest);
                }
            }
            "idempotency-key" => {
                if idempotency_key.is_some() || !valid_idempotency_key(value) {
                    return Err(RequestParseError::BadRequest);
                }
                idempotency_key = Some(value.to_owned());
            }
            "transfer-encoding" => return Err(RequestParseError::BadRequest),
            _ => {}
        }
    }
    if !host_seen {
        return Err(RequestParseError::BadRequest);
    }
    let content_length = content_length.unwrap_or(0);
    let initial_body = bytes[header_end..].to_vec();
    if initial_body.len() > content_length {
        return Err(RequestParseError::BadRequest);
    }
    Ok(RequestHead {
        method: method.to_owned(),
        target: target.to_owned(),
        content_length,
        content_type,
        authorization,
        idempotency_key,
        initial_body,
    })
}

fn read_request_body(
    stream: &mut TcpStream,
    head: &RequestHead,
    deadline: Instant,
) -> Result<Vec<u8>, RequestParseError> {
    let mut body = Vec::new();
    body.try_reserve_exact(head.content_length)
        .map_err(|_| RequestParseError::BodyTooLarge)?;
    body.extend_from_slice(&head.initial_body);
    while body.len() < head.content_length {
        set_deadline_read_timeout(stream, deadline)?;
        let remaining = head.content_length - body.len();
        let mut chunk = [0u8; 8192];
        let chunk_len = remaining.min(chunk.len());
        let read = stream
            .read(&mut chunk[..chunk_len])
            .map_err(RequestParseError::Io)?;
        if read == 0 {
            return Err(RequestParseError::BadRequest);
        }
        body.extend_from_slice(&chunk[..read]);
    }
    Ok(body)
}

fn set_deadline_read_timeout(
    stream: &TcpStream,
    deadline: Instant,
) -> Result<(), RequestParseError> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(RequestParseError::Io(io::Error::new(
            io::ErrorKind::TimedOut,
            "absolute request deadline elapsed",
        )));
    }
    stream
        .set_read_timeout(Some(remaining.min(IO_TIMEOUT)))
        .map_err(RequestParseError::Io)
}

fn parse_error_response(error: RequestParseError) -> Response {
    match error {
        RequestParseError::HeaderTooLarge | RequestParseError::BodyTooLarge => error_response(
            413,
            "request_too_large",
            "request exceeds the configured limit",
        ),
        RequestParseError::BadRequest => {
            error_response(400, "bad_request", "malformed HTTP request")
        }
        RequestParseError::Io(error)
            if error.kind() == io::ErrorKind::TimedOut
                || error.kind() == io::ErrorKind::WouldBlock =>
        {
            error_response(408, "request_timeout", "request did not complete in time")
        }
        RequestParseError::Io(_) => error_response(400, "bad_request", "request could not be read"),
    }
}

fn required_permission(head: &RequestHead) -> Option<Permission> {
    let segments = decode_target_segments(&head.target).ok()?;
    match segments.as_slice() {
        [version, route] if version == "v1" && route == "health" && head.method == "GET" => {
            Some(Permission::Read)
        }
        [version, collections, _, route, _]
            if version == "v1" && collections == "collections" && route == "documents" =>
        {
            match head.method.as_str() {
                "GET" => Some(Permission::Read),
                "PUT" => Some(Permission::Write),
                "DELETE" => Some(Permission::Delete),
                _ => None,
            }
        }
        [version, collections, _, route, _, references, _]
            if version == "v1"
                && collections == "collections"
                && route == "documents"
                && references == "references"
                && head.method == "GET" =>
        {
            Some(Permission::Read)
        }
        [version, collections, _, route]
            if version == "v1"
                && collections == "collections"
                && route == "indexes"
                && head.method == "POST" =>
        {
            Some(Permission::IndexAdmin)
        }
        [version, collections, _, route, endpoint]
            if version == "v1"
                && collections == "collections"
                && route == "query"
                && endpoint == "index"
                && head.method == "POST" =>
        {
            Some(Permission::Query)
        }
        _ => None,
    }
}

const MAX_DOCUMENT_JSON_RESPONSE_BYTES: usize =
    MAX_DOCUMENT_SIZE + MAX_REFERENCES_PER_DOCUMENT * (MAX_IDENTIFIER_SIZE * 2 + 32) + 1024;

fn response_memory_estimate(head: &RequestHead, body: &[u8]) -> usize {
    let small_response = 64 * 1024;
    let Ok(segments) = decode_target_segments(&head.target) else {
        return small_response;
    };
    match segments.as_slice() {
        [_, _, _, route, _] if route == "documents" && head.method == "GET" => {
            MAX_DOCUMENT_JSON_RESPONSE_BYTES * 2 + small_response
        }
        [_, _, _, route, _, references, _]
            if route == "documents" && references == "references" && head.method == "GET" =>
        {
            MAX_DOCUMENT_JSON_RESPONSE_BYTES * 2 + small_response
        }
        [_, _, _, route, endpoint]
            if route == "query" && endpoint == "index" && head.method == "POST" =>
        {
            let Ok(request) = parse_json_body::<IndexQueryRequest>(head, body) else {
                return small_response;
            };
            if !(1..=MAX_API_INDEX_PAGE_SIZE).contains(&request.limit) {
                return small_response;
            }
            MAX_DOCUMENT_JSON_RESPONSE_BYTES * request.limit * 2 + small_response
        }
        _ => small_response,
    }
}

fn dispatch_request(
    head: &RequestHead,
    body: &[u8],
    principal_id: &str,
    state: &ServerState,
) -> Response {
    let segments = match decode_target_segments(&head.target) {
        Ok(segments) => segments,
        Err(()) => return error_response(400, "bad_path", "path encoding is invalid"),
    };
    if head.idempotency_key.is_some()
        && !matches!(segments.as_slice(), [version, collections, _, route, _]
            if version == "v1" && collections == "collections" && route == "documents"
                && (head.method == "PUT" || head.method == "DELETE"))
    {
        return error_response(
            400,
            "idempotency_not_supported",
            "Idempotency-Key is supported only for document PUT and DELETE",
        );
    }
    if segments == ["v1", "health"] {
        return if head.method == "GET" && head.content_length == 0 {
            json_response(
                200,
                &serde_json::json!({"status":"ok","api_version":1,"storage":"v2"}),
            )
        } else {
            error_response(405, "method_not_allowed", "health supports GET")
        };
    }
    if segments.len() < 4 || segments[0] != "v1" || segments[1] != "collections" {
        return error_response(404, "route_not_found", "API v1 route was not found");
    }
    let mut store = match state.store.try_lock() {
        Ok(store) => store,
        Err(std::sync::TryLockError::WouldBlock) => {
            return error_response(503, "database_busy", "database request capacity is full");
        }
        Err(std::sync::TryLockError::Poisoned(_)) => {
            return error_response(500, "storage_error", "storage request failed");
        }
    };
    match segments.as_slice() {
        [_, _, collection, route, id] if route == "documents" => match head.method.as_str() {
            "GET" if head.content_length == 0 => match store.get(collection, id) {
                Ok(Some(document)) => json_response(200, &document),
                Ok(None) => error_response(404, "document_not_found", "document was not found"),
                Err(error) => document_error_response(error),
            },
            "PUT" => {
                let fingerprint = head
                    .idempotency_key
                    .as_ref()
                    .map(|_| request_fingerprint(head, body));
                if let (Some(request_key), Some(fingerprint)) = (&head.idempotency_key, fingerprint)
                {
                    match store.check_idempotency_replay(
                        principal_id,
                        request_key,
                        fingerprint,
                        IdempotencyMutationKind::Put,
                    ) {
                        Ok(true) => return json_response(200, &serde_json::json!({"ok":true})),
                        Ok(false) => {}
                        Err(error) => return document_error_response(error),
                    }
                }
                match parse_json_body::<Document>(head, body) {
                    Ok(document) => {
                        let mutation =
                            DocumentMutation::put(RecordRef::new(collection, id), document);
                        let result = if let Some(request_key) = &head.idempotency_key {
                            store.write_idempotent_mutation(
                                principal_id,
                                request_key,
                                fingerprint.expect("keyed request has a fingerprint"),
                                mutation,
                            )
                        } else {
                            store
                                .write_batch(vec![mutation])
                                .map(|()| IdempotencyResult::Applied)
                        };
                        match result {
                            Ok(_) => json_response(200, &serde_json::json!({"ok":true})),
                            Err(error) => document_error_response(error),
                        }
                    }
                    Err(response) => response,
                }
            }
            "DELETE" => {
                let fingerprint = head
                    .idempotency_key
                    .as_ref()
                    .map(|_| request_fingerprint(head, body));
                if let (Some(request_key), Some(fingerprint)) = (&head.idempotency_key, fingerprint)
                {
                    match store.check_idempotency_replay(
                        principal_id,
                        request_key,
                        fingerprint,
                        IdempotencyMutationKind::Delete,
                    ) {
                        Ok(true) => return empty_response(204),
                        Ok(false) => {}
                        Err(error) => return document_error_response(error),
                    }
                }
                if head.content_length != 0 {
                    return error_response(
                        405,
                        "method_not_allowed",
                        "document DELETE does not accept a request body",
                    );
                }
                let mutation = DocumentMutation::delete(RecordRef::new(collection, id));
                let result = if let Some(request_key) = &head.idempotency_key {
                    store.write_idempotent_mutation(
                        principal_id,
                        request_key,
                        fingerprint.expect("keyed request has a fingerprint"),
                        mutation,
                    )
                } else {
                    store
                        .write_batch(vec![mutation])
                        .map(|()| IdempotencyResult::Applied)
                };
                match result {
                    Ok(_) => empty_response(204),
                    Err(error) => document_error_response(error),
                }
            }
            _ => error_response(
                405,
                "method_not_allowed",
                "document route method is not supported",
            ),
        },
        [_, _, collection, route, id, references, index]
            if route == "documents" && references == "references" =>
        {
            if head.method != "GET" || head.content_length != 0 {
                return error_response(405, "method_not_allowed", "reference route supports GET");
            }
            let Ok(index) = index.parse::<usize>() else {
                return error_response(
                    400,
                    "invalid_reference_index",
                    "reference index must be an integer",
                );
            };
            match store.follow(collection, id, index) {
                Ok(document) => json_response(200, &document),
                Err(error) => document_error_response(error),
            }
        }
        [_, _, collection, route] if route == "indexes" => {
            if head.method != "POST" {
                return error_response(405, "method_not_allowed", "index route supports POST");
            }
            let request = match parse_json_body::<CreateIndexRequest>(head, body) {
                Ok(request) => request,
                Err(response) => return response,
            };
            match store.create_index(collection, &request.path) {
                Ok(()) => json_response(201, &serde_json::json!({"ok":true})),
                Err(error) => document_error_response(error),
            }
        }
        [_, _, collection, route, index] if route == "query" && index == "index" => {
            if head.method != "POST" {
                return error_response(
                    405,
                    "method_not_allowed",
                    "index query route supports POST",
                );
            }
            let request = match parse_json_body::<IndexQueryRequest>(head, body) {
                Ok(request) => request,
                Err(response) => return response,
            };
            if request.limit > MAX_API_INDEX_PAGE_SIZE {
                return error_response(
                    400,
                    "page_limit_too_large",
                    "API page limit cannot exceed one document",
                );
            }
            match store.find_indexed_page(
                collection,
                &request.path,
                &request.value,
                request.cursor.as_ref(),
                request.limit,
            ) {
                Ok(page) => json_response(200, &page),
                Err(error) => document_error_response(error),
            }
        }
        _ => error_response(404, "route_not_found", "API v1 route was not found"),
    }
}

fn parse_json_body<T: DeserializeOwned>(head: &RequestHead, body: &[u8]) -> Result<T, Response> {
    if head.content_length == 0
        || !head.content_type.as_deref().is_some_and(|value| {
            value
                .split(';')
                .next()
                .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("application/json"))
        })
    {
        return Err(error_response(
            415,
            "json_required",
            "a non-empty application/json body is required",
        ));
    }
    serde_json::from_slice(body)
        .map_err(|_| error_response(400, "invalid_json", "request JSON is invalid"))
}

fn valid_idempotency_key(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=MAX_IDEMPOTENCY_COMPONENT_SIZE).contains(&bytes.len())
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(byte))
}

fn request_fingerprint(head: &RequestHead, body: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(b"NX4-HTTP-v1-idempotency\0");
    hasher.update((head.method.len() as u32).to_le_bytes());
    hasher.update(head.method.as_bytes());
    hasher.update((head.target.len() as u32).to_le_bytes());
    hasher.update(head.target.as_bytes());
    let content_type = head.content_type.as_deref().unwrap_or("");
    hasher.update((content_type.len() as u32).to_le_bytes());
    hasher.update(content_type.as_bytes());
    hasher.update((body.len() as u64).to_le_bytes());
    hasher.update(body);
    hasher.finalize().into()
}

fn decode_target_segments(target: &str) -> Result<Vec<String>, ()> {
    if !target.starts_with('/') || target.contains('?') || target.contains('#') {
        return Err(());
    }
    target[1..].split('/').map(percent_decode_segment).collect()
}

fn percent_decode_segment(segment: &str) -> Result<String, ()> {
    let mut output = Vec::with_capacity(segment.len());
    let bytes = segment.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'%' => {
                if index + 2 >= bytes.len() {
                    return Err(());
                }
                let high = path_hex_digit(bytes[index + 1]).ok_or(())?;
                let low = path_hex_digit(bytes[index + 2]).ok_or(())?;
                output.push((high << 4) | low);
                index += 3;
            }
            byte if (0x21..=0x7e).contains(&byte) => {
                output.push(byte);
                index += 1;
            }
            _ => return Err(()),
        }
    }
    String::from_utf8(output).map_err(|_| ())
}

fn path_hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn document_error_response(error: DocumentError) -> Response {
    match error {
        DocumentError::InvalidIdentifier(_)
        | DocumentError::InvalidDocument(_)
        | DocumentError::DocumentTooLarge { .. }
        | DocumentError::TooManyReferences
        | DocumentError::TooManyIndexes
        | DocumentError::TooManyMutations
        | DocumentError::BatchTooLarge(_)
        | DocumentError::ConflictingMutation(_)
        | DocumentError::IndexValueNotScalar(_)
        | DocumentError::InvalidCursor(_)
        | DocumentError::InvalidPageSize { .. } => error_response(
            400,
            "invalid_document_request",
            "document request is invalid",
        ),
        DocumentError::RecordNotFound(_) | DocumentError::IndexNotFound { .. } => error_response(
            404,
            "document_or_index_not_found",
            "document or index was not found",
        ),
        DocumentError::IndexAlreadyExists { .. }
        | DocumentError::DanglingReference(_)
        | DocumentError::ReferencedRecord(_)
        | DocumentError::StaleCursor => error_response(
            409,
            "document_conflict",
            "request conflicts with document state",
        ),
        DocumentError::IdempotencyConflict => error_response(
            409,
            "idempotency_key_reused",
            "Idempotency-Key was already used for a different request",
        ),
        DocumentError::IdempotencyCapacityExceeded => error_response(
            507,
            "idempotency_capacity",
            "database reached its retained idempotency outcome limit",
        ),
        DocumentError::Storage(nx4_engine::Error::DatabaseBusy) => error_response(
            503,
            "database_busy",
            "database is already owned by another process",
        ),
        DocumentError::PaginationRequired { .. } => {
            error_response(400, "pagination_required", "use the paginated index route")
        }
        DocumentError::IncompatibleDocumentFormat(_)
        | DocumentError::IncompatibleDocumentMetadata(_)
        | DocumentError::Corrupt(_)
        | DocumentError::Storage(_) => {
            error_response(500, "storage_error", "storage request failed")
        }
    }
}

fn json_response<T: serde::Serialize>(status: u16, value: &T) -> Response {
    let mut writer = CappedJsonWriter { bytes: Vec::new() };
    match serde_json::to_writer(&mut writer, value) {
        Ok(()) => Response {
            status,
            reason: status_reason(status),
            content_type: Some("application/json"),
            body: writer.bytes,
        },
        Err(_) => error_response(500, "serialization_error", "response could not be encoded"),
    }
}

fn error_response(status: u16, code: &'static str, message: &'static str) -> Response {
    json_response(
        status,
        &serde_json::json!({"error":{"code":code,"message":message}}),
    )
}

fn empty_response(status: u16) -> Response {
    Response {
        status,
        reason: status_reason(status),
        content_type: None,
        body: Vec::new(),
    }
}

fn write_response(stream: &mut TcpStream, response: Response) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {} {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.reason,
        response.body.len()
    )?;
    if let Some(content_type) = response.content_type {
        write!(stream, "Content-Type: {content_type}\r\n")?;
    }
    stream.write_all(b"X-Content-Type-Options: nosniff\r\n\r\n")?;
    stream.write_all(&response.body)?;
    stream.flush()
}

fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        507 => "Insufficient Storage",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    }
}

#[cfg(target_os = "linux")]
extern "C" fn handle_shutdown_signal(_signal: i32) {
    SHUTDOWN_REQUESTED.store(true, Ordering::Relaxed);
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn signal(
        signal_number: i32,
        handler: Option<extern "C" fn(i32)>,
    ) -> Option<extern "C" fn(i32)>;
}

#[cfg(target_os = "linux")]
fn install_signal_handlers() {
    const SIGINT: i32 = 2;
    const SIGTERM: i32 = 15;
    // The handler only stores an atomic stop flag; all cleanup occurs in the
    // normal accept-loop thread after the signal returns.
    unsafe {
        signal(SIGINT, Some(handle_shutdown_signal));
        signal(SIGTERM, Some(handle_shutdown_signal));
    }
}

#[cfg(not(target_os = "linux"))]
fn install_signal_handlers() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_memory_budget_releases_reservations_on_drop() {
        let budget = MemoryBudget::new();
        let reservation = MemoryBudget::reserve(&budget, MAX_AGGREGATE_MEMORY_BYTES).unwrap();
        assert!(MemoryBudget::reserve(&budget, 1).is_none());
        drop(reservation);
        assert!(MemoryBudget::reserve(&budget, MAX_AGGREGATE_MEMORY_BYTES).is_some());
    }

    #[test]
    fn aggregate_budget_rejects_excess_large_document_responses() {
        let budget = MemoryBudget::new();
        let response_estimate = MAX_DOCUMENT_JSON_RESPONSE_BYTES * 2 + 64 * 1024;
        let mut reservations = Vec::new();
        while let Some(reservation) = MemoryBudget::reserve(&budget, response_estimate) {
            reservations.push(reservation);
        }
        assert!(reservations.len() > 1);
        assert!(MemoryBudget::reserve(&budget, response_estimate).is_none());
        drop(reservations);
        assert!(MemoryBudget::reserve(&budget, response_estimate).is_some());
    }

    #[test]
    fn json_writer_caps_response_before_growing_past_limit() {
        let value = Value::String("x".repeat(MAX_RESPONSE_BODY_BYTES + 1));
        let response = json_response(200, &value);
        assert_eq!(response.status, 500);
        assert!(response.body.len() < 64 * 1024);
    }

    #[test]
    fn idempotency_capacity_returns_insufficient_storage() {
        let response = document_error_response(DocumentError::IdempotencyCapacityExceeded);
        assert_eq!(response.status, 507);
        assert_eq!(response.reason, "Insufficient Storage");
    }
}
