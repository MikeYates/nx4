#![cfg(target_os = "linux")]

use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use nx4_engine::document::{Document, DocumentStore};
use serde_json::{Value, json};

const TOKEN: &str = "synthetic-local-test-token-32-bytes-minimum";
const READ_TOKEN: &str = "synthetic-read-token-for-local-integration-0001";
const QUERY_TOKEN: &str = "synthetic-query-token-for-local-integration-001";
const WRITE_TOKEN: &str = "synthetic-write-token-for-local-integration-001";
const DELETE_TOKEN: &str = "synthetic-delete-token-for-local-integration-01";
const INDEX_TOKEN: &str = "synthetic-index-token-for-local-integration-001";

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        loop {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            let path =
                std::env::temp_dir().join(format!("nx4-server-test-{}-{id}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Self(path),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(error) => panic!("could not create synthetic scratch directory: {error}"),
            }
        }
    }

    fn database(&self) -> PathBuf {
        self.0.join("pilot.nx4")
    }
}

fn all_permissions() -> Value {
    json!(["read", "query", "write", "delete", "index_admin"])
}

fn principal(id: &str, token: &str, permissions: Value) -> Value {
    json!({"id":id,"token":token,"permissions":permissions})
}

fn write_auth_config(database: &Path, principals: Vec<Value>) -> PathBuf {
    write_auth_config_with_mode(database, principals, 0o600)
}

fn write_auth_config_with_mode(database: &Path, principals: Vec<Value>, mode: u32) -> PathBuf {
    let parent = fs::canonicalize(database.parent().unwrap()).unwrap();
    let file_name = database.file_name().unwrap();
    let normalized_database = parent.join(file_name);
    let auth_file = database.with_extension(format!(
        "auth-{}.json",
        NEXT_TEMP.fetch_add(1, Ordering::Relaxed)
    ));
    let body = json!({
        "version": 1,
        "database": normalized_database.to_str().unwrap(),
        "principals": principals,
    });
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(&auth_file)
        .unwrap();
    file.write_all(&serde_json::to_vec(&body).unwrap()).unwrap();
    fs::set_permissions(&auth_file, fs::Permissions::from_mode(mode)).unwrap();
    auth_file
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct HttpResult {
    status: u16,
    body: Vec<u8>,
}

fn unused_loopback_address() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.local_addr().unwrap()
}

fn start_server(
    database: &Path,
    auth_file: &Path,
    address: SocketAddr,
    max_clients: usize,
) -> Child {
    Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "serve",
            "--db",
            database.to_str().unwrap(),
            "--bind",
            &address.to_string(),
            "--auth-file",
            auth_file.to_str().unwrap(),
            "--max-clients",
            &max_clients.to_string(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_ready(child: &mut Child, address: SocketAddr) {
    wait_ready_with(child, address, TOKEN);
}

fn wait_ready_with(child: &mut Child, address: SocketAddr, token: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if let Some(status) = child.try_wait().unwrap() {
            panic!("server exited before becoming ready: {status}");
        }
        if let Ok(result) = request(address, "GET", "/v1/health", None, Some(token))
            && result.status == 200
        {
            return;
        }
        thread::sleep(Duration::from_millis(20));
    }
    panic!("server did not become ready");
}

fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&str>,
) -> std::io::Result<HttpResult> {
    request_with_idempotency_key(address, method, path, body, token, None)
}

fn request_with_idempotency_key(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&[u8]>,
    token: Option<&str>,
    idempotency_key: Option<&str>,
) -> std::io::Result<HttpResult> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let content_length = body.map_or(0, <[u8]>::len);
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\nContent-Length: {content_length}\r\n"
    )?;
    if let Some(token) = token {
        write!(stream, "Authorization: Bearer {token}\r\n")?;
    }
    if let Some(key) = idempotency_key {
        write!(stream, "Idempotency-Key: {key}\r\n")?;
    }
    if body.is_some() {
        stream.write_all(b"Content-Type: application/json\r\n")?;
    }
    stream.write_all(b"\r\n")?;
    if let Some(body) = body {
        stream.write_all(body)?;
    }
    stream.flush()?;

    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("missing response header terminator"))?;
    let headers = std::str::from_utf8(&response[..separator])
        .map_err(|_| std::io::Error::other("response headers are not UTF-8"))?;
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("missing response status"))?
        .parse::<u16>()
        .map_err(|_| std::io::Error::other("invalid response status"))?;
    Ok(HttpResult {
        status,
        body: response[separator + 4..].to_vec(),
    })
}

fn send_raw(address: SocketAddr, request: &str) -> std::io::Result<HttpResult> {
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1))?;
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.write_all(request.as_bytes())?;
    stream.flush()?;
    let mut response = Vec::new();
    stream.read_to_end(&mut response)?;
    let separator = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .ok_or_else(|| std::io::Error::other("missing response header terminator"))?;
    let headers = std::str::from_utf8(&response[..separator])
        .map_err(|_| std::io::Error::other("response headers are not UTF-8"))?;
    let status = headers
        .split_ascii_whitespace()
        .nth(1)
        .ok_or_else(|| std::io::Error::other("missing response status"))?
        .parse::<u16>()
        .map_err(|_| std::io::Error::other("invalid response status"))?;
    Ok(HttpResult {
        status,
        body: response[separator + 4..].to_vec(),
    })
}

fn json_body(value: Value) -> Vec<u8> {
    serde_json::to_vec(&value).unwrap()
}

#[test]
fn loopback_v1_auth_crud_index_relations_restart_and_durability() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut child, address);

    assert_eq!(
        request(address, "GET", "/v1/health", None, None)
            .unwrap()
            .status,
        401
    );
    assert_eq!(
        request(address, "GET", "/v1/health", None, Some("wrong-token"))
            .unwrap()
            .status,
        401
    );
    let health = request(address, "GET", "/v1/health", None, Some(TOKEN)).unwrap();
    assert_eq!(health.status, 200);
    let health: Value = serde_json::from_slice(&health.body).unwrap();
    assert_eq!(health["api_version"], 1);
    assert_eq!(health["storage"], "v2");

    let unauthorized_document = json_body(json!({"body":{"name":"must not persist"}}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/unauthorized",
            Some(&unauthorized_document),
            None,
        )
        .unwrap()
        .status,
        401
    );
    assert_eq!(
        request(
            address,
            "GET",
            "/v1/collections/people/documents/unauthorized",
            None,
            Some(TOKEN),
        )
        .unwrap()
        .status,
        404
    );

    assert_eq!(
        send_raw(
            address,
            &format!(
                "PUT /v1/collections/people/documents/bad-json HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: 1\r\n\r\nx"
            ),
        )
        .unwrap()
        .status,
        400
    );

    let oversized = send_raw(
        address,
        &format!(
            "PUT /v1/collections/people/documents/oversized HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            2 * 1024 * 1024 + 1
        ),
    )
    .unwrap();
    assert_eq!(oversized.status, 413);
    let chunked = send_raw(
        address,
        &format!(
            "POST /v1/collections/people/indexes HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n"
        ),
    )
    .unwrap();
    assert_eq!(chunked.status, 400);
    let missing_json_type = send_raw(
        address,
        &format!(
            "PUT /v1/collections/people/documents/no-type HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Length: 2\r\n\r\n{{}}"
        ),
    )
    .unwrap();
    assert_eq!(missing_json_type.status, 415);
    assert_eq!(
        request(address, "GET", "/v1/no-such-route", None, Some(TOKEN))
            .unwrap()
            .status,
        404
    );

    let group = json_body(json!({"body":{"name":"Group One"},"references":[]}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/groups/documents/g1",
            Some(&group),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        200
    );
    let person = json_body(json!({
        "body":{"name":"Ada","profile":{"group":"g1"}},
        "references":[{"collection":"groups","id":"g1"}]
    }));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&person),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        200
    );

    let other_group = json_body(json!({"body":{"name":"Group Two"},"references":[]}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/groups/documents/g2",
            Some(&other_group),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        200
    );
    let create_index = json_body(json!({"path":"profile.group"}));
    assert_eq!(
        request(
            address,
            "POST",
            "/v1/collections/people/indexes",
            Some(&create_index),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        201
    );
    assert_eq!(
        request(
            address,
            "POST",
            "/v1/collections/people/indexes",
            Some(&create_index),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        409
    );

    let found = request(
        address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&json_body(json!({
            "path":"profile.group","value":"g1","limit":1,"cursor":null
        }))),
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(found.status, 200);
    let found: Value = serde_json::from_slice(&found.body).unwrap();
    assert_eq!(found["items"][0]["id"], "ada");
    assert!(found["next_cursor"].is_null());
    let got = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(got.status, 200);
    let got: Document = serde_json::from_slice(&got.body).unwrap();
    assert_eq!(got.body["name"], "Ada");
    let followed = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada/references/0",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(followed.status, 200);
    let followed: Document = serde_json::from_slice(&followed.body).unwrap();
    assert_eq!(followed.body["name"], "Group One");
    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/groups/documents/g1",
            None,
            Some(TOKEN)
        )
        .unwrap()
        .status,
        409
    );

    // Killing after an acknowledged durable write proves the file can be
    // reopened by a fresh process without relying on graceful server cleanup.
    child.kill().unwrap();
    assert!(!child.wait().unwrap().success());
    let verify = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .arg(&database)
        .arg("verify")
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let mut child = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut child, address);
    let got = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(got.status, 200);

    let changed = json_body(json!({
        "body":{"name":"Ada Lovelace","profile":{"group":"g2"}},
        "references":[{"collection":"groups","id":"g2"}]
    }));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&changed),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        200
    );
    let query_g1 = request(
        address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&json_body(json!({
            "path":"profile.group","value":"g1","limit":1,"cursor":null
        }))),
        Some(TOKEN),
    )
    .unwrap();
    let query_g1: Value = serde_json::from_slice(&query_g1.body).unwrap();
    assert!(query_g1["items"].as_array().unwrap().is_empty());

    let dangling = json_body(json!({
        "body":{"name":"Ada","profile":{"group":"missing"}},
        "references":[{"collection":"groups","id":"missing"}]
    }));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&dangling),
            Some(TOKEN)
        )
        .unwrap()
        .status,
        409
    );
    let still_changed = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(TOKEN),
    )
    .unwrap();
    let still_changed: Value = serde_json::from_slice(&still_changed.body).unwrap();
    assert_eq!(still_changed["body"]["name"], "Ada Lovelace");

    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/groups/documents/g2",
            None,
            Some(TOKEN)
        )
        .unwrap()
        .status,
        409
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/people/documents/ada",
            None,
            Some(TOKEN)
        )
        .unwrap()
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/groups/documents/g2",
            None,
            Some(TOKEN)
        )
        .unwrap()
        .status,
        204
    );

    stop_gracefully(child);
    let mut reopened = DocumentStore::open(&database).unwrap();
    assert!(reopened.get("people", "ada").unwrap().is_none());
    assert!(reopened.get("groups", "g1").unwrap().is_some());
    drop(reopened);

    let mut restarted = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut restarted, address);
    assert_eq!(
        request(
            address,
            "GET",
            "/v1/collections/groups/documents/g1",
            None,
            Some(TOKEN)
        )
        .unwrap()
        .status,
        200
    );
    stop_gracefully(restarted);
}

#[test]
fn client_admission_is_bounded_and_non_loopback_bind_is_rejected() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 1);
    wait_ready(&mut child, address);

    let mut stalled = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    stalled.write_all(b"GET /v1/health HTTP/1.1\r\n").unwrap();
    stalled.flush().unwrap();
    thread::sleep(Duration::from_millis(50));
    match request(address, "GET", "/v1/health", None, Some(TOKEN)) {
        Ok(full) => assert_eq!(full.status, 503),
        // A refused socket can reset if the server closes before consuming
        // its request bytes, so the overload response is not always readable.
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::ConnectionReset),
    }
    drop(stalled);
    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if request(address, "GET", "/v1/health", None, Some(TOKEN))
            .is_ok_and(|result| result.status == 200)
        {
            break;
        }
        assert!(Instant::now() < deadline, "client slot was not released");
        thread::sleep(Duration::from_millis(20));
    }
    stop_gracefully(child);

    let output = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "serve",
            "--db",
            database.to_str().unwrap(),
            "--auth-file",
            auth_file.to_str().unwrap(),
            "--bind",
            "0.0.0.0:7421",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("loopback"));
}

#[test]
fn file_bound_principals_enforce_exact_permissions() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![
            principal("reader", READ_TOKEN, json!(["read"])),
            principal("queryer", QUERY_TOKEN, json!(["query"])),
            principal("writer", WRITE_TOKEN, json!(["write"])),
            principal("deleter", DELETE_TOKEN, json!(["delete"])),
            principal("indexer", INDEX_TOKEN, json!(["index_admin"])),
        ],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 8);
    wait_ready_with(&mut child, address, READ_TOKEN);

    assert_eq!(
        request(address, "GET", "/v1/health", None, Some(READ_TOKEN))
            .unwrap()
            .status,
        200
    );
    assert_eq!(
        request(address, "GET", "/v1/health", None, Some(QUERY_TOKEN))
            .unwrap()
            .status,
        403
    );

    let group = json_body(json!({"body":{"name":"Group"}}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/groups/documents/g1",
            Some(&group),
            Some(WRITE_TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    let person = json_body(json!({
        "body":{"name":"Ada","profile":{"group":"g1"}},
        "references":[{"collection":"groups","id":"g1"}]
    }));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&person),
            Some(WRITE_TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    let concurrent = (0..8)
        .map(|_| {
            thread::spawn(move || {
                request(
                    address,
                    "GET",
                    "/v1/collections/people/documents/ada",
                    None,
                    Some(READ_TOKEN),
                )
                .unwrap()
                .status
            })
        })
        .collect::<Vec<_>>();
    for request in concurrent {
        assert!(matches!(request.join().unwrap(), 200 | 503));
    }
    let large_document = json_body(json!({"body":{"payload":"x".repeat(900_000)}}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/large",
            Some(&large_document),
            Some(WRITE_TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    let index = json_body(json!({"path":"profile.group"}));
    assert_eq!(
        request(
            address,
            "POST",
            "/v1/collections/people/indexes",
            Some(&index),
            Some(INDEX_TOKEN),
        )
        .unwrap()
        .status,
        201
    );

    let indexed_query = json_body(json!({
        "path":"profile.group","value":"g1","limit":1,"cursor":null
    }));
    let found = request(
        address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&indexed_query),
        Some(QUERY_TOKEN),
    )
    .unwrap();
    assert_eq!(found.status, 200);
    let found: Value = serde_json::from_slice(&found.body).unwrap();
    assert_eq!(found["items"][0]["id"], "ada");
    assert!(found["next_cursor"].is_null());
    let after_query = fs::read(&database).unwrap();
    assert_eq!(
        request(
            address,
            "POST",
            "/v1/collections/people/query/index",
            Some(&indexed_query),
            Some(READ_TOKEN),
        )
        .unwrap()
        .status,
        403
    );
    assert_eq!(fs::read(&database).unwrap(), after_query);

    let document = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(READ_TOKEN),
    )
    .unwrap();
    assert_eq!(document.status, 200);
    let large_read = request(
        address,
        "GET",
        "/v1/collections/people/documents/large",
        None,
        Some(READ_TOKEN),
    )
    .unwrap();
    assert_eq!(large_read.status, 200);
    assert!(large_read.body.len() > 900_000);
    assert!(large_read.body.len() <= 2 * 1024 * 1024);
    let followed = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada/references/0",
        None,
        Some(READ_TOKEN),
    )
    .unwrap();
    assert_eq!(followed.status, 200);
    assert_eq!(
        request(
            address,
            "GET",
            "/v1/collections/people/documents/ada/references/0",
            None,
            Some(QUERY_TOKEN),
        )
        .unwrap()
        .status,
        403
    );
    assert_eq!(
        request(
            address,
            "GET",
            "/v1/collections/people/documents/ada",
            None,
            Some(QUERY_TOKEN),
        )
        .unwrap()
        .status,
        403
    );

    let before_denials = fs::read(&database).unwrap();
    let changed = json_body(json!({"body":{"name":"unauthorized"}}));
    for (method, path, body, token) in [
        (
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(changed.as_slice()),
            READ_TOKEN,
        ),
        (
            "DELETE",
            "/v1/collections/people/documents/ada",
            None,
            READ_TOKEN,
        ),
        (
            "DELETE",
            "/v1/collections/people/documents/ada",
            None,
            WRITE_TOKEN,
        ),
        (
            "POST",
            "/v1/collections/people/indexes",
            Some(index.as_slice()),
            WRITE_TOKEN,
        ),
    ] {
        assert_eq!(
            request(address, method, path, body, Some(token))
                .unwrap()
                .status,
            403
        );
    }
    assert_eq!(fs::read(&database).unwrap(), before_denials);

    let orphan = json_body(json!({"body":{"name":"orphan"}}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/orphan",
            Some(&orphan),
            Some(WRITE_TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/people/documents/orphan",
            None,
            Some(DELETE_TOKEN),
        )
        .unwrap()
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "DELETE",
            "/v1/collections/groups/documents/g1",
            None,
            Some(DELETE_TOKEN),
        )
        .unwrap()
        .status,
        409
    );
    stop_gracefully(child);
}

#[test]
fn auth_config_fails_closed_without_disclosing_tokens() {
    let temp = TempDir::new();
    let database = temp.database();
    let duplicate_token = write_auth_config(
        &database,
        vec![
            principal("one", TOKEN, json!(["read"])),
            principal("two", TOKEN, json!(["write"])),
        ],
    );
    let address = unused_loopback_address();
    let duplicate_result = run_server(&database, &duplicate_token, address, &[]);
    assert!(!duplicate_result.status.success());
    let duplicate_stderr = String::from_utf8_lossy(&duplicate_result.stderr);
    assert!(!duplicate_stderr.contains(TOKEN));
    assert!(duplicate_stderr.contains("duplicate tokens"));
    assert!(!database.exists());

    let duplicate_id = write_auth_config(
        &database,
        vec![
            principal("same-id", READ_TOKEN, json!(["read"])),
            principal("same-id", WRITE_TOKEN, json!(["write"])),
        ],
    );
    let duplicate_id_result = run_server(&database, &duplicate_id, address, &[]);
    assert!(!duplicate_id_result.status.success());
    let duplicate_id_stderr = String::from_utf8_lossy(&duplicate_id_result.stderr);
    assert!(!duplicate_id_stderr.contains(READ_TOKEN));
    assert!(!duplicate_id_stderr.contains(WRITE_TOKEN));

    let short_token = write_auth_config(
        &database,
        vec![principal("short", "too-short", json!(["read"]))],
    );
    let short_token_result = run_server(&database, &short_token, address, &[]);
    assert!(!short_token_result.status.success());
    let short_token_stderr = String::from_utf8_lossy(&short_token_result.stderr);
    assert!(short_token_stderr.contains("invalid token entry"));
    assert!(!short_token_stderr.contains("too-short"));

    let insecure = write_auth_config_with_mode(
        &database,
        vec![principal("reader", READ_TOKEN, json!(["read"]))],
        0o644,
    );
    let insecure_result = run_server(&database, &insecure, address, &[]);
    assert!(!insecure_result.status.success());
    let insecure_stderr = String::from_utf8_lossy(&insecure_result.stderr);
    assert!(insecure_stderr.contains("mode 0600 or 0400"));
    assert!(!insecure_stderr.contains(READ_TOKEN));

    let no_follow = temp.0.join("auth-link.json");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&duplicate_id, &no_follow).unwrap();
    let symlink_result = run_server_with_auth_path(&database, &no_follow, address, &[]);
    assert!(!symlink_result.status.success());
    let symlink_stderr = String::from_utf8_lossy(&symlink_result.stderr);
    assert!(symlink_stderr.contains("cannot open the auth config file"));
    assert!(!symlink_stderr.contains(READ_TOKEN));

    let unsupported = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "serve",
            "--db",
            database.to_str().unwrap(),
            "--token-env",
            "NX4_SERVER_TEST_TOKEN",
        ])
        .output()
        .unwrap();
    assert!(!unsupported.status.success());
    let unsupported_stderr = String::from_utf8_lossy(&unsupported.stderr);
    assert!(unsupported_stderr.contains("--token-env is unsupported"));
    assert!(!unsupported_stderr.contains(TOKEN));

    let missing_auth = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args(["serve", "--db", database.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(!missing_auth.status.success());
    assert!(String::from_utf8_lossy(&missing_auth.stderr).contains("--auth-file FILE is required"));
    assert!(!database.exists());
}

#[test]
fn database_binding_and_query_response_limit_are_enforced() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let other_database = temp.0.join("other.nx4");
    let mismatch = run_server(&other_database, &auth_file, unused_loopback_address(), &[]);
    assert!(!mismatch.status.success());
    assert!(String::from_utf8_lossy(&mismatch.stderr).contains("database binding"));
    assert!(!other_database.exists());

    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut child, address);
    let too_many = json_body(json!({
        "path":"profile.group","value":"g1","limit":2,"cursor":null
    }));
    let response = request(
        address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&too_many),
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(response.status, 400);
    let error: Value = serde_json::from_slice(&response.body).unwrap();
    assert_eq!(error["error"]["code"], "page_limit_too_large");
    stop_gracefully(child);
}

#[test]
fn aggregate_request_budget_and_absolute_deadline_bound_slow_clients() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 8);
    wait_ready(&mut child, address);

    let mut held = Vec::new();
    for index in 0..3 {
        let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
        write!(
            stream,
            "PUT /v1/collections/people/documents/held-{index} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            2 * 1024 * 1024
        )
        .unwrap();
        stream.flush().unwrap();
        held.push(stream);
    }
    thread::sleep(Duration::from_millis(100));
    let fourth = send_raw(
        address,
        &format!(
            "PUT /v1/collections/people/documents/held-four HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            2 * 1024 * 1024
        ),
    )
    .unwrap();
    assert_eq!(fourth.status, 503);
    drop(held);

    let mut slow = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    slow.set_read_timeout(Some(Duration::from_secs(4))).unwrap();
    for byte in b"GET /v1/health HTTP/1.1\r\n" {
        if slow.write_all(&[*byte]).is_err() {
            break;
        }
        slow.flush().unwrap();
        thread::sleep(Duration::from_millis(400));
    }
    let mut response = Vec::new();
    let _ = slow.read_to_end(&mut response);
    let response = String::from_utf8_lossy(&response);
    assert!(
        response.starts_with("HTTP/1.1 408"),
        "slow drip was not timed out"
    );
    drop(slow);

    let deadline = Instant::now() + Duration::from_secs(1);
    loop {
        if request(address, "GET", "/v1/health", None, Some(TOKEN))
            .is_ok_and(|result| result.status == 200)
        {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "released capacity was not reusable"
        );
        thread::sleep(Duration::from_millis(20));
    }
    stop_gracefully(child);
}

#[test]
fn graceful_shutdown_drains_an_in_flight_request_within_its_deadline() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 2);
    wait_ready(&mut child, address);

    let mut incomplete = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    incomplete
        .write_all(b"GET /v1/health HTTP/1.1\r\nHost: localhost\r\n")
        .unwrap();
    thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    stop_gracefully(child);
    assert!(started.elapsed() < Duration::from_millis(4500));
    let mut response = Vec::new();
    let _ = incomplete.read_to_end(&mut response);
    assert!(String::from_utf8_lossy(&response).starts_with("HTTP/1.1 408"));
}

#[test]
fn stopped_server_database_can_be_backed_up_restored_and_restarted_at_new_path() {
    let temp = TempDir::new();
    let database = temp.database();
    let backup = temp.0.join("backup.nx4");
    let restored = temp.0.join("restored.nx4");
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut child, address);

    let group = json_body(json!({"body":{"name":"Group One"},"references":[]}));
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/groups/documents/g1",
            Some(&group),
            Some(TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    let person = json_body(json!({
        "body":{"name":"Ada","profile":{"group":"g1"}},
        "references":[{"collection":"groups","id":"g1"}]
    }));
    assert_eq!(
        request_with_idempotency_key(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&person),
            Some(TOKEN),
            Some("backup-person-1"),
        )
        .unwrap()
        .status,
        200
    );
    let index = json_body(json!({"path":"profile.group"}));
    assert_eq!(
        request(
            address,
            "POST",
            "/v1/collections/people/indexes",
            Some(&index),
            Some(TOKEN),
        )
        .unwrap()
        .status,
        201
    );
    let indexed = request(
        address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&json_body(json!({
            "path":"profile.group","value":"g1","limit":1,"cursor":null
        }))),
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(indexed.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&indexed.body).unwrap()["items"][0]["id"],
        "ada"
    );
    let followed = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada/references/0",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(followed.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&followed.body).unwrap()["body"]["name"],
        "Group One"
    );

    let before_backup = fs::read(&database).unwrap();
    let busy = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "backup",
            database.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!busy.status.success());
    assert!(String::from_utf8_lossy(&busy.stderr).contains("already locked"));
    assert!(!backup.exists());
    assert_eq!(fs::read(&database).unwrap(), before_backup);

    stop_gracefully(child);
    let backed_up = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "backup",
            database.to_str().unwrap(),
            backup.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        backed_up.status.success(),
        "{}",
        String::from_utf8_lossy(&backed_up.stderr)
    );
    assert_eq!(fs::read(&database).unwrap(), before_backup);
    assert_eq!(fs::read(&backup).unwrap(), before_backup);

    let restored_out = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args([
            "restore",
            backup.to_str().unwrap(),
            restored.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        restored_out.status.success(),
        "{}",
        String::from_utf8_lossy(&restored_out.stderr)
    );
    assert_eq!(fs::read(&restored).unwrap(), before_backup);

    let verify = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .arg(&restored)
        .arg("verify")
        .output()
        .unwrap();
    assert!(
        verify.status.success(),
        "{}",
        String::from_utf8_lossy(&verify.stderr)
    );
    let restored_auth = write_auth_config(
        &restored,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let restored_generation = DocumentStore::open(&restored).unwrap().generation();
    let restored_address = unused_loopback_address();
    let mut restored_server = start_server(&restored, &restored_auth, restored_address, 4);
    wait_ready(&mut restored_server, restored_address);
    let restored_replay = request_with_idempotency_key(
        restored_address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&person),
        Some(TOKEN),
        Some("backup-person-1"),
    )
    .unwrap();
    assert_eq!(restored_replay.status, 200);
    let document = request(
        restored_address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(document.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&document.body).unwrap()["body"]["name"],
        "Ada"
    );
    let indexed_after_restore = request(
        restored_address,
        "POST",
        "/v1/collections/people/query/index",
        Some(&json_body(json!({
            "path":"profile.group","value":"g1","limit":1,"cursor":null
        }))),
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(indexed_after_restore.status, 200);
    let reference_after_restore = request(
        restored_address,
        "GET",
        "/v1/collections/people/documents/ada/references/0",
        None,
        Some(TOKEN),
    )
    .unwrap();
    assert_eq!(reference_after_restore.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&reference_after_restore.body).unwrap()["body"]["name"],
        "Group One"
    );
    stop_gracefully(restored_server);
    let mut restored_db = DocumentStore::open(&restored).unwrap();
    restored_db.validate_idempotency_state().unwrap();
    assert_eq!(restored_db.generation(), restored_generation);
}

#[test]
fn idempotent_document_keys_bind_principal_and_exact_request_and_replay_delete() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![
            principal(
                "writer-a",
                WRITE_TOKEN,
                json!(["write", "delete", "index_admin"]),
            ),
            principal("writer-b", DELETE_TOKEN, json!(["write", "delete"])),
            principal("reader", READ_TOKEN, json!(["read"])),
        ],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 8);
    wait_ready_with(&mut child, address, READ_TOKEN);

    let original = json_body(json!({"body":{"value":"original"},"references":[]}));
    let changed = json_body(json!({"body":{"value":"changed"},"references":[]}));
    let applied = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&original),
        Some(WRITE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(applied.status, 200);
    let bytes_after_first_commit = fs::read(&database).unwrap();
    let replay = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&original),
        Some(WRITE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(replay.status, 200);
    let changed_request = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&changed),
        Some(WRITE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(changed_request.status, 409);
    assert_eq!(
        serde_json::from_slice::<Value>(&changed_request.body).unwrap()["error"]["code"],
        "idempotency_key_reused"
    );
    let invalid_reuse = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(b"not-json"),
        Some(WRITE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(invalid_reuse.status, 409);
    let changed_path = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/grace",
        Some(&original),
        Some(WRITE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(changed_path.status, 409);
    assert_eq!(fs::read(&database).unwrap(), bytes_after_first_commit);

    // The same client key is independent for a different authenticated principal.
    let other_principal = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&changed),
        Some(DELETE_TOKEN),
        Some("put-1"),
    )
    .unwrap();
    assert_eq!(other_principal.status, 200);

    let delete = request_with_idempotency_key(
        address,
        "DELETE",
        "/v1/collections/people/documents/ada",
        None,
        Some(WRITE_TOKEN),
        Some("delete-1"),
    )
    .unwrap();
    assert_eq!(delete.status, 204);
    assert_eq!(
        request_with_idempotency_key(
            address,
            "DELETE",
            "/v1/collections/people/documents/ada",
            Some(b"different request"),
            Some(WRITE_TOKEN),
            Some("delete-1"),
        )
        .unwrap()
        .status,
        409
    );
    assert_eq!(
        request_with_idempotency_key(
            address,
            "DELETE",
            "/v1/collections/people/documents/ada",
            None,
            Some(WRITE_TOKEN),
            Some("delete-1"),
        )
        .unwrap()
        .status,
        204
    );
    assert_eq!(
        request(
            address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&original),
            Some(WRITE_TOKEN),
        )
        .unwrap()
        .status,
        200
    );
    assert_eq!(
        request_with_idempotency_key(
            address,
            "DELETE",
            "/v1/collections/people/documents/ada",
            None,
            Some(WRITE_TOKEN),
            Some("delete-1"),
        )
        .unwrap()
        .status,
        204
    );
    let still_present = request(
        address,
        "GET",
        "/v1/collections/people/documents/ada",
        None,
        Some(READ_TOKEN),
    )
    .unwrap();
    assert_eq!(still_present.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&still_present.body).unwrap()["body"]["value"],
        "original"
    );

    // The same principal/key pair in a distinct database has an independent
    // replay namespace.
    let other_database = temp.0.join("other.nx4");
    let other_auth = write_auth_config(
        &other_database,
        vec![principal("writer-a", WRITE_TOKEN, json!(["read", "write"]))],
    );
    let other_address = unused_loopback_address();
    let mut other_server = start_server(&other_database, &other_auth, other_address, 4);
    wait_ready_with(&mut other_server, other_address, WRITE_TOKEN);
    assert_eq!(
        request_with_idempotency_key(
            other_address,
            "PUT",
            "/v1/collections/people/documents/ada",
            Some(&changed),
            Some(WRITE_TOKEN),
            Some("put-1"),
        )
        .unwrap()
        .status,
        200
    );
    stop_gracefully(other_server);

    let too_long_key = "x".repeat(65);
    assert_eq!(
        request_with_idempotency_key(
            address,
            "PUT",
            "/v1/collections/people/documents/other",
            Some(&original),
            Some(WRITE_TOKEN),
            Some(&too_long_key),
        )
        .unwrap()
        .status,
        400
    );
    let duplicate_key_header = send_raw(
        address,
        &format!(
            "GET /v1/health HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {READ_TOKEN}\r\nIdempotency-Key: one\r\nIdempotency-Key: two\r\nContent-Length: 0\r\n\r\n"
        ),
    )
    .unwrap();
    assert_eq!(duplicate_key_header.status, 400);
    let index_body = json_body(json!({"path":"value"}));
    assert_eq!(
        request_with_idempotency_key(
            address,
            "POST",
            "/v1/collections/people/indexes",
            Some(&index_body),
            Some(WRITE_TOKEN),
            Some("index-1"),
        )
        .unwrap()
        .status,
        400
    );
    stop_gracefully(child);
    let mut reopened = DocumentStore::open(&database).unwrap();
    reopened.validate_idempotency_state().unwrap();
}

#[test]
fn idempotent_mutations_obey_permissions_and_concurrent_retries_commit_once() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![
            principal("writer", WRITE_TOKEN, json!(["write"])),
            principal("reader", READ_TOKEN, json!(["read"])),
        ],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 8);
    wait_ready_with(&mut child, address, READ_TOKEN);
    let bytes_before = fs::read(&database).unwrap();
    let document = json_body(json!({"body":{"value":"once"},"references":[]}));
    let unauthorized = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&document),
        Some(READ_TOKEN),
        Some("unauthorized-1"),
    )
    .unwrap();
    assert_eq!(unauthorized.status, 403);
    assert_eq!(fs::read(&database).unwrap(), bytes_before);

    let mut workers = Vec::new();
    for _ in 0..2 {
        let document = document.clone();
        workers.push(thread::spawn(move || {
            request_with_idempotency_key(
                address,
                "PUT",
                "/v1/collections/people/documents/ada",
                Some(&document),
                Some(WRITE_TOKEN),
                Some("concurrent-1"),
            )
            .unwrap()
            .status
        }));
    }
    let statuses = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect::<Vec<_>>();
    assert!(
        statuses
            .iter()
            .all(|status| *status == 200 || *status == 503)
    );
    if statuses.contains(&503) {
        assert_eq!(
            request_with_idempotency_key(
                address,
                "PUT",
                "/v1/collections/people/documents/ada",
                Some(&document),
                Some(WRITE_TOKEN),
                Some("concurrent-1"),
            )
            .unwrap()
            .status,
            200
        );
    }
    stop_gracefully(child);
    let mut reopened = DocumentStore::open(&database).unwrap();
    reopened.validate_idempotency_state().unwrap();
    assert_eq!(reopened.generation(), 1);
    assert_eq!(
        reopened.get("people", "ada").unwrap().unwrap().body["value"],
        "once"
    );
}

#[test]
fn lost_idempotent_ack_replays_after_process_restart_without_new_commit() {
    let temp = TempDir::new();
    let database = temp.database();
    let auth_file = write_auth_config(
        &database,
        vec![principal("pilot", TOKEN, all_permissions())],
    );
    let address = unused_loopback_address();
    let mut child = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut child, address);
    let body = json_body(json!({"body":{"value":"committed"},"references":[]}));
    let mut stream = TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    write!(
        stream,
        "PUT /v1/collections/people/documents/ada HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer {TOKEN}\r\nIdempotency-Key: lost-ack-1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .unwrap();
    stream.write_all(&body).unwrap();
    stream.flush().unwrap();
    // The server emits its response only after the V2 commit is acknowledged.
    // Read one byte, then lose the rest of the response and crash the process.
    let mut first_response_byte = [0u8; 1];
    stream.read_exact(&mut first_response_byte).unwrap();
    assert_eq!(first_response_byte, [b'H']);
    drop(stream);
    child.kill().unwrap();
    let killed = child.wait().unwrap();
    assert!(!killed.success());

    let mut after_crash = DocumentStore::open(&database).unwrap();
    after_crash.validate_idempotency_state().unwrap();
    assert_eq!(after_crash.generation(), 1);
    assert_eq!(
        after_crash.get("people", "ada").unwrap().unwrap().body["value"],
        "committed"
    );
    drop(after_crash);

    let mut restarted = start_server(&database, &auth_file, address, 4);
    wait_ready(&mut restarted, address);
    let replay = request_with_idempotency_key(
        address,
        "PUT",
        "/v1/collections/people/documents/ada",
        Some(&body),
        Some(TOKEN),
        Some("lost-ack-1"),
    )
    .unwrap();
    assert_eq!(replay.status, 200);
    stop_gracefully(restarted);
    let mut after_retry = DocumentStore::open(&database).unwrap();
    after_retry.validate_idempotency_state().unwrap();
    assert_eq!(after_retry.generation(), 1);
    assert_eq!(
        after_retry.get("people", "ada").unwrap().unwrap().body["value"],
        "committed"
    );
}

fn run_server(
    database: &Path,
    auth_file: &Path,
    address: SocketAddr,
    extra_args: &[&str],
) -> std::process::Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nx4"));
    command.args([
        "serve",
        "--db",
        database.to_str().unwrap(),
        "--auth-file",
        auth_file.to_str().unwrap(),
        "--bind",
        &address.to_string(),
    ]);
    command.args(extra_args).output().unwrap()
}

fn run_server_with_auth_path(
    database: &Path,
    auth_file: &Path,
    address: SocketAddr,
    extra_args: &[&str],
) -> std::process::Output {
    run_server(database, auth_file, address, extra_args)
}

fn stop_gracefully(mut child: Child) {
    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn kill(pid: i32, signal: i32) -> i32;
    }
    #[cfg(target_os = "linux")]
    {
        const SIGTERM: i32 = 15;
        let result = unsafe { kill(child.id() as i32, SIGTERM) };
        assert_eq!(result, 0);
    }
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            assert!(status.success(), "server shutdown failed: {status}");
            return;
        }
        assert!(Instant::now() < deadline, "server did not stop gracefully");
        thread::sleep(Duration::from_millis(20));
    }
}
