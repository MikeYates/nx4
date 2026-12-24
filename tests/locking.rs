use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use nx4_engine::{Database, Error};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn temp_path() -> PathBuf {
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("nx4-lock-test-{}-{id}.db", std::process::id()))
}

#[test]
fn lock_holder_helper() {
    let Some(path) = std::env::var_os("NX4_LOCK_HOLDER_PATH") else {
        return;
    };
    let db = Database::open(path).expect("child should acquire the database lock");
    println!("NX4_LOCKED");
    io::stdout().flush().unwrap();
    let mut release = [0u8; 1];
    io::stdin().read_exact(&mut release).unwrap();
    drop(db);
}

#[test]
fn another_process_and_the_cli_report_busy_while_lock_is_held() {
    let database = temp_path();

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "lock_holder_helper", "--nocapture"])
        .env("NX4_LOCK_HOLDER_PATH", &database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    let mut locked = false;
    loop {
        line.clear();
        if reader.read_line(&mut line).unwrap() == 0 {
            break;
        }
        if line.trim() == "NX4_LOCKED" {
            locked = true;
            break;
        }
    }

    let open_result = Database::open(&database);
    let cli_output = Command::new(env!("CARGO_BIN_EXE_nx4"))
        .arg(&database)
        .arg("verify")
        .output()
        .unwrap();

    child.stdin.take().unwrap().write_all(b"x").unwrap();
    let child_status = child.wait().unwrap();

    assert!(locked, "child did not report that it acquired the lock");
    assert!(child_status.success());
    assert!(matches!(open_result, Err(Error::DatabaseBusy)));
    assert_eq!(cli_output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&cli_output.stderr).contains("already locked"));
    assert!(
        Database::open(&database).is_ok(),
        "lock should release on close"
    );
    let _ = std::fs::remove_file(database);
}
