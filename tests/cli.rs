use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

fn temp_path() -> PathBuf {
    let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!("nx4-cli-test-{}-{id}.db", std::process::id()))
}

fn cli(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_nx4"))
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn offline_backup_and_restore_copy_only_verified_v2_files_to_new_paths() {
    let database = temp_path();
    let backup = database.with_extension("backup.nx4");
    let restored = database.with_extension("restored.nx4");
    let database_text = database.to_str().unwrap();

    let created = cli(&[database_text, "put", "6b", "00ff"]);
    assert!(created.status.success());
    let before = fs::read(&database).unwrap();
    let backup_output = cli(&["backup", database_text, backup.to_str().unwrap()]);
    assert!(
        backup_output.status.success(),
        "{}",
        String::from_utf8_lossy(&backup_output.stderr)
    );
    assert_eq!(fs::read(&database).unwrap(), before);
    assert_eq!(fs::read(&backup).unwrap(), before);

    let restore_output = cli(&[
        "restore",
        backup.to_str().unwrap(),
        restored.to_str().unwrap(),
    ]);
    assert!(
        restore_output.status.success(),
        "{}",
        String::from_utf8_lossy(&restore_output.stderr)
    );
    assert_eq!(fs::read(&restored).unwrap(), before);
    let read = cli(&[restored.to_str().unwrap(), "get", "6b"]);
    assert!(read.status.success());
    assert_eq!(String::from_utf8(read.stdout).unwrap().trim(), "00ff");

    let existing = database.with_extension("existing.nx4");
    fs::write(&existing, b"must not be overwritten").unwrap();
    let refused = cli(&[
        "restore",
        backup.to_str().unwrap(),
        existing.to_str().unwrap(),
    ]);
    assert!(!refused.status.success());
    assert_eq!(fs::read(&existing).unwrap(), b"must not be overwritten");

    let _ = fs::remove_file(existing);
    let _ = fs::remove_file(restored);
    let _ = fs::remove_file(backup);
    let _ = fs::remove_file(database);
}

#[test]
fn cli_help_describes_offline_new_path_backup_and_restore() {
    let output = cli(&["--help"]);
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("nx4 backup SOURCE DESTINATION"));
    assert!(help.contains("nx4 restore BACKUP DESTINATION"));
    assert!(help.contains("offline, verified, new destination only"));
}

#[test]
fn cli_writes_reopens_reads_deletes_and_commits_a_batch() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();

    let output = cli(&[database_text, "put", "6b", "00ff"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A distinct process opens the file and reads the committed binary value.
    let output = cli(&[database_text, "get", "6b"]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "00ff");

    let batch_file = database.with_extension("batch");
    fs::write(&batch_file, "put 6c aabb\ndelete 6b\n").unwrap();
    let output = cli(&[database_text, "batch", batch_file.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    let output = cli(&[database_text, "get", "6b"]);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "not found"
    );
    let output = cli(&[database_text, "get", "6c"]);
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "aabb");

    let output = cli(&[database_text, "verify"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("generation=2")
    );

    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}

#[test]
fn invalid_batch_input_does_not_commit_a_prefix() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();
    let batch_file = database.with_extension("batch");
    fs::write(&batch_file, "put 6b 01\nunknown 6c\n").unwrap();

    let output = cli(&[database_text, "batch", batch_file.to_str().unwrap()]);
    assert!(!output.status.success());

    let output = cli(&[database_text, "get", "6b"]);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "not found"
    );
    let output = cli(&[database_text, "verify"]);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("generation=0")
    );

    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}

#[test]
fn structured_cli_creates_reopens_follows_and_queries_nested_documents() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();
    let batch_file = database.with_extension("documents.json");
    fs::write(
        &batch_file,
        r#"{"operations":[
          {"op":"put","collection":"people","id":"ada","document":{"body":{"name":"Ada","profile":{"city":"London"}},"references":[]}},
          {"op":"put","collection":"notes","id":"n1","document":{"body":{"title":"Compiler"},"references":[{"collection":"people","id":"ada"}]}}
        ]}"#,
    )
    .unwrap();
    let output = cli(&[database_text, "doc-batch", batch_file.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );

    // A separate CLI process reopens the file and follows the persisted edge.
    let output = cli(&[database_text, "doc-follow", "notes", "n1", "0"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let followed: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(followed["body"]["profile"]["city"], "London");

    let output = cli(&[database_text, "index-create", "people", "profile.city"]);
    assert!(output.status.success());
    let output = cli(&[
        database_text,
        "doc-find",
        "people",
        "profile.city",
        "\"London\"",
    ]);
    assert!(output.status.success());
    let found: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(found[0]["id"], "ada");

    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}

#[test]
fn malformed_structured_cli_batch_rolls_back_before_reopen() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();
    let batch_file = database.with_extension("documents.json");
    fs::write(
        &batch_file,
        r#"{"operations":[
          {"op":"put","collection":"people","id":"ada","document":{"body":{"name":"Ada"}}},
          {"op":"put","collection":"notes","id":"n1","document":{"body":{"title":"Compiler"},"references":[{"collection":"people","id":"missing"}]}}
        ]}"#,
    )
    .unwrap();
    let output = cli(&[database_text, "doc-batch", batch_file.to_str().unwrap()]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("does not exist"));

    let output = cli(&[database_text, "doc-get", "people", "ada"]);
    assert!(output.status.success());
    assert_eq!(String::from_utf8(output.stdout).unwrap().trim(), "null");
    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}

#[test]
fn raw_cli_cannot_mutate_the_structured_document_namespace() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();
    let reserved_key = "004e58344401726177";

    let output = cli(&[database_text, "put", reserved_key, "aa"]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("reserved for structured documents"));

    let output = cli(&[database_text, "delete", reserved_key]);
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("reserved for structured documents"));

    let batch_file = database.with_extension("batch");
    fs::write(&batch_file, format!("put 6f6b 01\nput {reserved_key} aa\n")).unwrap();
    let output = cli(&[database_text, "batch", batch_file.to_str().unwrap()]);
    assert!(!output.status.success());
    let output = cli(&[database_text, "get", "6f6b"]);
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        "not found"
    );
    let output = cli(&[database_text, "verify"]);
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains("generation=0")
    );

    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}

#[test]
fn paginated_cli_uses_json_cursors_and_rejects_stale_cursor_after_update() {
    let database = temp_path();
    let database_text = database.to_str().unwrap();
    let batch_file = database.with_extension("documents.json");
    fs::write(
        &batch_file,
        r#"{"operations":[
          {"op":"put","collection":"people","id":"a","document":{"body":{"group":"same"}}},
          {"op":"put","collection":"people","id":"b","document":{"body":{"group":"same"}}},
          {"op":"put","collection":"people","id":"c","document":{"body":{"group":"same"}}},
          {"op":"put","collection":"roots","id":"root","document":{"body":{"root":true}}},
          {"op":"put","collection":"notes","id":"n1","document":{"body":{"title":"one"},"references":[{"collection":"roots","id":"root"}]}},
          {"op":"put","collection":"notes","id":"n2","document":{"body":{"title":"two"},"references":[{"collection":"roots","id":"root"}]}}
        ]}"#,
    )
    .unwrap();
    let output = cli(&[database_text, "doc-batch", batch_file.to_str().unwrap()]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        cli(&[database_text, "index-create", "people", "group"])
            .status
            .success()
    );

    let first = cli(&[database_text, "doc-list", "people", "2"]);
    assert!(first.status.success());
    let first: serde_json::Value = serde_json::from_slice(&first.stdout).unwrap();
    assert_eq!(first["items"], serde_json::json!(["a", "b"]));
    let cursor = first["next_cursor"].to_string();
    let second = cli(&[database_text, "doc-list", "people", "2", &cursor]);
    assert!(second.status.success());
    let second: serde_json::Value = serde_json::from_slice(&second.stdout).unwrap();
    assert_eq!(second["items"], serde_json::json!(["c"]));
    assert!(second["next_cursor"].is_null());

    let indexed = cli(&[
        database_text,
        "doc-find-page",
        "people",
        "group",
        "\"same\"",
        "1",
    ]);
    assert!(indexed.status.success());
    let indexed: serde_json::Value = serde_json::from_slice(&indexed.stdout).unwrap();
    assert_eq!(indexed["items"][0]["id"], "a");
    let stale_cursor = indexed["next_cursor"].to_string();

    let references = cli(&[database_text, "doc-references", "roots", "root", "1"]);
    assert!(references.status.success());
    let references: serde_json::Value = serde_json::from_slice(&references.stdout).unwrap();
    assert_eq!(references["items"].as_array().unwrap().len(), 1);
    assert!(references["next_cursor"].is_object());

    assert!(
        cli(&[database_text, "doc-delete", "people", "c"])
            .status
            .success()
    );
    let stale = cli(&[
        database_text,
        "doc-find-page",
        "people",
        "group",
        "\"same\"",
        "1",
        &stale_cursor,
    ]);
    assert!(!stale.status.success());
    assert!(String::from_utf8_lossy(&stale.stderr).contains("page cursor is stale"));

    let _ = fs::remove_file(batch_file);
    let _ = fs::remove_file(database);
}
