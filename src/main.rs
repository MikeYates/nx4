use std::error::Error as StdError;
use std::fs::File;
use std::io::{self, Read};
use std::process::ExitCode;

use nx4_engine::document::{
    Document, DocumentMutation, DocumentStore, MAX_PAGE_SIZE, PageCursor, RecordRef,
};
use nx4_engine::{
    Batch, Database, MAX_BATCH_OPERATIONS, MAX_BATCH_SIZE, MAX_KEY_SIZE, MAX_VALUE_SIZE,
    copy_verified_database_to_new_path,
};
use serde::Deserialize;
use serde_json::Value;

mod server;

const MAX_DOCUMENT_JSON_INPUT: usize = 2 * 1024 * 1024;
const MAX_DOCUMENT_BATCH_JSON_INPUT: usize = 16 * 1024 * 1024;

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<(), Box<dyn StdError>> {
    let mut args = std::env::args().skip(1);
    let path = args.next().ok_or_else(usage_error)?;
    if path == "--help" || path == "-h" {
        println!("{}", usage_text());
        return Ok(());
    }
    if path == "serve" {
        return server::run(args);
    }
    if path == "backup" || path == "restore" {
        let source = args.next().ok_or_else(usage_error)?;
        let destination = args.next().ok_or_else(usage_error)?;
        ensure_no_more(args)?;
        let report = copy_verified_database_to_new_path(&source, &destination)?;
        if path == "backup" {
            println!(
                "ok backup generation={} bytes={} destination={}",
                report.generation, report.bytes, destination
            );
        } else {
            println!(
                "ok restore generation={} bytes={} destination={}",
                report.generation, report.bytes, destination
            );
        }
        return Ok(());
    }
    let command = args.next().ok_or_else(usage_error)?;
    match command.as_str() {
        "put" => {
            let mut db = Database::open(path)?;
            let key = decode_hex(&args.next().ok_or_else(usage_error)?, MAX_KEY_SIZE)?;
            let value = decode_hex(&args.next().ok_or_else(usage_error)?, MAX_VALUE_SIZE)?;
            ensure_no_more(args)?;
            db.put(&key, &value)?;
            println!("ok");
        }
        "get" => {
            let mut db = Database::open(path)?;
            let key = decode_hex(&args.next().ok_or_else(usage_error)?, MAX_KEY_SIZE)?;
            ensure_no_more(args)?;
            match db.get(&key)? {
                Some(value) => println!("{}", encode_hex(&value)),
                None => println!("not found"),
            }
        }
        "delete" => {
            let mut db = Database::open(path)?;
            let key = decode_hex(&args.next().ok_or_else(usage_error)?, MAX_KEY_SIZE)?;
            ensure_no_more(args)?;
            db.delete(&key)?;
            println!("ok");
        }
        "batch" => {
            let mut db = Database::open(path)?;
            let batch_path = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            let batch = read_batch_file(batch_path)?;
            db.write_batch(batch)?;
            println!("ok generation={}", db.generation());
        }
        "verify" => {
            let db = Database::open(path)?;
            ensure_no_more(args)?;
            println!(
                "ok generation={} committed_bytes={}",
                db.generation(),
                db.committed_size()
            );
        }
        "doc-put" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let id = args.next().ok_or_else(usage_error)?;
            let document_path = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            let document = read_document_file(document_path)?;
            DocumentStore::open(path)?.put(&collection, &id, document)?;
            println!("ok");
        }
        "doc-get" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let id = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            let document = DocumentStore::open(path)?.get(&collection, &id)?;
            println!("{}", serde_json::to_string(&document)?);
        }
        "doc-delete" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let id = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            DocumentStore::open(path)?.delete(&collection, &id)?;
            println!("ok");
        }
        "doc-follow" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let id = args.next().ok_or_else(usage_error)?;
            let reference_index = args
                .next()
                .ok_or_else(usage_error)?
                .parse::<usize>()
                .map_err(|_| usage_error())?;
            ensure_no_more(args)?;
            let document = DocumentStore::open(path)?.follow(&collection, &id, reference_index)?;
            println!("{}", serde_json::to_string(&document)?);
        }
        "index-create" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let field_path = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            DocumentStore::open(path)?.create_index(&collection, &field_path)?;
            println!("ok");
        }
        "doc-find" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let field_path = args.next().ok_or_else(usage_error)?;
            let value_text = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            let value: Value = serde_json::from_str(&value_text)?;
            let records =
                DocumentStore::open(path)?.find_indexed(&collection, &field_path, &value)?;
            let output: Vec<Value> = records
                .into_iter()
                .map(|(id, document)| serde_json::json!({"id": id, "document": document}))
                .collect();
            println!("{}", serde_json::to_string(&output)?);
        }
        "doc-list" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let limit = parse_page_size(&args.next().ok_or_else(usage_error)?)?;
            let cursor = args
                .next()
                .map(|text| serde_json::from_str::<PageCursor>(&text))
                .transpose()?;
            ensure_no_more(args)?;
            let page = DocumentStore::open(path)?.list_page(&collection, cursor.as_ref(), limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        "doc-find-page" => {
            let collection = args.next().ok_or_else(usage_error)?;
            let field_path = args.next().ok_or_else(usage_error)?;
            let value_text = args.next().ok_or_else(usage_error)?;
            let limit = parse_page_size(&args.next().ok_or_else(usage_error)?)?;
            let cursor = args
                .next()
                .map(|text| serde_json::from_str::<PageCursor>(&text))
                .transpose()?;
            ensure_no_more(args)?;
            let value: Value = serde_json::from_str(&value_text)?;
            let page = DocumentStore::open(path)?.find_indexed_page(
                &collection,
                &field_path,
                &value,
                cursor.as_ref(),
                limit,
            )?;
            println!("{}", serde_json::to_string(&page)?);
        }
        "doc-references" => {
            let target = RecordRef::new(
                args.next().ok_or_else(usage_error)?,
                args.next().ok_or_else(usage_error)?,
            );
            let limit = parse_page_size(&args.next().ok_or_else(usage_error)?)?;
            let cursor = args
                .next()
                .map(|text| serde_json::from_str::<PageCursor>(&text))
                .transpose()?;
            ensure_no_more(args)?;
            let page =
                DocumentStore::open(path)?.references_page(&target, cursor.as_ref(), limit)?;
            println!("{}", serde_json::to_string(&page)?);
        }
        "doc-batch" => {
            let batch_path = args.next().ok_or_else(usage_error)?;
            ensure_no_more(args)?;
            let mutations = read_document_batch_file(batch_path)?;
            let mut store = DocumentStore::open(path)?;
            store.write_batch(mutations)?;
            println!("ok generation={}", store.generation());
        }
        _ => return Err(usage_error().into()),
    }
    Ok(())
}

fn usage_error() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, usage_text())
}

fn usage_text() -> &'static str {
    "usage: nx4 --help\n\
     nx4 serve --db FILE --auth-file FILE [--bind 127.0.0.1:7421] [--max-clients N]\n\
     nx4 backup SOURCE DESTINATION (offline, verified, new destination only)\n\
     nx4 restore BACKUP DESTINATION (offline, verified, new destination only)\n\
     nx4 <database> <put KEY_HEX VALUE_HEX | get KEY_HEX | delete KEY_HEX | batch FILE | verify | doc-put COLLECTION ID JSON_FILE | doc-get COLLECTION ID | doc-delete COLLECTION ID | doc-follow COLLECTION ID REF_INDEX | index-create COLLECTION FIELD_PATH | doc-find COLLECTION FIELD_PATH JSON_VALUE | doc-list COLLECTION LIMIT [CURSOR_JSON] | doc-find-page COLLECTION FIELD_PATH JSON_VALUE LIMIT [CURSOR_JSON] | doc-references TARGET_COLLECTION TARGET_ID LIMIT [CURSOR_JSON] | doc-batch JSON_FILE>; use - for an empty raw key or value"
}

fn parse_page_size(value: &str) -> io::Result<usize> {
    let limit = value
        .parse::<usize>()
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "page size must be an integer"))?;
    if limit == 0 || limit > MAX_PAGE_SIZE {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("page size must be between 1 and {MAX_PAGE_SIZE}"),
        ));
    }
    Ok(limit)
}

fn ensure_no_more(mut args: impl Iterator<Item = String>) -> io::Result<()> {
    if args.next().is_some() {
        Err(usage_error())
    } else {
        Ok(())
    }
}

fn decode_hex(input: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
    if input == "-" {
        return Ok(Vec::new());
    }
    if !input.len().is_multiple_of(2) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hex input must contain an even number of digits",
        ));
    }
    if input.len() / 2 > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("hex input exceeds the {max_bytes}-byte limit"),
        ));
    }
    let mut result = Vec::with_capacity(input.len() / 2);
    let (pairs, _) = input.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let high = hex_digit(pair[0])?;
        let low = hex_digit(pair[1])?;
        result.push((high << 4) | low);
    }
    Ok(result)
}

fn hex_digit(byte: u8) -> io::Result<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "hex input contains a non-hex digit",
        )),
    }
}

fn encode_hex(input: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(input.len() * 2);
    for byte in input {
        result.push(HEX[(byte >> 4) as usize] as char);
        result.push(HEX[(byte & 0x0f) as usize] as char);
    }
    result
}

fn read_batch_file(path: String) -> io::Result<Batch> {
    let file = File::open(path)?;
    let max_input = (MAX_BATCH_SIZE * 2 + MAX_BATCH_OPERATIONS * 32) as u64;
    let mut bytes = Vec::new();
    file.take(max_input + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > max_input {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "batch input exceeds the CLI size limit",
        ));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "batch file must be UTF-8"))?;
    let mut batch = Batch::new();
    for (line_number, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut fields = line.split_whitespace();
        let operation = match (fields.next(), fields.next(), fields.next(), fields.next()) {
            (Some("put"), Some(key), Some(value), None) => {
                let key = decode_hex(key, MAX_KEY_SIZE)?;
                let value = decode_hex(value, MAX_VALUE_SIZE)?;
                batch.put(&key, &value)
            }
            (Some("delete"), Some(key), None, None) => {
                let key = decode_hex(key, MAX_KEY_SIZE)?;
                batch.delete(&key)
            }
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("invalid batch operation on line {}", line_number + 1),
                ));
            }
        };
        operation.map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    }
    Ok(batch)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DocumentBatchFile {
    operations: Vec<DocumentBatchOperation>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum DocumentBatchOperation {
    Put {
        collection: String,
        id: String,
        document: Document,
    },
    Delete {
        collection: String,
        id: String,
    },
}

fn read_document_file(path: String) -> io::Result<Document> {
    let bytes = read_limited_file(path, MAX_DOCUMENT_JSON_INPUT)?;
    serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))
}

fn read_document_batch_file(path: String) -> io::Result<Vec<DocumentMutation>> {
    let bytes = read_limited_file(path, MAX_DOCUMENT_BATCH_JSON_INPUT)?;
    let input: DocumentBatchFile = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
    Ok(input
        .operations
        .into_iter()
        .map(|operation| match operation {
            DocumentBatchOperation::Put {
                collection,
                id,
                document,
            } => DocumentMutation::put(RecordRef::new(collection, id), document),
            DocumentBatchOperation::Delete { collection, id } => {
                DocumentMutation::delete(RecordRef::new(collection, id))
            }
        })
        .collect())
}

fn read_limited_file(path: String, maximum: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::new();
    file.take(maximum as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > maximum {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("JSON input exceeds the {maximum}-byte CLI limit"),
        ));
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_round_trips_binary_data() {
        assert_eq!(
            decode_hex(&encode_hex(&[0, 1, 127, 128, 255]), MAX_VALUE_SIZE).unwrap(),
            [0, 1, 127, 128, 255]
        );
        assert!(decode_hex("0", MAX_VALUE_SIZE).is_err());
        assert!(decode_hex("0g", MAX_VALUE_SIZE).is_err());
        assert!(decode_hex("0000", 1).is_err());
    }
}
