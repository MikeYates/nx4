//! Bounded structured documents and transactional record relationships over
//! the raw NX4 key/value engine. The document layer keeps its metadata in the
//! same database file and updates records, indexes, and reverse references in
//! one raw-engine batch.

use crate::{Batch, Database, Error as StorageError};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

const DOCUMENT_MAGIC: &[u8; 8] = b"NX4DOC\0\0";
const DOCUMENT_STORE_MAGIC: &[u8; 8] = b"NX4META2";
const ENTRY_MAGIC: &[u8; 8] = b"NX4ENT2\0";
const INDEX_MAGIC: &[u8; 8] = b"NX4IDX1\0";
const KEY_PREFIX: &[u8] = b"\0NX4D\x01";
const DOC_KEY: u8 = 1;
const INDEX_DEFS_KEY: u8 = 3;
const MEMBER_KEY: u8 = 6;
const INDEX_POSTING_KEY: u8 = 7;
const REFERENCE_EDGE_KEY: u8 = 8;
const STORE_FORMAT_KEY: u8 = 9;
const DOCUMENT_ENCODING_VERSION: u16 = 2;
const INDEX_BUILD_PAGE_SIZE: usize = 16;
const IDEMPOTENCY_RECORD_PREFIX: &[u8] = b"\0NX4D\x01idempotency\0record\0";
const IDEMPOTENCY_COUNT_KEY: &[u8] = b"\0NX4D\x01idempotency\0count";
const IDEMPOTENCY_RECORD_MAGIC: &[u8; 8] = b"NX4IDEM1";
const IDEMPOTENCY_COUNT_MAGIC: &[u8; 8] = b"NX4IDMC1";
const IDEMPOTENCY_SCAN_PAGE_SIZE: usize = 512;

/// Largest canonical JSON body stored in one document.
pub const MAX_DOCUMENT_SIZE: usize = 1024 * 1024;
/// Maximum UTF-8 bytes in a collection name or record identifier.
pub const MAX_IDENTIFIER_SIZE: usize = 128;
/// Maximum number of declared outgoing references in one document.
pub const MAX_REFERENCES_PER_DOCUMENT: usize = 64;
/// Maximum indexes maintained per collection.
pub const MAX_INDEXES_PER_COLLECTION: usize = 16;
/// Maximum document mutations in one atomic operation.
pub const MAX_DOCUMENT_MUTATIONS: usize = 128;
/// Maximum total encoded document bodies in one mutation call.
pub const MAX_DOCUMENT_BATCH_BYTES: usize = 16 * 1024 * 1024;
/// Maximum bytes in a nested field path or scalar index value.
pub const MAX_INDEX_COMPONENT_SIZE: usize = 1024;
/// Maximum results returned by one bounded page.
pub const MAX_PAGE_SIZE: usize = 512;
/// Maximum bytes in an HTTP `Idempotency-Key` and authenticated principal ID.
pub const MAX_IDEMPOTENCY_COMPONENT_SIZE: usize = 64;
/// Maximum permanently retained idempotent mutation outcomes in one database.
pub const MAX_IDEMPOTENCY_RECORDS: u32 = 4096;

const MAX_ENCODED_DOCUMENT_SIZE: usize =
    MAX_DOCUMENT_SIZE + 2 + 4 + 2 + MAX_REFERENCES_PER_DOCUMENT * (4 + MAX_IDENTIFIER_SIZE * 2);
// `Database::get_many` returns at most one raw batch (32 MiB) of values. Thirty
// maximum-sized encoded documents plus their membership markers fit below it.
const MAX_DOCUMENTS_PER_MULTI_GET: usize = 30;
const MAX_MARKERS_PER_MULTI_GET: usize = 512;

/// A typed reference to a record in the same NX4 file.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRef {
    pub collection: String,
    pub id: String,
}

impl RecordRef {
    pub fn new(collection: impl Into<String>, id: impl Into<String>) -> Self {
        Self {
            collection: collection.into(),
            id: id.into(),
        }
    }
}

/// A JSON object and its declared native record references.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub body: Value,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub references: Vec<RecordRef>,
}

impl Document {
    pub fn new(body: Value) -> Self {
        Self {
            body,
            references: Vec::new(),
        }
    }
}

/// One record mutation. Repeated record IDs in one batch are rejected.
#[derive(Clone, Debug, PartialEq)]
pub enum DocumentMutation {
    Put {
        record: RecordRef,
        document: Document,
    },
    Delete {
        record: RecordRef,
    },
}

impl DocumentMutation {
    pub fn put(record: RecordRef, document: Document) -> Self {
        Self::Put { record, document }
    }

    pub fn delete(record: RecordRef) -> Self {
        Self::Delete { record }
    }
}

/// Errors from the structured document layer.
#[derive(Debug)]
pub enum DocumentError {
    Storage(StorageError),
    InvalidIdentifier(&'static str),
    InvalidDocument(&'static str),
    DocumentTooLarge { actual: usize, max: usize },
    TooManyReferences,
    TooManyIndexes,
    TooManyMutations,
    BatchTooLarge(&'static str),
    ConflictingMutation(RecordRef),
    RecordNotFound(RecordRef),
    IndexNotFound { collection: String, path: String },
    IndexAlreadyExists { collection: String, path: String },
    DanglingReference(RecordRef),
    ReferencedRecord(RecordRef),
    IndexValueNotScalar(String),
    IncompatibleDocumentFormat(u16),
    IncompatibleDocumentMetadata(u16),
    StaleCursor,
    InvalidCursor(&'static str),
    IdempotencyConflict,
    IdempotencyCapacityExceeded,
    InvalidPageSize { requested: usize, max: usize },
    PaginationRequired { max_results: usize },
    Corrupt(&'static str),
}

impl fmt::Display for DocumentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Storage(error) => write!(f, "{error}"),
            Self::InvalidIdentifier(kind) => write!(f, "invalid {kind}"),
            Self::InvalidDocument(reason) => write!(f, "invalid document: {reason}"),
            Self::DocumentTooLarge { actual, max } => {
                write!(f, "document body is {actual} bytes; maximum is {max}")
            }
            Self::TooManyReferences => write!(
                f,
                "document has too many references (maximum {MAX_REFERENCES_PER_DOCUMENT})"
            ),
            Self::TooManyIndexes => write!(
                f,
                "collection has too many indexes (maximum {MAX_INDEXES_PER_COLLECTION})"
            ),
            Self::TooManyMutations => write!(
                f,
                "document batch has too many mutations (maximum {MAX_DOCUMENT_MUTATIONS})"
            ),
            Self::BatchTooLarge(kind) => write!(f, "document batch exceeds the {kind} limit"),
            Self::ConflictingMutation(record) => write!(
                f,
                "record {} / {} appears more than once in the batch",
                record.collection, record.id
            ),
            Self::RecordNotFound(record) => {
                write!(
                    f,
                    "record {} / {} was not found",
                    record.collection, record.id
                )
            }
            Self::IndexNotFound { collection, path } => {
                write!(f, "no index exists for {collection}.{path}")
            }
            Self::IndexAlreadyExists { collection, path } => {
                write!(f, "index already exists for {collection}.{path}")
            }
            Self::DanglingReference(record) => write!(
                f,
                "reference target {} / {} does not exist",
                record.collection, record.id
            ),
            Self::ReferencedRecord(record) => write!(
                f,
                "record {} / {} cannot be deleted while records reference it",
                record.collection, record.id
            ),
            Self::IndexValueNotScalar(path) => write!(
                f,
                "indexed field {path} must be a JSON scalar (string, number, boolean, or null)"
            ),
            Self::IncompatibleDocumentFormat(version) => {
                write!(f, "document encoding version {version} is not supported")
            }
            Self::IncompatibleDocumentMetadata(version) => write!(
                f,
                "structured metadata version {version} is incompatible; this build does not migrate structured formats automatically, so export and recreate the data before upgrading"
            ),
            Self::StaleCursor => write!(f, "page cursor is stale because the database changed"),
            Self::InvalidCursor(reason) => write!(f, "invalid page cursor: {reason}"),
            Self::IdempotencyConflict => write!(
                f,
                "idempotency key was already used for a different request"
            ),
            Self::IdempotencyCapacityExceeded => write!(
                f,
                "database has reached its retained idempotency outcome limit"
            ),
            Self::InvalidPageSize { requested, max } => {
                write!(f, "page size {requested} is invalid; choose 1..={max}")
            }
            Self::PaginationRequired { max_results } => write!(
                f,
                "query has more than {max_results} results; use the paginated query API"
            ),
            Self::Corrupt(reason) => write!(f, "document metadata is corrupt: {reason}"),
        }
    }
}

/// Whether an idempotent mutation was committed now or matched a prior
/// committed outcome.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdempotencyResult {
    Applied,
    Replayed,
}

/// Supported document mutation whose durable v1 response may be replayed.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IdempotencyMutationKind {
    Put,
    Delete,
}

impl std::error::Error for DocumentError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Self::Storage(error) = self {
            Some(error)
        } else {
            None
        }
    }
}

impl From<StorageError> for DocumentError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

pub type DocumentResult<T> = std::result::Result<T, DocumentError>;

/// Opaque, JSON-serializable cursor for one deterministic page query.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageCursor {
    version: u16,
    generation: u64,
    scope: CursorScope,
    position: CursorPosition,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum CursorScope {
    Members {
        collection: String,
    },
    Index {
        collection: String,
        path: String,
        token_hex: String,
    },
    References {
        target: RecordRef,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum CursorPosition {
    Id(String),
    Reference(RecordRef),
}

/// Results and the cursor for the next page, if one exists.
#[derive(Clone, Debug, Serialize)]
pub struct Page<T> {
    pub items: Vec<T>,
    pub next_cursor: Option<PageCursor>,
}

/// One document returned from an indexed page lookup.
#[derive(Clone, Debug, Serialize)]
pub struct IndexedDocument {
    pub id: String,
    pub document: Document,
}

/// A structured document store backed by the versioned NX4 single file.
pub struct DocumentStore {
    database: Database,
    format_initialized: bool,
}

impl DocumentStore {
    pub fn open(path: impl AsRef<Path>) -> DocumentResult<Self> {
        let mut database = Database::open(path)?;
        let format_initialized = match database.get(&store_format_key()?)? {
            Some(bytes) if bytes == DOCUMENT_STORE_MAGIC => true,
            Some(bytes) if bytes.starts_with(b"NX4META") => {
                let version = std::str::from_utf8(&bytes[7..])
                    .ok()
                    .and_then(|value| value.parse::<u16>().ok())
                    .ok_or(DocumentError::Corrupt(
                        "invalid document-store format marker",
                    ))?;
                return Err(DocumentError::IncompatibleDocumentMetadata(version));
            }
            Some(_) => {
                return Err(DocumentError::Corrupt(
                    "invalid document-store format marker",
                ));
            }
            None => {
                if !database.keys_with_prefix(KEY_PREFIX, None, 1)?.is_empty() {
                    return Err(DocumentError::IncompatibleDocumentMetadata(1));
                }
                false
            }
        };
        Ok(Self {
            database,
            format_initialized,
        })
    }

    /// Return `None` when the record is absent. A present document missing
    /// from its collection membership metadata is reported as corruption.
    pub fn get(&mut self, collection: &str, id: &str) -> DocumentResult<Option<Document>> {
        let record = RecordRef::new(collection, id);
        validate_record(&record)?;
        self.read_document(&record)
    }

    pub fn put(&mut self, collection: &str, id: &str, document: Document) -> DocumentResult<()> {
        self.write_batch(vec![DocumentMutation::put(
            RecordRef::new(collection, id),
            document,
        )])
    }

    /// Delete an existing record. Missing IDs return `RecordNotFound`.
    pub fn delete(&mut self, collection: &str, id: &str) -> DocumentResult<()> {
        self.write_batch(vec![DocumentMutation::delete(RecordRef::new(
            collection, id,
        ))])
    }

    /// Apply record, membership, index, and relationship changes atomically.
    pub fn write_batch(&mut self, mutations: Vec<DocumentMutation>) -> DocumentResult<()> {
        self.write_batch_with_extra(mutations, Vec::new())
    }

    /// Commit one HTTP document mutation and its replay outcome in the same
    /// V2 transaction. This is a server support API; the request fingerprint
    /// must cover the exact documented request representation.
    #[doc(hidden)]
    pub fn write_idempotent_mutation(
        &mut self,
        principal_id: &str,
        request_key: &str,
        fingerprint: [u8; 32],
        mutation: DocumentMutation,
    ) -> DocumentResult<IdempotencyResult> {
        self.write_idempotent_mutation_with_limit(
            principal_id,
            request_key,
            fingerprint,
            mutation,
            MAX_IDEMPOTENCY_RECORDS,
        )
    }

    /// Check a previously committed replay record before parsing a retried
    /// body. This lets a completed key conflict fail consistently even when
    /// the new request body is no longer a valid document.
    #[doc(hidden)]
    pub fn check_idempotency_replay(
        &mut self,
        principal_id: &str,
        request_key: &str,
        fingerprint: [u8; 32],
        kind: IdempotencyMutationKind,
    ) -> DocumentResult<bool> {
        validate_idempotency_component(principal_id, false)?;
        validate_idempotency_component(request_key, true)?;
        self.check_existing_idempotency_record(principal_id, request_key, fingerprint, kind.into())
    }

    fn write_idempotent_mutation_with_limit(
        &mut self,
        principal_id: &str,
        request_key: &str,
        fingerprint: [u8; 32],
        mutation: DocumentMutation,
        record_limit: u32,
    ) -> DocumentResult<IdempotencyResult> {
        validate_idempotency_component(principal_id, false)?;
        validate_idempotency_component(request_key, true)?;
        let expected_outcome = match &mutation {
            DocumentMutation::Put { .. } => IdempotencyOutcome::Put,
            DocumentMutation::Delete { .. } => IdempotencyOutcome::Delete,
        };
        let record_key = idempotency_record_key(principal_id, request_key);
        if self.check_existing_idempotency_record(
            principal_id,
            request_key,
            fingerprint,
            expected_outcome,
        )? {
            return Ok(IdempotencyResult::Replayed);
        }

        let count = match self.database.get(IDEMPOTENCY_COUNT_KEY)? {
            Some(bytes) => decode_idempotency_count(&bytes)?,
            None => {
                if !self
                    .database
                    .keys_with_prefix(IDEMPOTENCY_RECORD_PREFIX, None, 1)?
                    .is_empty()
                {
                    return Err(DocumentError::Corrupt(
                        "idempotency outcome count is missing",
                    ));
                }
                0
            }
        };
        if count > record_limit {
            return Err(DocumentError::Corrupt(
                "idempotency outcome count exceeds its configured limit",
            ));
        }
        if count == record_limit {
            return Err(DocumentError::IdempotencyCapacityExceeded);
        }
        let next_count = count
            .checked_add(1)
            .ok_or(DocumentError::IdempotencyCapacityExceeded)?;
        let record_value = encode_idempotency_record(fingerprint, expected_outcome);
        let count_value = encode_idempotency_count(next_count);
        self.write_batch_with_extra(
            vec![mutation],
            vec![
                (record_key, Some(record_value)),
                (IDEMPOTENCY_COUNT_KEY.to_vec(), Some(count_value)),
            ],
        )?;
        Ok(IdempotencyResult::Applied)
    }

    fn check_existing_idempotency_record(
        &mut self,
        principal_id: &str,
        request_key: &str,
        fingerprint: [u8; 32],
        expected_outcome: IdempotencyOutcome,
    ) -> DocumentResult<bool> {
        let record_key = idempotency_record_key(principal_id, request_key);
        let Some(bytes) = self.database.get(&record_key)? else {
            return Ok(false);
        };
        let (stored_fingerprint, stored_outcome) = decode_idempotency_record(&bytes)?;
        if stored_fingerprint != fingerprint {
            return Err(DocumentError::IdempotencyConflict);
        }
        if stored_outcome != expected_outcome {
            return Err(DocumentError::Corrupt(
                "idempotency outcome does not match its request fingerprint",
            ));
        }
        Ok(true)
    }

    /// Validate the bounded replay ledger before an API server starts. The
    /// ledger is append-only for this pilot, so its durable count must match
    /// the exact set of stored outcomes.
    #[doc(hidden)]
    pub fn validate_idempotency_state(&mut self) -> DocumentResult<()> {
        let stored_count = self
            .database
            .get(IDEMPOTENCY_COUNT_KEY)?
            .map(|bytes| decode_idempotency_count(&bytes))
            .transpose()?;
        let mut actual_count = 0u32;
        let mut after = None::<Vec<u8>>;
        loop {
            let keys = self.database.keys_with_prefix(
                IDEMPOTENCY_RECORD_PREFIX,
                after.as_deref(),
                IDEMPOTENCY_SCAN_PAGE_SIZE,
            )?;
            if keys.is_empty() {
                break;
            }
            for key in &keys {
                decode_idempotency_record_key(key)?;
                let Some(bytes) = self.database.get(key)? else {
                    return Err(DocumentError::Corrupt(
                        "idempotency record is missing from the database",
                    ));
                };
                decode_idempotency_record(&bytes)?;
                actual_count = actual_count
                    .checked_add(1)
                    .ok_or(DocumentError::Corrupt("idempotency record count overflow"))?;
                if actual_count > MAX_IDEMPOTENCY_RECORDS {
                    return Err(DocumentError::Corrupt(
                        "idempotency record count exceeds its configured limit",
                    ));
                }
            }
            if keys.len() < IDEMPOTENCY_SCAN_PAGE_SIZE {
                break;
            }
            after = keys.last().cloned();
        }
        if stored_count.unwrap_or(0) != actual_count {
            return Err(DocumentError::Corrupt(
                "idempotency outcome count does not match its records",
            ));
        }
        Ok(())
    }

    fn write_batch_with_extra(
        &mut self,
        mutations: Vec<DocumentMutation>,
        extra_writes: Vec<(Vec<u8>, Option<Vec<u8>>)>,
    ) -> DocumentResult<()> {
        if mutations.is_empty() {
            if extra_writes.is_empty() {
                return Ok(());
            }
            return Err(DocumentError::Corrupt(
                "internal metadata cannot be committed without a document mutation",
            ));
        }
        if mutations.len() > MAX_DOCUMENT_MUTATIONS {
            return Err(DocumentError::TooManyMutations);
        }

        let mut mutation_ids = BTreeSet::new();
        let mut prepared = Vec::with_capacity(mutations.len());
        let mut body_bytes = 0usize;
        for mutation in mutations {
            let record = match &mutation {
                DocumentMutation::Put { record, .. } | DocumentMutation::Delete { record } => {
                    record
                }
            };
            validate_record(record)?;
            if !mutation_ids.insert(record.clone()) {
                return Err(DocumentError::ConflictingMutation(record.clone()));
            }
            let encoded = match &mutation {
                DocumentMutation::Put { document, .. } => {
                    let value = encode_document(document)?;
                    body_bytes = body_bytes
                        .checked_add(value.len())
                        .ok_or(DocumentError::BatchTooLarge("encoded document"))?;
                    if body_bytes > MAX_DOCUMENT_BATCH_BYTES {
                        return Err(DocumentError::BatchTooLarge("encoded document"));
                    }
                    Some(value)
                }
                DocumentMutation::Delete { .. } => None,
            };
            prepared.push((record.clone(), mutation, encoded));
        }

        let records = prepared
            .iter()
            .map(|(record, _, _)| record.clone())
            .collect::<Vec<_>>();
        let old_values = self.read_documents_many(&records)?;
        let mut final_documents = BTreeMap::<RecordRef, Option<Document>>::new();
        let mut old_documents = BTreeMap::<RecordRef, Option<Document>>::new();
        let mut new_encoded = BTreeMap::<RecordRef, Option<Vec<u8>>>::new();
        for ((record, mutation, encoded), old) in prepared.iter().zip(old_values) {
            if matches!(mutation, DocumentMutation::Delete { .. }) && old.is_none() {
                return Err(DocumentError::RecordNotFound(record.clone()));
            }
            let new = match mutation {
                DocumentMutation::Put { document, .. } => Some(document.clone()),
                DocumentMutation::Delete { .. } => None,
            };
            old_documents.insert(record.clone(), old);
            final_documents.insert(record.clone(), new);
            new_encoded.insert(record.clone(), encoded.clone());
        }

        let mut writes = BTreeMap::<Vec<u8>, Option<Vec<u8>>>::new();
        for (record, _, _) in &prepared {
            let is_present = final_documents
                .get(record)
                .expect("final document exists")
                .is_some();
            let value = new_encoded.get(record).expect("encoding exists").clone();
            writes.insert(record_key(record)?, value);
            if is_present {
                writes.insert(member_key(record)?, Some(ENTRY_MAGIC.to_vec()));
            } else {
                writes.insert(member_key(record)?, None);
            }
        }

        self.plan_reference_updates(&prepared, &old_documents, &final_documents, &mut writes)?;
        self.plan_index_updates(&prepared, &old_documents, &final_documents, &mut writes)?;
        if !self.format_initialized {
            writes.insert(store_format_key()?, Some(DOCUMENT_STORE_MAGIC.to_vec()));
        }
        for (key, value) in extra_writes {
            if writes.insert(key, value).is_some() {
                return Err(DocumentError::Corrupt(
                    "internal transaction metadata collides with document data",
                ));
            }
        }

        let mut batch = Batch::new_document_internal();
        for (key, value) in writes {
            match value {
                Some(value) => {
                    batch.put(&key, &value)?;
                }
                None => {
                    batch.delete(&key)?;
                }
            }
        }
        self.database.write_batch(batch)?;
        self.format_initialized = true;
        Ok(())
    }

    /// Follow the `reference_index`th declared reference. A missing source
    /// yields `RecordNotFound`; an out-of-range reference index yields
    /// `InvalidDocument`; a missing target yields `DanglingReference`.
    pub fn follow(
        &mut self,
        source_collection: &str,
        source_id: &str,
        reference_index: usize,
    ) -> DocumentResult<Document> {
        let source = RecordRef::new(source_collection, source_id);
        let document = self
            .get(source_collection, source_id)?
            .ok_or_else(|| DocumentError::RecordNotFound(source.clone()))?;
        let target =
            document
                .references
                .get(reference_index)
                .ok_or(DocumentError::InvalidDocument(
                    "reference index is out of range",
                ))?;
        self.get(&target.collection, &target.id)?
            .ok_or_else(|| DocumentError::DanglingReference(target.clone()))
    }

    /// Create a sparse index for one dot-separated nested JSON field. Records
    /// that omit the field are not indexed; a non-scalar field rejects the
    /// operation.
    pub fn create_index(&mut self, collection: &str, path: &str) -> DocumentResult<()> {
        validate_identifier("collection name", collection)?;
        validate_path(path)?;
        let mut definitions = self.read_index_definitions(collection)?;
        if definitions.iter().any(|current| current == path) {
            return Err(DocumentError::IndexAlreadyExists {
                collection: collection.to_owned(),
                path: path.to_owned(),
            });
        }
        if definitions.len() >= MAX_INDEXES_PER_COLLECTION {
            return Err(DocumentError::TooManyIndexes);
        }

        definitions.push(path.to_owned());
        definitions.sort();
        let mut batch = Batch::new_document_internal();
        batch.put(
            &index_definitions_key(collection)?,
            &encode_index_definitions(&definitions)?,
        )?;
        if !self.format_initialized {
            batch.put(&store_format_key()?, DOCUMENT_STORE_MAGIC)?;
        }
        let prefix = member_prefix(collection)?;
        let mut after = None;
        loop {
            let mut keys = self.database.keys_with_prefix(
                &prefix,
                after.as_deref(),
                INDEX_BUILD_PAGE_SIZE + 1,
            )?;
            let has_more = keys.len() > INDEX_BUILD_PAGE_SIZE;
            if has_more {
                keys.truncate(INDEX_BUILD_PAGE_SIZE);
            }
            let records = keys
                .iter()
                .map(|key| decode_member_id(key, &prefix).map(|id| RecordRef::new(collection, id)))
                .collect::<DocumentResult<Vec<_>>>()?;
            let documents = self.read_page_documents(
                &keys,
                &records,
                "invalid collection membership marker",
                true,
            )?;
            for (record, document) in records.iter().zip(documents) {
                if let Some(token) = index_token(&document.body, path)? {
                    batch.put(
                        &index_posting_key(collection, path, &token, &record.id)?,
                        ENTRY_MAGIC,
                    )?;
                }
            }
            if !has_more {
                break;
            }
            after = keys.last().cloned();
        }
        self.database.write_batch(batch)?;
        self.format_initialized = true;
        Ok(())
    }

    /// Return matching records ordered by identifier. This compatibility
    /// helper is intentionally capped; use `find_indexed_page` for larger
    /// postings so the caller controls result memory.
    pub fn find_indexed(
        &mut self,
        collection: &str,
        path: &str,
        value: &Value,
    ) -> DocumentResult<Vec<(String, Document)>> {
        let page = self.find_indexed_page(collection, path, value, None, MAX_PAGE_SIZE)?;
        if page.next_cursor.is_some() {
            return Err(DocumentError::PaginationRequired {
                max_results: MAX_PAGE_SIZE,
            });
        }
        Ok(page
            .items
            .into_iter()
            .map(|item| (item.id, item.document))
            .collect())
    }

    /// List collection IDs in deterministic bytewise identifier order.
    pub fn list_page(
        &mut self,
        collection: &str,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> DocumentResult<Page<String>> {
        validate_identifier("collection name", collection)?;
        validate_page_size(limit)?;
        let scope = CursorScope::Members {
            collection: collection.to_owned(),
        };
        let after = self.cursor_after_id(cursor, &scope)?;
        let prefix = member_prefix(collection)?;
        let after_key = after
            .as_deref()
            .map(|id| member_key(&RecordRef::new(collection, id)))
            .transpose()?;
        let mut keys = self
            .database
            .keys_with_prefix(&prefix, after_key.as_deref(), limit + 1)?;
        let has_more = keys.len() > limit;
        if has_more {
            keys.truncate(limit);
        }
        let items = keys
            .iter()
            .map(|key| decode_member_id(key, &prefix))
            .collect::<DocumentResult<Vec<_>>>()?;
        let records = items
            .iter()
            .map(|id| RecordRef::new(collection, id))
            .collect::<Vec<_>>();
        self.read_page_documents(
            &keys,
            &records,
            "invalid collection membership marker",
            false,
        )?;
        let next_cursor = if has_more {
            items.last().map(|id| PageCursor {
                version: 1,
                generation: self.generation(),
                scope,
                position: CursorPosition::Id(id.clone()),
            })
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Return one bounded page of documents matching an indexed scalar.
    pub fn find_indexed_page(
        &mut self,
        collection: &str,
        path: &str,
        value: &Value,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> DocumentResult<Page<IndexedDocument>> {
        validate_identifier("collection name", collection)?;
        validate_path(path)?;
        validate_page_size(limit)?;
        let definitions = self.read_index_definitions(collection)?;
        if !definitions.iter().any(|current| current == path) {
            return Err(DocumentError::IndexNotFound {
                collection: collection.to_owned(),
                path: path.to_owned(),
            });
        }
        let token = scalar_token(value, path)?;
        let scope = CursorScope::Index {
            collection: collection.to_owned(),
            path: path.to_owned(),
            token_hex: encode_hex(&token),
        };
        let after = self.cursor_after_id(cursor, &scope)?;
        let prefix = index_posting_prefix(collection, path, &token)?;
        let after_key = after
            .as_deref()
            .map(|id| index_posting_key(collection, path, &token, id))
            .transpose()?;
        let mut keys = self
            .database
            .keys_with_prefix(&prefix, after_key.as_deref(), limit + 1)?;
        let has_more = keys.len() > limit;
        if has_more {
            keys.truncate(limit);
        }
        let ids = keys
            .iter()
            .map(|key| decode_member_id(key, &prefix))
            .collect::<DocumentResult<Vec<_>>>()?;
        let records = ids
            .iter()
            .map(|id| RecordRef::new(collection, id))
            .collect::<Vec<_>>();
        let documents =
            self.read_page_documents(&keys, &records, "invalid index-posting marker", true)?;
        let mut items = Vec::with_capacity(records.len());
        for (id, document) in ids.into_iter().zip(documents) {
            if index_token(&document.body, path)?.as_deref() != Some(token.as_slice()) {
                return Err(DocumentError::Corrupt(
                    "index posting does not match its document field",
                ));
            }
            items.push(IndexedDocument { id, document });
        }
        let next_cursor = if has_more {
            items.last().map(|item| PageCursor {
                version: 1,
                generation: self.generation(),
                scope,
                position: CursorPosition::Id(item.id.clone()),
            })
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    /// Return source records that reference `target`, ordered by collection
    /// and identifier. Cursor invalidation is tied to the database generation.
    pub fn references_page(
        &mut self,
        target: &RecordRef,
        cursor: Option<&PageCursor>,
        limit: usize,
    ) -> DocumentResult<Page<RecordRef>> {
        validate_record(target)?;
        validate_page_size(limit)?;
        let scope = CursorScope::References {
            target: target.clone(),
        };
        let after = self.cursor_after_reference(cursor, &scope)?;
        let prefix = reference_prefix(target)?;
        let after_key = after
            .as_ref()
            .map(|source| reference_edge_key(target, source))
            .transpose()?;
        let mut keys = self
            .database
            .keys_with_prefix(&prefix, after_key.as_deref(), limit + 1)?;
        let has_more = keys.len() > limit;
        if has_more {
            keys.truncate(limit);
        }
        let items = keys
            .iter()
            .map(|key| decode_reference_source(key, &prefix))
            .collect::<DocumentResult<Vec<_>>>()?;
        let documents =
            self.read_page_documents(&keys, &items, "invalid reverse-reference marker", true)?;
        for document in documents {
            if !document.references.contains(target) {
                return Err(DocumentError::Corrupt(
                    "reverse reference does not match its source document",
                ));
            }
        }
        let next_cursor = if has_more {
            items.last().map(|source| PageCursor {
                version: 1,
                generation: self.generation(),
                scope,
                position: CursorPosition::Reference(source.clone()),
            })
        } else {
            None
        };
        Ok(Page { items, next_cursor })
    }

    pub fn generation(&self) -> u64 {
        self.database.generation()
    }

    /// Conservative tracked-memory estimate for the raw key-to-frame index
    /// backing this structured store.
    pub fn index_memory_estimate_bytes(&self) -> usize {
        self.database.index_memory_estimate_bytes()
    }

    pub fn indexed_key_count(&self) -> usize {
        self.database.indexed_key_count()
    }

    pub fn committed_size(&self) -> u64 {
        self.database.committed_size()
    }

    fn read_document(&mut self, record: &RecordRef) -> DocumentResult<Option<Document>> {
        // Document and membership are normally committed in the same frame;
        // request both together so one call validates that frame once.
        let mut documents = self.read_documents_many(std::slice::from_ref(record))?;
        documents
            .pop()
            .ok_or(DocumentError::Corrupt("multi-get omitted a document"))
    }

    fn read_documents_many(
        &mut self,
        records: &[RecordRef],
    ) -> DocumentResult<Vec<Option<Document>>> {
        let mut documents = Vec::with_capacity(records.len());
        // Try the complete mutation group first, which lets get_many checksum
        // each referenced raw frame once. If old values exceed its 32 MiB
        // return bound, split into groups whose maximum document sizes fit.
        for group in records.chunks(MAX_DOCUMENT_MUTATIONS) {
            match self.read_document_group(group) {
                Ok(group_documents) => documents.extend(group_documents),
                Err(DocumentError::Storage(StorageError::LengthLimit {
                    kind: "multi-get values",
                    ..
                })) if group.len() > MAX_DOCUMENTS_PER_MULTI_GET => {
                    for chunk in group.chunks(MAX_DOCUMENTS_PER_MULTI_GET) {
                        documents.extend(self.read_document_group(chunk)?);
                    }
                }
                Err(error) => return Err(error),
            }
        }
        Ok(documents)
    }

    fn read_document_group(
        &mut self,
        records: &[RecordRef],
    ) -> DocumentResult<Vec<Option<Document>>> {
        let mut keys = Vec::with_capacity(records.len() * 2);
        for record in records {
            keys.push(record_key(record)?);
            keys.push(member_key(record)?);
        }
        let mut values = self.database.get_many(&keys)?.into_iter();
        let mut documents = Vec::with_capacity(records.len());
        for _ in records {
            let document = values
                .next()
                .ok_or(DocumentError::Corrupt("multi-get omitted a document key"))?
                .map(|bytes| decode_document(&bytes))
                .transpose()?;
            let membership = values
                .next()
                .ok_or(DocumentError::Corrupt("multi-get omitted a membership key"))?;
            let decoded = match (document, membership) {
                (Some(document), Some(marker)) if marker == ENTRY_MAGIC => Some(document),
                (None, None) => None,
                (Some(_), None) => {
                    return Err(DocumentError::Corrupt(
                        "document is absent from collection membership metadata",
                    ));
                }
                (None, Some(_)) => {
                    return Err(DocumentError::Corrupt(
                        "collection membership points to a missing document",
                    ));
                }
                (Some(_), Some(_)) => {
                    return Err(DocumentError::Corrupt("invalid membership marker"));
                }
            };
            documents.push(decoded);
        }
        if values.next().is_some() {
            return Err(DocumentError::Corrupt("multi-get returned extra values"));
        }
        Ok(documents)
    }

    fn verify_markers_many(
        &mut self,
        keys: &[Vec<u8>],
        reason: &'static str,
    ) -> DocumentResult<()> {
        // Marker values are tiny, so chunk only to keep the request size
        // below get_many's key-count and input-byte limits.
        for chunk in keys.chunks(MAX_MARKERS_PER_MULTI_GET) {
            if self
                .database
                .get_many(chunk)?
                .iter()
                .any(|value| value.as_deref() != Some(ENTRY_MAGIC.as_slice()))
            {
                return Err(DocumentError::Corrupt(reason));
            }
        }
        Ok(())
    }

    fn read_page_documents(
        &mut self,
        entry_keys: &[Vec<u8>],
        records: &[RecordRef],
        entry_error: &'static str,
        retain_documents: bool,
    ) -> DocumentResult<Vec<Document>> {
        if entry_keys.len() != records.len() {
            return Err(DocumentError::Corrupt("page key and record counts differ"));
        }
        let mut keys = Vec::with_capacity(entry_keys.len() * 3);
        keys.extend(entry_keys.iter().cloned());
        for record in records {
            keys.push(record_key(record)?);
            keys.push(member_key(record)?);
        }
        let values = self.database.get_many(&keys)?;
        let mut values = values.into_iter();
        for _ in entry_keys {
            match values.next().flatten() {
                Some(marker) if marker == ENTRY_MAGIC => {}
                _ => return Err(DocumentError::Corrupt(entry_error)),
            }
        }
        let mut documents = Vec::with_capacity(if retain_documents { records.len() } else { 0 });
        for _ in records {
            let bytes = values.next().flatten().ok_or(DocumentError::Corrupt(
                "metadata points to a missing document",
            ))?;
            match values.next().flatten() {
                Some(marker) if marker == ENTRY_MAGIC => {}
                _ => {
                    return Err(DocumentError::Corrupt(
                        "document is absent from collection membership metadata",
                    ));
                }
            }
            let document = decode_document(&bytes)?;
            if retain_documents {
                documents.push(document);
            }
        }
        if values.next().is_some() {
            return Err(DocumentError::Corrupt("multi-get returned extra values"));
        }
        Ok(documents)
    }

    fn read_index_definitions(&mut self, collection: &str) -> DocumentResult<Vec<String>> {
        let Some(bytes) = self.database.get(&index_definitions_key(collection)?)? else {
            return Ok(Vec::new());
        };
        decode_index_definitions(&bytes)
    }

    fn verify_marker(&mut self, key: &[u8], reason: &'static str) -> DocumentResult<()> {
        match self.database.get(key)? {
            Some(marker) if marker == ENTRY_MAGIC => Ok(()),
            Some(_) => Err(DocumentError::Corrupt(reason)),
            None => Err(DocumentError::Corrupt(reason)),
        }
    }

    fn cursor_after_id(
        &self,
        cursor: Option<&PageCursor>,
        expected_scope: &CursorScope,
    ) -> DocumentResult<Option<String>> {
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        self.validate_cursor(cursor, expected_scope)?;
        match &cursor.position {
            CursorPosition::Id(id) => {
                validate_identifier("record identifier", id)
                    .map_err(|_| DocumentError::InvalidCursor("invalid identifier position"))?;
                Ok(Some(id.clone()))
            }
            CursorPosition::Reference(_) => Err(DocumentError::InvalidCursor(
                "position kind does not match this query",
            )),
        }
    }

    fn cursor_after_reference(
        &self,
        cursor: Option<&PageCursor>,
        expected_scope: &CursorScope,
    ) -> DocumentResult<Option<RecordRef>> {
        let Some(cursor) = cursor else {
            return Ok(None);
        };
        self.validate_cursor(cursor, expected_scope)?;
        match &cursor.position {
            CursorPosition::Reference(record) => {
                validate_record(record)
                    .map_err(|_| DocumentError::InvalidCursor("invalid reference position"))?;
                Ok(Some(record.clone()))
            }
            CursorPosition::Id(_) => Err(DocumentError::InvalidCursor(
                "position kind does not match this query",
            )),
        }
    }

    fn validate_cursor(
        &self,
        cursor: &PageCursor,
        expected_scope: &CursorScope,
    ) -> DocumentResult<()> {
        if cursor.version != 1 {
            return Err(DocumentError::InvalidCursor("unsupported cursor version"));
        }
        if cursor.generation != self.generation() {
            return Err(DocumentError::StaleCursor);
        }
        if &cursor.scope != expected_scope {
            return Err(DocumentError::InvalidCursor(
                "cursor belongs to another query",
            ));
        }
        Ok(())
    }

    fn plan_reference_updates(
        &mut self,
        prepared: &[(RecordRef, DocumentMutation, Option<Vec<u8>>)],
        old_documents: &BTreeMap<RecordRef, Option<Document>>,
        final_documents: &BTreeMap<RecordRef, Option<Document>>,
        writes: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> DocumentResult<()> {
        let mut changed_edges = BTreeMap::<Vec<u8>, Option<Vec<u8>>>::new();
        let mut deleted_targets = BTreeSet::new();
        let mut old_edge_keys = Vec::new();
        for (record, _, _) in prepared {
            let old = old_documents.get(record).and_then(Option::as_ref);
            let new = final_documents.get(record).and_then(Option::as_ref);
            let old_refs: BTreeSet<RecordRef> = old
                .into_iter()
                .flat_map(|document| document.references.iter().cloned())
                .collect();
            let new_refs: BTreeSet<RecordRef> = new
                .into_iter()
                .flat_map(|document| document.references.iter().cloned())
                .collect();
            for target in &old_refs {
                let key = reference_edge_key(target, record)?;
                old_edge_keys.push(key);
            }
            for target in old_refs.difference(&new_refs) {
                let key = reference_edge_key(target, record)?;
                changed_edges.insert(key, None);
            }
            for target in new_refs.difference(&old_refs) {
                let key = reference_edge_key(target, record)?;
                let exists = match final_documents.get(target) {
                    Some(document) => document.is_some(),
                    None => self.read_document(target)?.is_some(),
                };
                if !exists {
                    return Err(DocumentError::DanglingReference(target.clone()));
                }
                changed_edges.insert(key, Some(ENTRY_MAGIC.to_vec()));
            }
            if new.is_none() {
                deleted_targets.insert(record.clone());
            }
        }

        self.verify_markers_many(
            &old_edge_keys,
            "source document is missing its reverse-reference marker",
        )?;

        for target in deleted_targets {
            let prefix = reference_prefix(&target)?;
            let mut after = None;
            loop {
                let keys =
                    self.database
                        .keys_with_prefix(&prefix, after.as_deref(), MAX_PAGE_SIZE)?;
                if keys.is_empty() {
                    break;
                }
                for key in &keys {
                    let source = decode_reference_source(key, &prefix)?;
                    self.verify_marker(key, "invalid reverse-reference marker")?;
                    let edge_is_removed = changed_edges.get(key).is_some_and(Option::is_none);
                    if edge_is_removed {
                        continue;
                    }
                    let source_document =
                        self.read_document(&source)?.ok_or(DocumentError::Corrupt(
                            "reverse reference points to a missing source document",
                        ))?;
                    if !source_document.references.contains(&target) {
                        return Err(DocumentError::Corrupt(
                            "reverse reference does not match its source document",
                        ));
                    }
                    return Err(DocumentError::ReferencedRecord(target));
                }
                after = keys.last().cloned();
            }
        }
        for (key, value) in changed_edges {
            writes.insert(key, value);
        }
        Ok(())
    }

    fn plan_index_updates(
        &mut self,
        prepared: &[(RecordRef, DocumentMutation, Option<Vec<u8>>)],
        old_documents: &BTreeMap<RecordRef, Option<Document>>,
        final_documents: &BTreeMap<RecordRef, Option<Document>>,
        writes: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    ) -> DocumentResult<()> {
        let mut definitions = BTreeMap::<String, Vec<String>>::new();
        let mut old_posting_keys = Vec::new();
        for (record, _, _) in prepared {
            if !definitions.contains_key(&record.collection) {
                definitions.insert(
                    record.collection.clone(),
                    self.read_index_definitions(&record.collection)?,
                );
            }
        }
        for (record, _, _) in prepared {
            let paths = definitions
                .get(&record.collection)
                .expect("collection definitions were loaded");
            let old = old_documents.get(record).and_then(Option::as_ref);
            let new = final_documents.get(record).and_then(Option::as_ref);
            for path in paths {
                let old_token = old
                    .map(|document| index_token(&document.body, path))
                    .transpose()?
                    .flatten();
                let new_token = new
                    .map(|document| index_token(&document.body, path))
                    .transpose()?
                    .flatten();
                if let Some(token) = old_token.as_ref() {
                    let key = index_posting_key(&record.collection, path, token, &record.id)?;
                    old_posting_keys.push(key.clone());
                    if old_token != new_token {
                        writes.insert(key, None);
                    }
                }
                if let Some(token) = new_token.as_ref() {
                    let key = index_posting_key(&record.collection, path, token, &record.id)?;
                    if old_documents.get(record).and_then(Option::as_ref).is_none()
                        || old_token.as_ref() != Some(token)
                    {
                        writes.insert(key, Some(ENTRY_MAGIC.to_vec()));
                    }
                }
            }
        }
        self.verify_markers_many(
            &old_posting_keys,
            "old document is missing its index posting",
        )?;
        Ok(())
    }
}

fn validate_record(record: &RecordRef) -> DocumentResult<()> {
    validate_identifier("collection name", &record.collection)?;
    validate_identifier("record identifier", &record.id)
}

fn validate_identifier(kind: &'static str, value: &str) -> DocumentResult<()> {
    if value.is_empty()
        || value.len() > MAX_IDENTIFIER_SIZE
        || value.chars().any(|character| character.is_control())
    {
        Err(DocumentError::InvalidIdentifier(kind))
    } else {
        Ok(())
    }
}

fn validate_idempotency_component(value: &str, request_key: bool) -> DocumentResult<()> {
    let bytes = value.as_bytes();
    let valid = if request_key {
        (1..=MAX_IDEMPOTENCY_COMPONENT_SIZE).contains(&bytes.len())
            && bytes
                .iter()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._~-".contains(byte))
    } else {
        (1..=MAX_IDEMPOTENCY_COMPONENT_SIZE).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && bytes.iter().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._-".contains(byte)
            })
    };
    if valid {
        Ok(())
    } else if request_key {
        Err(DocumentError::InvalidIdentifier("idempotency key"))
    } else {
        Err(DocumentError::InvalidIdentifier("principal ID"))
    }
}

fn idempotency_record_key(principal_id: &str, request_key: &str) -> Vec<u8> {
    let mut key = Vec::with_capacity(
        IDEMPOTENCY_RECORD_PREFIX.len() + 2 + principal_id.len() + request_key.len(),
    );
    key.extend_from_slice(IDEMPOTENCY_RECORD_PREFIX);
    key.push(principal_id.len() as u8);
    key.extend_from_slice(principal_id.as_bytes());
    key.push(request_key.len() as u8);
    key.extend_from_slice(request_key.as_bytes());
    key
}

fn decode_idempotency_record_key(key: &[u8]) -> DocumentResult<(String, String)> {
    let Some(mut tail) = key.strip_prefix(IDEMPOTENCY_RECORD_PREFIX) else {
        return Err(DocumentError::Corrupt("invalid idempotency key prefix"));
    };
    let Some((&principal_len, rest)) = tail.split_first() else {
        return Err(DocumentError::Corrupt("truncated idempotency principal ID"));
    };
    tail = rest;
    let principal_len = usize::from(principal_len);
    if principal_len == 0
        || principal_len > MAX_IDEMPOTENCY_COMPONENT_SIZE
        || tail.len() <= principal_len
    {
        return Err(DocumentError::Corrupt(
            "invalid idempotency principal ID length",
        ));
    }
    let (principal_bytes, rest) = tail.split_at(principal_len);
    let (request_len, rest) = rest
        .split_first()
        .ok_or(DocumentError::Corrupt("truncated idempotency request key"))?;
    let request_len = usize::from(*request_len);
    if request_len == 0 || request_len > MAX_IDEMPOTENCY_COMPONENT_SIZE || rest.len() != request_len
    {
        return Err(DocumentError::Corrupt(
            "invalid idempotency request key length",
        ));
    }
    let principal_id = std::str::from_utf8(principal_bytes)
        .map_err(|_| DocumentError::Corrupt("idempotency principal ID is not UTF-8"))?;
    let request_key = std::str::from_utf8(rest)
        .map_err(|_| DocumentError::Corrupt("idempotency request key is not UTF-8"))?;
    validate_idempotency_component(principal_id, false)
        .map_err(|_| DocumentError::Corrupt("invalid idempotency principal ID"))?;
    validate_idempotency_component(request_key, true)
        .map_err(|_| DocumentError::Corrupt("invalid idempotency request key"))?;
    Ok((principal_id.to_owned(), request_key.to_owned()))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum IdempotencyOutcome {
    Put,
    Delete,
}

impl From<IdempotencyMutationKind> for IdempotencyOutcome {
    fn from(value: IdempotencyMutationKind) -> Self {
        match value {
            IdempotencyMutationKind::Put => Self::Put,
            IdempotencyMutationKind::Delete => Self::Delete,
        }
    }
}

fn encode_idempotency_record(fingerprint: [u8; 32], outcome: IdempotencyOutcome) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(41);
    bytes.extend_from_slice(IDEMPOTENCY_RECORD_MAGIC);
    bytes.extend_from_slice(&fingerprint);
    bytes.push(match outcome {
        IdempotencyOutcome::Put => 1,
        IdempotencyOutcome::Delete => 2,
    });
    bytes
}

fn decode_idempotency_record(bytes: &[u8]) -> DocumentResult<([u8; 32], IdempotencyOutcome)> {
    if bytes.len() != 41 || &bytes[..8] != IDEMPOTENCY_RECORD_MAGIC {
        return Err(DocumentError::Corrupt("invalid idempotency outcome record"));
    }
    let fingerprint = bytes[8..40]
        .try_into()
        .map_err(|_| DocumentError::Corrupt("invalid idempotency fingerprint"))?;
    let outcome = match bytes[40] {
        1 => IdempotencyOutcome::Put,
        2 => IdempotencyOutcome::Delete,
        _ => return Err(DocumentError::Corrupt("unknown idempotency outcome")),
    };
    Ok((fingerprint, outcome))
}

fn encode_idempotency_count(count: u32) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(12);
    bytes.extend_from_slice(IDEMPOTENCY_COUNT_MAGIC);
    bytes.extend_from_slice(&count.to_le_bytes());
    bytes
}

fn decode_idempotency_count(bytes: &[u8]) -> DocumentResult<u32> {
    if bytes.len() != 12 || &bytes[..8] != IDEMPOTENCY_COUNT_MAGIC {
        return Err(DocumentError::Corrupt("invalid idempotency outcome count"));
    }
    let count = u32::from_le_bytes(
        bytes[8..12]
            .try_into()
            .map_err(|_| DocumentError::Corrupt("invalid idempotency outcome count"))?,
    );
    if count > MAX_IDEMPOTENCY_RECORDS {
        return Err(DocumentError::Corrupt(
            "idempotency outcome count exceeds its configured limit",
        ));
    }
    Ok(count)
}

fn validate_path(path: &str) -> DocumentResult<()> {
    if path.is_empty() || path.len() > MAX_INDEX_COMPONENT_SIZE {
        return Err(DocumentError::InvalidIdentifier("nested field path"));
    }
    if path
        .split('.')
        .any(|segment| segment.is_empty() || segment.chars().any(char::is_control))
    {
        return Err(DocumentError::InvalidIdentifier("nested field path"));
    }
    Ok(())
}

fn encode_document(document: &Document) -> DocumentResult<Vec<u8>> {
    if !document.body.is_object() {
        return Err(DocumentError::InvalidDocument("body must be a JSON object"));
    }
    if document.references.len() > MAX_REFERENCES_PER_DOCUMENT {
        return Err(DocumentError::TooManyReferences);
    }
    let body = serde_json::to_vec(&document.body)
        .map_err(|_| DocumentError::InvalidDocument("body could not be encoded as JSON"))?;
    if body.len() > MAX_DOCUMENT_SIZE {
        return Err(DocumentError::DocumentTooLarge {
            actual: body.len(),
            max: MAX_DOCUMENT_SIZE,
        });
    }
    let mut unique = BTreeSet::new();
    for reference in &document.references {
        validate_record(reference)?;
        if !unique.insert(reference) {
            return Err(DocumentError::InvalidDocument("duplicate record reference"));
        }
    }
    let mut output = Vec::with_capacity(
        16 + body.len() + document.references.len() * (4 + MAX_IDENTIFIER_SIZE * 2),
    );
    output.extend_from_slice(DOCUMENT_MAGIC);
    output.extend_from_slice(&DOCUMENT_ENCODING_VERSION.to_le_bytes());
    output.extend_from_slice(&(body.len() as u32).to_le_bytes());
    output.extend_from_slice(&(document.references.len() as u16).to_le_bytes());
    output.extend_from_slice(&body);
    for reference in &document.references {
        append_string(&mut output, &reference.collection)?;
        append_string(&mut output, &reference.id)?;
    }
    Ok(output)
}

fn decode_document(bytes: &[u8]) -> DocumentResult<Document> {
    if bytes.len() < 16 || bytes.len() > MAX_ENCODED_DOCUMENT_SIZE {
        return Err(DocumentError::Corrupt("invalid encoded document length"));
    }
    if &bytes[..8] != DOCUMENT_MAGIC {
        return Err(DocumentError::Corrupt("invalid document marker"));
    }
    let version = u16::from_le_bytes(bytes[8..10].try_into().expect("fixed slice"));
    if version != DOCUMENT_ENCODING_VERSION {
        return Err(DocumentError::IncompatibleDocumentFormat(version));
    }
    let body_len = u32::from_le_bytes(bytes[10..14].try_into().expect("fixed slice")) as usize;
    let reference_count =
        u16::from_le_bytes(bytes[14..16].try_into().expect("fixed slice")) as usize;
    if body_len > MAX_DOCUMENT_SIZE || reference_count > MAX_REFERENCES_PER_DOCUMENT {
        return Err(DocumentError::Corrupt(
            "document field length exceeds its limit",
        ));
    }
    let body_end = 16usize
        .checked_add(body_len)
        .ok_or(DocumentError::Corrupt("document body length overflow"))?;
    if body_end > bytes.len() {
        return Err(DocumentError::Corrupt("truncated document body"));
    }
    let body: Value = serde_json::from_slice(&bytes[16..body_end])
        .map_err(|_| DocumentError::Corrupt("document body is not valid JSON"))?;
    if !body.is_object() {
        return Err(DocumentError::Corrupt("document body is not a JSON object"));
    }
    let mut offset = body_end;
    let mut references = Vec::with_capacity(reference_count);
    let mut unique = BTreeSet::new();
    for _ in 0..reference_count {
        let collection = read_string(bytes, &mut offset, "truncated reference collection")?;
        let id = read_string(bytes, &mut offset, "truncated reference identifier")?;
        let reference = RecordRef::new(collection, id);
        validate_record(&reference)
            .map_err(|_| DocumentError::Corrupt("invalid document reference identifier"))?;
        if !unique.insert(reference.clone()) {
            return Err(DocumentError::Corrupt("duplicate document reference"));
        }
        references.push(reference);
    }
    if offset != bytes.len() {
        return Err(DocumentError::Corrupt("trailing encoded document bytes"));
    }
    Ok(Document { body, references })
}

fn index_token(body: &Value, path: &str) -> DocumentResult<Option<Vec<u8>>> {
    let mut current = body;
    for segment in path.split('.') {
        let Some(next) = current.get(segment) else {
            return Ok(None);
        };
        current = next;
    }
    scalar_token(current, path).map(Some)
}

fn scalar_token(value: &Value, path: &str) -> DocumentResult<Vec<u8>> {
    if !(value.is_null() || value.is_string() || value.is_number() || value.is_boolean()) {
        return Err(DocumentError::IndexValueNotScalar(path.to_owned()));
    }
    let token = serde_json::to_vec(value)
        .map_err(|_| DocumentError::IndexValueNotScalar(path.to_owned()))?;
    if token.len() > MAX_INDEX_COMPONENT_SIZE {
        return Err(DocumentError::BatchTooLarge("index value"));
    }
    Ok(token)
}

fn record_key(record: &RecordRef) -> DocumentResult<Vec<u8>> {
    encode_key(
        DOC_KEY,
        &[record.collection.as_bytes(), record.id.as_bytes()],
    )
}

fn store_format_key() -> DocumentResult<Vec<u8>> {
    encode_key(STORE_FORMAT_KEY, &[])
}

fn member_prefix(collection: &str) -> DocumentResult<Vec<u8>> {
    encode_key(MEMBER_KEY, &[collection.as_bytes()])
}

fn member_key(record: &RecordRef) -> DocumentResult<Vec<u8>> {
    let mut key = member_prefix(&record.collection)?;
    append_ordered_identifier(&mut key, &record.id);
    Ok(key)
}

fn index_definitions_key(collection: &str) -> DocumentResult<Vec<u8>> {
    encode_key(INDEX_DEFS_KEY, &[collection.as_bytes()])
}

fn index_posting_prefix(collection: &str, path: &str, token: &[u8]) -> DocumentResult<Vec<u8>> {
    encode_key(
        INDEX_POSTING_KEY,
        &[collection.as_bytes(), path.as_bytes(), token],
    )
}

fn index_posting_key(
    collection: &str,
    path: &str,
    token: &[u8],
    id: &str,
) -> DocumentResult<Vec<u8>> {
    let mut key = index_posting_prefix(collection, path, token)?;
    append_ordered_identifier(&mut key, id);
    Ok(key)
}

fn reference_prefix(target: &RecordRef) -> DocumentResult<Vec<u8>> {
    encode_key(
        REFERENCE_EDGE_KEY,
        &[target.collection.as_bytes(), target.id.as_bytes()],
    )
}

fn reference_edge_key(target: &RecordRef, source: &RecordRef) -> DocumentResult<Vec<u8>> {
    let mut key = reference_prefix(target)?;
    append_ordered_identifier(&mut key, &source.collection);
    append_ordered_identifier(&mut key, &source.id);
    Ok(key)
}

fn append_ordered_identifier(key: &mut Vec<u8>, identifier: &str) {
    key.extend_from_slice(identifier.as_bytes());
    key.push(0);
}

fn decode_member_id(key: &[u8], prefix: &[u8]) -> DocumentResult<String> {
    let encoded = key
        .strip_prefix(prefix)
        .ok_or(DocumentError::Corrupt("metadata key has the wrong prefix"))?;
    let bytes = encoded
        .strip_suffix(&[0])
        .ok_or(DocumentError::Corrupt("identifier key is not terminated"))?;
    if bytes.contains(&0) {
        return Err(DocumentError::Corrupt(
            "identifier key contains a terminator",
        ));
    }
    let id = std::str::from_utf8(bytes)
        .map_err(|_| DocumentError::Corrupt("identifier key is not UTF-8"))?
        .to_owned();
    validate_identifier("record identifier", &id)
        .map_err(|_| DocumentError::Corrupt("invalid identifier key"))?;
    Ok(id)
}

fn decode_reference_source(key: &[u8], prefix: &[u8]) -> DocumentResult<RecordRef> {
    let encoded = key
        .strip_prefix(prefix)
        .ok_or(DocumentError::Corrupt("reference key has the wrong prefix"))?;
    let body = encoded.strip_suffix(&[0]).ok_or(DocumentError::Corrupt(
        "reference source key is not terminated",
    ))?;
    let separator = body
        .iter()
        .position(|byte| *byte == 0)
        .ok_or(DocumentError::Corrupt(
            "reference source identifier is missing",
        ))?;
    let (collection, remainder) = body.split_at(separator);
    let id = &remainder[1..];
    if id.contains(&0) {
        return Err(DocumentError::Corrupt(
            "reference source key has trailing data",
        ));
    }
    let collection = std::str::from_utf8(collection)
        .map_err(|_| DocumentError::Corrupt("reference source collection is not UTF-8"))?
        .to_owned();
    let id = std::str::from_utf8(id)
        .map_err(|_| DocumentError::Corrupt("reference source identifier is not UTF-8"))?
        .to_owned();
    let source = RecordRef::new(collection, id);
    validate_record(&source).map_err(|_| DocumentError::Corrupt("invalid reference source key"))?;
    Ok(source)
}

fn validate_page_size(limit: usize) -> DocumentResult<()> {
    if limit == 0 || limit > MAX_PAGE_SIZE {
        Err(DocumentError::InvalidPageSize {
            requested: limit,
            max: MAX_PAGE_SIZE,
        })
    } else {
        Ok(())
    }
}

fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 0x0f) as usize] as char);
    }
    output
}

fn encode_key(kind: u8, parts: &[&[u8]]) -> DocumentResult<Vec<u8>> {
    let mut key = Vec::with_capacity(KEY_PREFIX.len() + 1 + parts.len() * 2 + 256);
    key.extend_from_slice(KEY_PREFIX);
    key.push(kind);
    for part in parts {
        let length = u16::try_from(part.len())
            .map_err(|_| DocumentError::InvalidIdentifier("document metadata component"))?;
        key.extend_from_slice(&length.to_le_bytes());
        key.extend_from_slice(part);
    }
    Ok(key)
}

fn encode_index_definitions(paths: &[String]) -> DocumentResult<Vec<u8>> {
    if paths.len() > MAX_INDEXES_PER_COLLECTION {
        return Err(DocumentError::TooManyIndexes);
    }
    let mut output = Vec::new();
    output.extend_from_slice(INDEX_MAGIC);
    output.extend_from_slice(&(paths.len() as u16).to_le_bytes());
    for path in paths {
        validate_path(path)?;
        append_string(&mut output, path)?;
    }
    Ok(output)
}

fn decode_index_definitions(bytes: &[u8]) -> DocumentResult<Vec<String>> {
    if bytes.len() < 10 || &bytes[..8] != INDEX_MAGIC {
        return Err(DocumentError::Corrupt("invalid index-definition encoding"));
    }
    let count = u16::from_le_bytes(bytes[8..10].try_into().expect("fixed slice")) as usize;
    if count > MAX_INDEXES_PER_COLLECTION {
        return Err(DocumentError::Corrupt(
            "index-definition count exceeds its limit",
        ));
    }
    let mut offset = 10;
    let mut paths = Vec::with_capacity(count);
    for _ in 0..count {
        let path = read_string(bytes, &mut offset, "truncated index definition")?;
        validate_path(&path).map_err(|_| DocumentError::Corrupt("invalid index path"))?;
        paths.push(path);
    }
    if offset != bytes.len() || paths.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(DocumentError::Corrupt(
            "index definitions are not strictly ordered",
        ));
    }
    Ok(paths)
}

fn append_string(output: &mut Vec<u8>, value: &str) -> DocumentResult<()> {
    let length = u16::try_from(value.len())
        .map_err(|_| DocumentError::InvalidIdentifier("document metadata component"))?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(value.as_bytes());
    Ok(())
}

fn read_string(bytes: &[u8], offset: &mut usize, reason: &'static str) -> DocumentResult<String> {
    let length_end = offset
        .checked_add(2)
        .ok_or(DocumentError::Corrupt("metadata offset overflow"))?;
    if length_end > bytes.len() {
        return Err(DocumentError::Corrupt(reason));
    }
    let length =
        u16::from_le_bytes(bytes[*offset..length_end].try_into().expect("fixed slice")) as usize;
    *offset = length_end;
    let value_end = offset
        .checked_add(length)
        .ok_or(DocumentError::Corrupt("metadata length overflow"))?;
    if value_end > bytes.len() {
        return Err(DocumentError::Corrupt(reason));
    }
    let value = std::str::from_utf8(&bytes[*offset..value_end])
        .map_err(|_| DocumentError::Corrupt("metadata string is not UTF-8"))?
        .to_owned();
    *offset = value_end;
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    fn temp_path() -> PathBuf {
        let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("nx4-document-test-{}-{id}.db", std::process::id()))
    }

    fn committed_frame_payload_lengths(path: &Path, committed_end: u64) -> Vec<u64> {
        use std::io::{Read, Seek, SeekFrom};

        let mut file = fs::File::open(path).unwrap();
        let mut offset = crate::HEADER_AREA_SIZE;
        let mut lengths = Vec::new();
        while offset < committed_end {
            file.seek(SeekFrom::Start(offset)).unwrap();
            let mut header = [0; crate::FRAME_HEADER_BYTES];
            file.read_exact(&mut header).unwrap();
            let payload_len = u64::from_le_bytes(header[24..32].try_into().unwrap());
            lengths.push(payload_len);
            offset += crate::FRAME_HEADER_BYTES as u64 + payload_len;
        }
        assert_eq!(offset, committed_end);
        lengths
    }

    #[test]
    fn point_document_read_groups_membership_but_rechecks_post_open_corruption() {
        use std::io::{Read, Seek, SeekFrom, Write};

        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store
            .put(
                "people",
                "ada",
                Document::new(serde_json::json!({"name":"Ada"})),
            )
            .unwrap();

        crate::reset_frame_payload_checksum_stats();
        assert_eq!(
            store.get("people", "ada").unwrap().unwrap().body["name"],
            "Ada"
        );
        let (frame_checksums, payload_bytes) = crate::frame_payload_checksum_stats();
        assert_eq!(frame_checksums, 1);
        assert!(payload_bytes > 0);

        let key = record_key(&RecordRef::new("people", "ada")).unwrap();
        let value_offset = crate::HEADER_AREA_SIZE
            + crate::FRAME_HEADER_BYTES as u64
            + crate::OP_HEADER_BYTES as u64
            + key.len() as u64;
        store
            .database
            .file
            .seek(SeekFrom::Start(value_offset))
            .unwrap();
        let mut byte = [0; 1];
        store.database.file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        store
            .database
            .file
            .seek(SeekFrom::Start(value_offset))
            .unwrap();
        store.database.file.write_all(&byte).unwrap();
        store.database.file.sync_data().unwrap();
        let damaged_bytes = fs::read(&path).unwrap();

        crate::reset_frame_payload_checksum_stats();
        assert!(matches!(
            store.get("people", "ada"),
            Err(DocumentError::Storage(StorageError::Corrupt(
                "batch payload checksum mismatch"
            )))
        ));
        assert_eq!(fs::read(&path).unwrap(), damaged_bytes);
        assert_eq!(crate::frame_payload_checksum_stats().0, 1);
        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn indexed_batch_updates_group_full_frame_validation() {
        use std::io::{Read, Seek, SeekFrom, Write};

        const RECORDS: usize = 64;
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store.create_index("people", "group").unwrap();
        let initial = (0..RECORDS)
            .map(|index| {
                DocumentMutation::put(
                    RecordRef::new("people", format!("r{index:03}")),
                    Document::new(serde_json::json!({"group":index % 7,"revision":0})),
                )
            })
            .collect();
        store.write_batch(initial).unwrap();

        let prior_frame_lengths = committed_frame_payload_lengths(&path, store.committed_size());
        assert_eq!(prior_frame_lengths.len(), 2);
        crate::reset_frame_payload_checksum_stats();
        let updates = (0..RECORDS)
            .map(|index| {
                DocumentMutation::put(
                    RecordRef::new("people", format!("r{index:03}")),
                    Document::new(serde_json::json!({
                        "group": (index + 1) % 7,
                        "revision": 1
                    })),
                )
            })
            .collect();
        store.write_batch(updates).unwrap();
        let (frame_checksums, payload_bytes) = crate::frame_payload_checksum_stats();
        let grouped_bytes = prior_frame_lengths[0] + 2 * prior_frame_lengths[1];
        let ungrouped_bytes = prior_frame_lengths[0] + 192 * prior_frame_lengths[1];
        assert_eq!(frame_checksums, 3);
        assert_eq!(payload_bytes, grouped_bytes);
        eprintln!(
            "indexed update verified {frame_checksums} full frames / {payload_bytes} payload bytes; prior per-key path would verify 193 frames / {ungrouped_bytes} payload bytes"
        );
        let moved = store
            .find_indexed("people", "group", &serde_json::json!(1))
            .unwrap();
        assert_eq!(moved.len(), 10);
        assert!(moved.iter().all(|(_, document)| {
            document.body["group"] == 1 && document.body["revision"] == 1
        }));

        let lengths = committed_frame_payload_lengths(&path, store.committed_size());
        assert_eq!(lengths.len(), 3);
        let doc_key = record_key(&RecordRef::new("people", "r000")).unwrap();
        let last_frame_offset = crate::HEADER_AREA_SIZE
            + (crate::FRAME_HEADER_BYTES as u64 + lengths[0])
            + (crate::FRAME_HEADER_BYTES as u64 + lengths[1]);
        let value_offset = last_frame_offset
            + crate::FRAME_HEADER_BYTES as u64
            + crate::OP_HEADER_BYTES as u64
            + doc_key.len() as u64;
        store
            .database
            .file
            .seek(SeekFrom::Start(value_offset))
            .unwrap();
        let mut byte = [0; 1];
        store.database.file.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        store
            .database
            .file
            .seek(SeekFrom::Start(value_offset))
            .unwrap();
        store.database.file.write_all(&byte).unwrap();
        store.database.file.sync_data().unwrap();
        let damaged_bytes = fs::read(&path).unwrap();
        let generation = store.generation();
        let committed_size = store.committed_size();
        crate::reset_frame_payload_checksum_stats();
        assert!(matches!(
            store.put(
                "people",
                "r000",
                Document::new(serde_json::json!({"group":2,"revision":2})),
            ),
            Err(DocumentError::Storage(StorageError::Corrupt(
                "batch payload checksum mismatch"
            )))
        ));
        assert_eq!(store.generation(), generation);
        assert_eq!(store.committed_size(), committed_size);
        assert_eq!(fs::read(&path).unwrap(), damaged_bytes);
        assert_eq!(crate::frame_payload_checksum_stats().0, 1);
        drop(store);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn large_old_document_groups_fall_back_within_multi_get_byte_limit() {
        const RECORDS: usize = 32;
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        let large = Document::new(serde_json::json!({
            "payload": "x".repeat(MAX_DOCUMENT_SIZE - 32)
        }));
        for start in (0..RECORDS).step_by(15) {
            let stop = (start + 15).min(RECORDS);
            let batch = (start..stop)
                .map(|index| {
                    DocumentMutation::put(
                        RecordRef::new("people", format!("r{index:03}")),
                        large.clone(),
                    )
                })
                .collect();
            store.write_batch(batch).unwrap();
        }
        let updates = (0..RECORDS)
            .map(|index| {
                DocumentMutation::put(
                    RecordRef::new("people", format!("r{index:03}")),
                    Document::new(serde_json::json!({"revision":1})),
                )
            })
            .collect();
        store.write_batch(updates).unwrap();
        drop(store);

        let mut reopened = DocumentStore::open(&path).unwrap();
        assert_eq!(
            reopened.get("people", "r031").unwrap().unwrap().body["revision"],
            1
        );
        drop(reopened);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn nested_crud_references_and_deletes_are_atomic_across_reopen() {
        let path = temp_path();
        {
            let mut store = DocumentStore::open(&path).unwrap();
            let target = RecordRef::new("people", "ada");
            store
                .write_batch(vec![
                    DocumentMutation::put(
                        target.clone(),
                        Document::new(
                            serde_json::json!({"name":"Ada","profile":{"city":"London"}}),
                        ),
                    ),
                    DocumentMutation::put(
                        RecordRef::new("notes", "n1"),
                        Document {
                            body: serde_json::json!({"title":"compiler"}),
                            references: vec![target.clone()],
                        },
                    ),
                ])
                .unwrap();
            assert_eq!(
                store.follow("notes", "n1", 0).unwrap().body["profile"]["city"],
                "London"
            );
            assert!(matches!(
                store.follow("notes", "n1", 1),
                Err(DocumentError::InvalidDocument(_))
            ));
            assert!(matches!(
                store.delete("people", "ada"),
                Err(DocumentError::ReferencedRecord(_))
            ));
        }
        {
            let mut store = DocumentStore::open(&path).unwrap();
            assert_eq!(
                store.get("people", "ada").unwrap().unwrap().body["profile"]["city"],
                "London"
            );
            store
                .put(
                    "people",
                    "ada",
                    Document::new(serde_json::json!({"name":"Ada","profile":{"city":"Paris"}})),
                )
                .unwrap();
            assert_eq!(
                store.get("people", "ada").unwrap().unwrap().body["profile"]["city"],
                "Paris"
            );
            store
                .write_batch(vec![
                    DocumentMutation::delete(RecordRef::new("notes", "n1")),
                    DocumentMutation::delete(RecordRef::new("people", "ada")),
                ])
                .unwrap();
            assert!(store.get("people", "ada").unwrap().is_none());
            assert!(matches!(
                store.delete("people", "absent"),
                Err(DocumentError::RecordNotFound(_))
            ));
            assert!(matches!(
                store.follow("notes", "absent", 0),
                Err(DocumentError::RecordNotFound(_))
            ));
        }
        let _ = fs::remove_file(path);
    }

    #[test]
    fn dangling_and_conflicting_batches_leave_no_partial_records() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        let first = RecordRef::new("people", "ada");
        let before = store.generation();
        let result = store.write_batch(vec![
            DocumentMutation::put(
                first.clone(),
                Document::new(serde_json::json!({"name":"Ada"})),
            ),
            DocumentMutation::put(
                RecordRef::new("notes", "n1"),
                Document {
                    body: serde_json::json!({"title":"compiler"}),
                    references: vec![RecordRef::new("people", "missing")],
                },
            ),
        ]);
        assert!(matches!(result, Err(DocumentError::DanglingReference(_))));
        assert_eq!(store.generation(), before);
        assert!(store.get("people", "ada").unwrap().is_none());

        let conflicting = store.write_batch(vec![
            DocumentMutation::put(
                first.clone(),
                Document::new(serde_json::json!({"name":"Ada"})),
            ),
            DocumentMutation::delete(first.clone()),
        ]);
        assert!(matches!(
            conflicting,
            Err(DocumentError::ConflictingMutation(_))
        ));
        assert_eq!(store.generation(), before);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn indexes_are_built_then_incrementally_updated_and_reopened() {
        let path = temp_path();
        {
            let mut store = DocumentStore::open(&path).unwrap();
            store
                .put(
                    "people",
                    "ada",
                    Document::new(serde_json::json!({"profile":{"city":"London"}})),
                )
                .unwrap();
            store
                .put(
                    "people",
                    "grace",
                    Document::new(serde_json::json!({"profile":{"city":"London"}})),
                )
                .unwrap();
            store.create_index("people", "profile.city").unwrap();
            assert_eq!(
                store
                    .find_indexed("people", "profile.city", &serde_json::json!("London"))
                    .unwrap()
                    .len(),
                2
            );
            store
                .put(
                    "people",
                    "ada",
                    Document::new(serde_json::json!({"profile":{"city":"Paris"}})),
                )
                .unwrap();
            store.delete("people", "grace").unwrap();
        }
        {
            let mut store = DocumentStore::open(&path).unwrap();
            let london = store
                .find_indexed("people", "profile.city", &serde_json::json!("London"))
                .unwrap();
            assert!(london.is_empty());
            let paris = store
                .find_indexed("people", "profile.city", &serde_json::json!("Paris"))
                .unwrap();
            assert_eq!(paris.len(), 1);
            assert_eq!(paris[0].0, "ada");
        }
        let _ = fs::remove_file(path);
    }

    #[test]
    fn malformed_inputs_and_incompatible_document_versions_fail_closed() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        assert!(matches!(
            store.put("people", "ada", Document::new(serde_json::json!([]))),
            Err(DocumentError::InvalidDocument(_))
        ));
        let many_references = Document {
            body: serde_json::json!({"name":"Ada"}),
            references: (0..=MAX_REFERENCES_PER_DOCUMENT)
                .map(|index| RecordRef::new("people", format!("person-{index}")))
                .collect(),
        };
        assert!(matches!(
            store.put("people", "ada", many_references),
            Err(DocumentError::TooManyReferences)
        ));
        assert!(matches!(
            store.put(
                "people",
                &"i".repeat(MAX_IDENTIFIER_SIZE + 1),
                Document::new(serde_json::json!({"name":"Ada"})),
            ),
            Err(DocumentError::InvalidIdentifier(_))
        ));
        let large = "x".repeat(MAX_DOCUMENT_SIZE + 1);
        assert!(matches!(
            store.put(
                "people",
                "ada",
                Document::new(serde_json::json!({"large":large})),
            ),
            Err(DocumentError::DocumentTooLarge { .. })
        ));
        let record = RecordRef::new("people", "legacy");
        let mut bytes = encode_document(&Document::new(serde_json::json!({"x":1}))).unwrap();
        bytes[8..10].copy_from_slice(&99u16.to_le_bytes());
        let mut batch = Batch::new_document_internal();
        batch.put(&record_key(&record).unwrap(), &bytes).unwrap();
        store.database.write_batch(batch).unwrap();
        assert!(matches!(
            store.get("people", "legacy"),
            Err(DocumentError::IncompatibleDocumentFormat(99))
        ));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn indexed_non_scalar_and_indexed_missing_value_behaviors_are_explicit() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store
            .put(
                "people",
                "ada",
                Document::new(serde_json::json!({"profile":{"city":"London"}})),
            )
            .unwrap();
        store.create_index("people", "profile.city").unwrap();
        assert!(matches!(
            store.put(
                "people",
                "ada",
                Document::new(serde_json::json!({"profile":{"city":{"name":"London"}}})),
            ),
            Err(DocumentError::IndexValueNotScalar(_))
        ));
        assert_eq!(
            store
                .find_indexed("people", "profile.city", &serde_json::json!("London"))
                .unwrap()
                .len(),
            1
        );
        let _ = fs::remove_file(path);
    }

    #[test]
    fn old_monolithic_document_metadata_is_rejected_without_rewriting_it() {
        let path = temp_path();
        {
            let mut store = DocumentStore::open(&path).unwrap();
            let mut legacy_document =
                encode_document(&Document::new(serde_json::json!({"x":1}))).unwrap();
            legacy_document[8..10].copy_from_slice(&1u16.to_le_bytes());
            let mut batch = Batch::new_document_internal();
            batch
                .put(
                    &record_key(&RecordRef::new("people", "old")).unwrap(),
                    &legacy_document,
                )
                .unwrap();
            batch
                .put(&encode_key(2, &[b"people"]).unwrap(), b"NX4SET1\0\0\0\0\0")
                .unwrap();
            store.database.write_batch(batch).unwrap();
        }
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            DocumentStore::open(&path),
            Err(DocumentError::IncompatibleDocumentMetadata(1))
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn unsupported_document_metadata_marker_is_reported_explicitly() {
        let path = temp_path();
        {
            let mut store = DocumentStore::open(&path).unwrap();
            let mut batch = Batch::new_document_internal();
            batch
                .put(&store_format_key().unwrap(), b"NX4META3")
                .unwrap();
            store.database.write_batch(batch).unwrap();
        }
        assert!(matches!(
            DocumentStore::open(&path),
            Err(DocumentError::IncompatibleDocumentMetadata(3))
        ));
        let _ = fs::remove_file(path);
    }

    #[test]
    fn large_collection_postings_and_reverse_references_page_across_reopen() {
        const RECORDS: usize = 20_000;
        const WRITE_BATCH: usize = 128;
        let path = temp_path();
        let target = RecordRef::new("roots", "root");
        {
            let mut store = DocumentStore::open(&path).unwrap();
            store
                .put(
                    "roots",
                    "root",
                    Document::new(serde_json::json!({"root":true})),
                )
                .unwrap();
            for start in (0..RECORDS).step_by(WRITE_BATCH) {
                let end = (start + WRITE_BATCH).min(RECORDS);
                let mutations = (start..end)
                    .map(|index| {
                        DocumentMutation::put(
                            RecordRef::new("people", format!("r{index:05}")),
                            Document {
                                body: serde_json::json!({"group":"same","number":index}),
                                references: vec![target.clone()],
                            },
                        )
                    })
                    .collect();
                store.write_batch(mutations).unwrap();
            }
            store.create_index("people", "group").unwrap();
        }

        let first_cursor_json;
        let second_page_before_reopen;
        {
            let mut store = DocumentStore::open(&path).unwrap();
            let first = store.list_page("people", None, 173).unwrap();
            assert_eq!(first.items.len(), 173);
            let cursor = first.next_cursor.unwrap();
            first_cursor_json = serde_json::to_string(&cursor).unwrap();
            second_page_before_reopen =
                store.list_page("people", Some(&cursor), 173).unwrap().items;
            assert_eq!(second_page_before_reopen.len(), 173);
        }

        let mut store = DocumentStore::open(&path).unwrap();
        let cursor: PageCursor = serde_json::from_str(&first_cursor_json).unwrap();
        assert_eq!(
            store.list_page("people", Some(&cursor), 173).unwrap().items,
            second_page_before_reopen
        );

        let mut member_ids = Vec::with_capacity(RECORDS);
        let mut member_cursor = None;
        loop {
            let page = store
                .list_page("people", member_cursor.as_ref(), 257)
                .unwrap();
            member_ids.extend(page.items);
            member_cursor = page.next_cursor;
            if member_cursor.is_none() {
                break;
            }
        }
        assert_eq!(member_ids.len(), RECORDS);
        assert!(member_ids.windows(2).all(|pair| pair[0] < pair[1]));
        assert_eq!(member_ids.first().map(String::as_str), Some("r00000"));
        assert_eq!(member_ids.last().map(String::as_str), Some("r19999"));

        let mut indexed = 0usize;
        let mut index_cursor = None;
        loop {
            let page = store
                .find_indexed_page(
                    "people",
                    "group",
                    &serde_json::json!("same"),
                    index_cursor.as_ref(),
                    311,
                )
                .unwrap();
            indexed += page.items.len();
            index_cursor = page.next_cursor;
            if index_cursor.is_none() {
                break;
            }
        }
        assert_eq!(indexed, RECORDS);

        let mut inbound = 0usize;
        let mut references_cursor = None;
        loop {
            let page = store
                .references_page(&target, references_cursor.as_ref(), 401)
                .unwrap();
            inbound += page.items.len();
            references_cursor = page.next_cursor;
            if references_cursor.is_none() {
                break;
            }
        }
        assert_eq!(inbound, RECORDS);

        let before_failed_batch = store.generation();
        let failed = store.write_batch(vec![
            DocumentMutation::put(
                RecordRef::new("people", "r00511"),
                Document::new(serde_json::json!({"group":"moved"})),
            ),
            DocumentMutation::delete(target.clone()),
        ]);
        assert!(matches!(failed, Err(DocumentError::ReferencedRecord(_))));
        assert_eq!(store.generation(), before_failed_batch);
        assert_eq!(
            store.get("people", "r00511").unwrap().unwrap().references,
            vec![target.clone()]
        );

        store
            .put(
                "people",
                "r00511",
                Document::new(serde_json::json!({"group":"moved"})),
            )
            .unwrap();
        store.delete("people", "r00512").unwrap();
        assert!(matches!(
            store.list_page("people", Some(&cursor), 173),
            Err(DocumentError::StaleCursor)
        ));
        drop(store);

        let mut reopened = DocumentStore::open(&path).unwrap();
        let mut moved = 0;
        let mut moved_cursor = None;
        loop {
            let page = reopened
                .find_indexed_page(
                    "people",
                    "group",
                    &serde_json::json!("moved"),
                    moved_cursor.as_ref(),
                    128,
                )
                .unwrap();
            moved += page.items.len();
            moved_cursor = page.next_cursor;
            if moved_cursor.is_none() {
                break;
            }
        }
        assert_eq!(moved, 1);
        let mut same_count = 0usize;
        let mut same_cursor = None;
        loop {
            let page = reopened
                .find_indexed_page(
                    "people",
                    "group",
                    &serde_json::json!("same"),
                    same_cursor.as_ref(),
                    MAX_PAGE_SIZE,
                )
                .unwrap();
            same_count += page.items.len();
            same_cursor = page.next_cursor;
            if same_cursor.is_none() {
                break;
            }
        }
        assert_eq!(same_count, RECORDS - 2);

        let mut member_count = 0usize;
        let mut member_cursor = None;
        loop {
            let page = reopened
                .list_page("people", member_cursor.as_ref(), MAX_PAGE_SIZE)
                .unwrap();
            member_count += page.items.len();
            member_cursor = page.next_cursor;
            if member_cursor.is_none() {
                break;
            }
        }
        assert_eq!(member_count, RECORDS - 1);

        let mut inbound_after_reopen = 0usize;
        let mut references_cursor = None;
        loop {
            let page = reopened
                .references_page(&target, references_cursor.as_ref(), MAX_PAGE_SIZE)
                .unwrap();
            inbound_after_reopen += page.items.len();
            references_cursor = page.next_cursor;
            if references_cursor.is_none() {
                break;
            }
        }
        assert_eq!(inbound_after_reopen, RECORDS - 2);

        let generation_before_delete = reopened.generation();
        assert!(matches!(
            reopened.delete("roots", "root"),
            Err(DocumentError::ReferencedRecord(_))
        ));
        assert_eq!(reopened.generation(), generation_before_delete);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn idempotent_document_mutation_replays_conflicts_and_respects_capacity() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store.validate_idempotency_state().unwrap();
        let mutation = || {
            DocumentMutation::put(
                RecordRef::new("people", "ada"),
                Document::new(serde_json::json!({"name":"Ada"})),
            )
        };
        let fingerprint = [7u8; 32];
        assert_eq!(
            store
                .write_idempotent_mutation_with_limit(
                    "writer-a",
                    "request-1",
                    fingerprint,
                    mutation(),
                    1,
                )
                .unwrap(),
            IdempotencyResult::Applied
        );
        let committed_generation = store.generation();
        assert_eq!(committed_generation, 1);
        assert_eq!(
            store
                .write_idempotent_mutation_with_limit(
                    "writer-a",
                    "request-1",
                    fingerprint,
                    mutation(),
                    1,
                )
                .unwrap(),
            IdempotencyResult::Replayed
        );
        assert_eq!(store.generation(), committed_generation);
        assert!(matches!(
            store.write_idempotent_mutation_with_limit(
                "writer-a",
                "request-1",
                [8u8; 32],
                mutation(),
                1,
            ),
            Err(DocumentError::IdempotencyConflict)
        ));
        assert!(matches!(
            store.write_idempotent_mutation_with_limit(
                "writer-b",
                "request-2",
                [9u8; 32],
                DocumentMutation::put(
                    RecordRef::new("people", "grace"),
                    Document::new(serde_json::json!({"name":"Grace"})),
                ),
                1,
            ),
            Err(DocumentError::IdempotencyCapacityExceeded)
        ));
        assert_eq!(store.generation(), committed_generation);
        store.validate_idempotency_state().unwrap();
        drop(store);

        let mut reopened = DocumentStore::open(&path).unwrap();
        reopened.validate_idempotency_state().unwrap();
        assert_eq!(
            reopened
                .write_idempotent_mutation("writer-a", "request-1", fingerprint, mutation(),)
                .unwrap(),
            IdempotencyResult::Replayed
        );
        assert_eq!(reopened.generation(), committed_generation);
        assert_eq!(
            reopened.get("people", "ada").unwrap().unwrap().body["name"],
            "Ada"
        );
        drop(reopened);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn idempotency_failure_leaves_no_outcome_and_uncertain_commit_reopens_atomically() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store.validate_idempotency_state().unwrap();
        let missing_delete = store.write_idempotent_mutation(
            "writer-a",
            "delete-missing",
            [1u8; 32],
            DocumentMutation::delete(RecordRef::new("people", "missing")),
        );
        assert!(matches!(
            missing_delete,
            Err(DocumentError::RecordNotFound(_))
        ));
        assert_eq!(store.generation(), 0);
        assert!(
            store
                .database
                .get(&idempotency_record_key("writer-a", "delete-missing"))
                .unwrap()
                .is_none()
        );

        store.database.fail_superblock_write_after = Some(1);
        let uncertain = store.write_idempotent_mutation(
            "writer-a",
            "request-uncertain",
            [2u8; 32],
            DocumentMutation::put(
                RecordRef::new("people", "ada"),
                Document::new(serde_json::json!({"name":"Ada"})),
            ),
        );
        assert!(matches!(
            uncertain,
            Err(DocumentError::Storage(StorageError::CommitUncertain(_)))
        ));
        drop(store);

        let mut reopened = DocumentStore::open(&path).unwrap();
        reopened.validate_idempotency_state().unwrap();
        assert_eq!(
            reopened
                .write_idempotent_mutation(
                    "writer-a",
                    "request-uncertain",
                    [2u8; 32],
                    DocumentMutation::put(
                        RecordRef::new("people", "ada"),
                        Document::new(serde_json::json!({"name":"Ada"})),
                    ),
                )
                .unwrap(),
            IdempotencyResult::Replayed
        );
        assert_eq!(reopened.generation(), 1);
        assert_eq!(
            reopened.get("people", "ada").unwrap().unwrap().body["name"],
            "Ada"
        );
        drop(reopened);
        let _ = fs::remove_file(path);
    }

    #[test]
    fn idempotency_ledger_corruption_fails_server_validation() {
        let path = temp_path();
        let mut store = DocumentStore::open(&path).unwrap();
        store
            .write_idempotent_mutation(
                "writer-a",
                "request-1",
                [3u8; 32],
                DocumentMutation::put(
                    RecordRef::new("people", "ada"),
                    Document::new(serde_json::json!({"name":"Ada"})),
                ),
            )
            .unwrap();
        let record_key = idempotency_record_key("writer-a", "request-1");
        let mut corrupt = Batch::new_document_internal();
        corrupt
            .put(&record_key, b"invalid but checksummed record")
            .unwrap();
        store.database.write_batch(corrupt).unwrap();
        assert!(matches!(
            store.validate_idempotency_state(),
            Err(DocumentError::Corrupt(_))
        ));
        drop(store);
        let _ = fs::remove_file(path);
    }
}
