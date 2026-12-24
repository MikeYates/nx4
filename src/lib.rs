//! Minimal, single-file append-only storage for Project NX4.
//!
//! The log is committed by alternating checksummed superblocks. Batch bytes
//! are synced before the new superblocks are published, so an incomplete tail
//! is ignored during recovery and an interrupted header update leaves a valid
//! synced generation available. A bounded volatile key-to-frame index is
//! rebuilt only from fully verified committed frames. This is a foundation,
//! not a production-ready database.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

pub mod document;
pub mod experimental_v3;

#[cfg(test)]
mod checkpoint_prototype;

const FORMAT_VERSION: u32 = 2;
const HEADER_MAGIC: &[u8; 8] = b"NX4DB\0\r\n";
const LEGACY_V1_MAGIC: &[u8; 8] = b"NX4DB001";
const FRAME_MAGIC: &[u8; 4] = b"NX4T";
const HEADER_PAGE_SIZE: usize = 4096;
const HEADER_SLOT_SIZE: u64 = HEADER_PAGE_SIZE as u64;
const HEADER_AREA_SIZE: u64 = (HEADER_PAGE_SIZE * 2) as u64;
const HEADER_CHECKSUM_START: usize = 40;
const HEADER_CHECKSUM_END: usize = 44;
const FRAME_HEADER_BYTES: usize = 40;
// Frame payload scans are sequential. This bounds read-ahead while reducing
// tiny file reads to page-sized batches; large frames continue to stream.
const FRAME_READ_BUFFER_SIZE: usize = 8 * 1024;
const OP_HEADER_BYTES: usize = 13;
const DOCUMENT_NAMESPACE_PREFIX: &[u8] = b"\0NX4D\x01";
const KEY_INDEX_ENTRY_ESTIMATE_OVERHEAD: usize = 192;
const MAX_PREFIX_SCAN_PAGE: usize = 513;
const MAX_PREFIX_SCAN_BYTES: usize = 16 * 1024 * 1024;
const MAX_MULTI_GET_KEYS: usize = MAX_PREFIX_SCAN_PAGE * 3;

/// Maximum number of distinct live raw keys represented in the rebuilt index.
pub const MAX_INDEXED_KEYS: usize = 262_144;
/// Conservative tracked-memory budget for the volatile key-to-frame index.
pub const MAX_KEY_INDEX_MEMORY_BYTES: usize = 64 * 1024 * 1024;
const VERIFIED_COPY_CHUNK_BYTES: usize = 64 * 1024;

/// Result of copying a fully verified V2 database to a new file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedDatabaseCopyReport {
    pub generation: u64,
    pub bytes: u64,
}

/// The largest key that can be stored.
pub const MAX_KEY_SIZE: usize = 1024 * 1024;
/// The largest value that can be stored or returned by [`Database::get`].
pub const MAX_VALUE_SIZE: usize = 16 * 1024 * 1024;
/// Maximum encoded size of a single atomic batch.
pub const MAX_BATCH_SIZE: usize = 32 * 1024 * 1024;
/// Maximum number of operations in one atomic batch.
pub const MAX_BATCH_OPERATIONS: usize = 100_000;

/// Storage errors. Corruption errors indicate that the committed prefix could
/// not be trusted; NX4 never silently skips damaged committed data.
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    /// Another independently opened handle or process currently owns the file.
    DatabaseBusy,
    /// The path exists but has no complete initial superblock yet.
    InitializationIncomplete,
    Corrupt(&'static str),
    IncompatibleFormat(u32),
    IncompatibleLayout {
        version: u32,
        page_size: u32,
    },
    LengthLimit {
        kind: &'static str,
        actual: u64,
        max: u64,
    },
    TooManyOperations,
    /// A raw API attempted to mutate keys reserved for structured documents.
    ReservedKeyNamespace,
    /// Rebuilding or growing the volatile index would exceed its fixed budget.
    KeyIndexCapacityExceeded {
        entries: usize,
        estimated_bytes: usize,
        max_entries: usize,
        max_bytes: usize,
    },
    /// The allocator could not reserve room for the bounded key index.
    KeyIndexAllocationFailed,
    /// A cursor was created for a previous committed generation.
    StaleCursor,
    /// Superblock publication or sync failed after batch data was synced.
    /// Reopen the database to learn whether the commit reached stable storage.
    CommitUncertain(io::Error),
    /// A prior uncertain commit means this handle cannot safely keep writing.
    DatabaseNeedsReopen,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "I/O error: {error}"),
            Self::DatabaseBusy => {
                write!(f, "database is already locked by another handle or process")
            }
            Self::InitializationIncomplete => write!(
                f,
                "database file has not been initialized; retry if another process is creating it"
            ),
            Self::Corrupt(reason) => write!(f, "database is corrupt: {reason}"),
            Self::IncompatibleFormat(version) => {
                write!(f, "database format version {version} is not supported")
            }
            Self::IncompatibleLayout { version, page_size } => write!(
                f,
                "database format version {version} uses unsupported header page size {page_size}"
            ),
            Self::LengthLimit { kind, actual, max } => {
                write!(f, "{kind} length {actual} exceeds the limit {max}")
            }
            Self::TooManyOperations => write!(f, "batch contains too many operations"),
            Self::ReservedKeyNamespace => write!(
                f,
                "raw mutation uses the key namespace reserved for structured documents"
            ),
            Self::KeyIndexCapacityExceeded {
                entries,
                estimated_bytes,
                max_entries,
                max_bytes,
            } => write!(
                f,
                "database key index would require {entries} entries and an estimated {estimated_bytes} bytes; limits are {max_entries} entries and {max_bytes} bytes"
            ),
            Self::KeyIndexAllocationFailed => {
                write!(
                    f,
                    "could not reserve memory for the bounded database key index"
                )
            }
            Self::StaleCursor => write!(f, "scan cursor belongs to a previous database generation"),
            Self::CommitUncertain(error) => write!(
                f,
                "commit outcome is uncertain because superblock publication or sync failed: {error}; reopen the database"
            ),
            Self::DatabaseNeedsReopen => {
                write!(
                    f,
                    "database handle is unusable after an uncertain commit; reopen it"
                )
            }
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) | Self::CommitUncertain(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for Error {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Debug)]
enum Operation {
    Put { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

/// Operations to commit together. Construction rejects lengths before making
/// an internal copy, and the encoded batch is capped at [`MAX_BATCH_SIZE`].
#[derive(Clone, Debug, Default)]
pub struct Batch {
    operations: Vec<Operation>,
    encoded_size: usize,
    internal_document_namespace: bool,
}

impl Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn new_document_internal() -> Self {
        Self {
            internal_document_namespace: true,
            ..Self::default()
        }
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<&mut Self> {
        check_length("key", key.len(), MAX_KEY_SIZE)?;
        check_length("value", value.len(), MAX_VALUE_SIZE)?;
        self.check_namespace(key)?;
        self.reserve_operation(OP_HEADER_BYTES + key.len() + value.len())?;
        self.operations.push(Operation::Put {
            key: key.to_vec(),
            value: value.to_vec(),
        });
        Ok(self)
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<&mut Self> {
        check_length("key", key.len(), MAX_KEY_SIZE)?;
        self.check_namespace(key)?;
        self.reserve_operation(OP_HEADER_BYTES + key.len())?;
        self.operations
            .push(Operation::Delete { key: key.to_vec() });
        Ok(self)
    }

    pub fn len(&self) -> usize {
        self.operations.len()
    }

    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    fn reserve_operation(&mut self, encoded_len: usize) -> Result<()> {
        if self.operations.len() >= MAX_BATCH_OPERATIONS {
            return Err(Error::TooManyOperations);
        }
        let next_size = self
            .encoded_size
            .checked_add(encoded_len)
            .ok_or(Error::LengthLimit {
                kind: "batch",
                actual: u64::MAX,
                max: MAX_BATCH_SIZE as u64,
            })?;
        check_length("batch", next_size, MAX_BATCH_SIZE)?;
        self.encoded_size = next_size;
        Ok(())
    }

    fn check_namespace(&self, key: &[u8]) -> Result<()> {
        if !self.internal_document_namespace && key.starts_with(DOCUMENT_NAMESPACE_PREFIX) {
            Err(Error::ReservedKeyNamespace)
        } else {
            Ok(())
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Superblock {
    generation: u64,
    committed_end: u64,
    slot: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct KeyLocation {
    frame_offset: u64,
    generation: u64,
}

type FrameIndexChanges = HashMap<Vec<u8>, Option<KeyLocation>>;

struct KeyIndex {
    entries: HashMap<Vec<u8>, KeyLocation>,
    ordered_keys: std::collections::BTreeSet<Vec<u8>>,
    estimated_bytes: usize,
    max_entries: usize,
    max_bytes: usize,
}

impl Default for KeyIndex {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            ordered_keys: std::collections::BTreeSet::new(),
            estimated_bytes: 0,
            max_entries: MAX_INDEXED_KEYS,
            max_bytes: MAX_KEY_INDEX_MEMORY_BYTES,
        }
    }
}

impl KeyIndex {
    fn entry_cost(key: &[u8]) -> usize {
        key.len()
            .saturating_mul(2)
            .saturating_add(KEY_INDEX_ENTRY_ESTIMATE_OVERHEAD)
    }

    /// Validate a set of final per-frame/per-batch key changes and reserve
    /// room before durable publication. Logical entries are applied later.
    fn prepare(&mut self, changes: &FrameIndexChanges) -> Result<()> {
        let mut entries = self.entries.len() as i128;
        let mut estimated_bytes = self.estimated_bytes as i128;
        let mut additions = 0usize;
        let mut removals = 0usize;
        for (key, next) in changes {
            let present = self.entries.contains_key(key);
            match (present, next.is_some()) {
                (false, true) => {
                    entries += 1;
                    estimated_bytes += Self::entry_cost(key) as i128;
                    additions += 1;
                }
                (true, false) => {
                    entries -= 1;
                    estimated_bytes -= Self::entry_cost(key) as i128;
                    removals += 1;
                }
                _ => {}
            }
        }
        if entries > self.max_entries as i128 || estimated_bytes > self.max_bytes as i128 {
            return Err(Error::KeyIndexCapacityExceeded {
                entries: usize::try_from(entries).unwrap_or(usize::MAX),
                estimated_bytes: usize::try_from(estimated_bytes).unwrap_or(usize::MAX),
                max_entries: self.max_entries,
                max_bytes: self.max_bytes,
            });
        }
        self.entries
            .try_reserve(additions.saturating_sub(removals))
            .map_err(|_| Error::KeyIndexAllocationFailed)
    }

    /// Apply preflighted changes after commit, or after a frame's checksum was
    /// verified during recovery.
    fn apply_prepared(&mut self, changes: FrameIndexChanges) {
        for (key, next) in &changes {
            if next.is_none() && self.entries.remove(key).is_some() {
                self.ordered_keys.remove(key);
                self.estimated_bytes -= Self::entry_cost(key);
            }
        }
        for (key, next) in changes {
            if let Some(location) = next {
                if self.entries.contains_key(&key) {
                    self.entries.insert(key, location);
                } else {
                    self.ordered_keys.insert(key.clone());
                    self.estimated_bytes += Self::entry_cost(&key);
                    self.entries.insert(key, location);
                }
            }
        }
    }
}

/// An exclusively locked database handle. The operating-system file lock is
/// held until this value is dropped; aliases that resolve to the same file are
/// locked as well. Calls on a handle are serialized by Rust's mutable borrow.
pub struct Database {
    file: File,
    path: PathBuf,
    generation: u64,
    committed_end: u64,
    key_index: KeyIndex,
    needs_reopen: bool,
    #[cfg(test)]
    fail_superblock_write_after: Option<usize>,
}

impl Database {
    /// Open an existing database, or create and durably initialize a new file.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let (mut file, created) = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
        {
            Ok(file) => (file, true),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => (
                OpenOptions::new().read(true).write(true).open(&path)?,
                false,
            ),
            Err(error) => return Err(error.into()),
        };

        // Lock before checking length, reading headers, recovering a tail, or
        // changing anything. A newly created file uses the blocking lock so
        // that an opener racing between create_new and lock acquisition cannot
        // initialize the file at the same time.
        if created {
            file.lock()?;
        } else {
            match file.try_lock() {
                Ok(()) => {}
                Err(TryLockError::WouldBlock) => return Err(Error::DatabaseBusy),
                Err(TryLockError::Error(error)) => return Err(error.into()),
            }
        }

        if created {
            file.set_len(HEADER_AREA_SIZE)?;
            let initial = encode_superblock(0, HEADER_AREA_SIZE);
            write_superblock(&mut file, 0, &initial)?;
            write_superblock(&mut file, HEADER_SLOT_SIZE, &initial)?;
            sync_parent_directory(&path)?;
            return Ok(Self {
                file,
                path,
                generation: 0,
                committed_end: HEADER_AREA_SIZE,
                key_index: KeyIndex::default(),
                needs_reopen: false,
                #[cfg(test)]
                fail_superblock_write_after: None,
            });
        }

        let physical_len = file.metadata()?.len();
        if physical_len == 0 {
            return Err(Error::InitializationIncomplete);
        }
        if physical_len >= LEGACY_V1_MAGIC.len() as u64 {
            let mut magic = [0; 8];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut magic)?;
            if &magic == LEGACY_V1_MAGIC {
                return Err(Error::IncompatibleFormat(1));
            }
        }
        if physical_len < HEADER_AREA_SIZE {
            return Err(Error::Corrupt("file is shorter than both header pages"));
        }

        let first = decode_superblock(&mut file, 0)?;
        let second = decode_superblock(&mut file, HEADER_SLOT_SIZE)?;
        let selected = match (first, second) {
            (None, None) => return Err(Error::Corrupt("no valid superblock")),
            (Some(header), None) | (None, Some(header)) => header,
            (Some(a), Some(b)) if a.generation > b.generation => a,
            (Some(a), Some(b)) if b.generation > a.generation => b,
            (Some(a), Some(b)) if a.committed_end == b.committed_end => a,
            (Some(_), Some(_)) => return Err(Error::Corrupt("conflicting superblocks")),
        };

        if selected.committed_end < HEADER_AREA_SIZE {
            return Err(Error::Corrupt("committed end is before the data area"));
        }
        if selected.committed_end > physical_len {
            return Err(Error::Corrupt("committed data is truncated"));
        }

        let mut key_index = KeyIndex::default();
        verify_committed_log(&mut file, selected, &mut key_index)?;
        if physical_len > selected.committed_end {
            file.set_len(selected.committed_end)?;
            file.sync_all()?;
        }

        // A crash may have left one page at the selected generation and the
        // other at an older generation or partially written. The committed
        // log has already been validated, so restore the redundant copy now.
        let current = encode_superblock(selected.generation, selected.committed_end);
        if !first.is_some_and(|header| {
            header.generation == selected.generation
                && header.committed_end == selected.committed_end
        }) {
            write_superblock(&mut file, 0, &current)?;
        }
        if !second.is_some_and(|header| {
            header.generation == selected.generation
                && header.committed_end == selected.committed_end
        }) {
            write_superblock(&mut file, HEADER_SLOT_SIZE, &current)?;
        }

        Ok(Self {
            file,
            path,
            generation: selected.generation,
            committed_end: selected.committed_end,
            key_index,
            needs_reopen: false,
            #[cfg(test)]
            fail_superblock_write_after: None,
        })
    }

    /// Return the last committed value for a byte key. Values are binary and
    /// may contain zero bytes. The selected frame's full payload checksum is
    /// rechecked on reads; open verifies the full committed log.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.ensure_usable()?;
        check_length("key", key.len(), MAX_KEY_SIZE)?;
        let Some(location) = self.key_index.entries.get(key).copied() else {
            return Ok(None);
        };
        let frame = read_frame_header(
            &mut self.file,
            location.frame_offset,
            self.committed_end,
            location.generation,
        )?;
        match scan_frame_payload(&mut self.file, frame, Some(key), None)? {
            Some(Some(value)) => Ok(Some(value)),
            Some(None) | None => Err(Error::Corrupt(
                "key index does not match its committed log frame",
            )),
        }
    }

    /// Read a bounded set of keys while validating each referenced frame once.
    /// Structured pages use this to avoid rescanning a batch for every row.
    pub(crate) fn get_many(&mut self, keys: &[Vec<u8>]) -> Result<Vec<Option<Vec<u8>>>> {
        self.ensure_usable()?;
        if keys.len() > MAX_MULTI_GET_KEYS {
            return Err(Error::LengthLimit {
                kind: "multi-get key count",
                actual: keys.len() as u64,
                max: MAX_MULTI_GET_KEYS as u64,
            });
        }
        let requested_bytes = keys.iter().try_fold(0usize, |total, key| {
            check_length("key", key.len(), MAX_KEY_SIZE)?;
            total.checked_add(key.len()).ok_or(Error::LengthLimit {
                kind: "multi-get key bytes",
                actual: u64::MAX,
                max: MAX_PREFIX_SCAN_BYTES as u64,
            })
        })?;
        check_length(
            "multi-get key bytes",
            requested_bytes,
            MAX_PREFIX_SCAN_BYTES,
        )?;

        let mut by_frame = BTreeMap::<(u64, u64), HashMap<Vec<u8>, Vec<usize>>>::new();
        for (index, key) in keys.iter().enumerate() {
            if let Some(location) = self.key_index.entries.get(key) {
                by_frame
                    .entry((location.frame_offset, location.generation))
                    .or_default()
                    .entry(key.clone())
                    .or_default()
                    .push(index);
            }
        }

        let mut output = vec![None; keys.len()];
        let mut returned_bytes = 0usize;
        for ((frame_offset, generation), targets) in by_frame {
            let frame =
                read_frame_header(&mut self.file, frame_offset, self.committed_end, generation)?;
            let wanted: HashSet<Vec<u8>> = targets.keys().cloned().collect();
            let found = scan_frame_payload_many(&mut self.file, frame, &wanted)?;
            for (key, indices) in targets {
                let value = found.get(&key).ok_or(Error::Corrupt(
                    "key index does not match its committed log frame",
                ))?;
                if let Some(value) = value {
                    returned_bytes =
                        returned_bytes.saturating_add(value.len().saturating_mul(indices.len()));
                    check_length("multi-get values", returned_bytes, MAX_BATCH_SIZE)?;
                }
                for index in indices {
                    output[index] = value.clone();
                }
            }
        }
        Ok(output)
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        let mut batch = Batch::new();
        batch.put(key, value)?;
        self.write_batch(batch)
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<()> {
        let mut batch = Batch::new();
        batch.delete(key)?;
        self.write_batch(batch)
    }

    /// Commit a batch as one atomic visible generation.
    pub fn write_batch(&mut self, batch: Batch) -> Result<()> {
        self.ensure_usable()?;
        if batch.is_empty() {
            return Ok(());
        }
        if !batch.internal_document_namespace
            && batch.operations.iter().any(|operation| match operation {
                Operation::Put { key, .. } | Operation::Delete { key } => {
                    key.starts_with(DOCUMENT_NAMESPACE_PREFIX)
                }
            })
        {
            return Err(Error::ReservedKeyNamespace);
        }
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Corrupt("generation counter overflow"))?;
        let payload = encode_payload(&batch);
        let frame_header = encode_frame_header(next_generation, batch.len(), &payload);
        let index_changes = build_frame_index_changes(&batch, self.committed_end, next_generation)?;
        self.key_index.prepare(&index_changes)?;
        let next_end = self
            .committed_end
            .checked_add(FRAME_HEADER_BYTES as u64)
            .and_then(|end| end.checked_add(payload.len() as u64))
            .ok_or(Error::Corrupt("file offset overflow"))?;

        // Remove any uncommitted tail left by an earlier interrupted write.
        self.file.set_len(self.committed_end)?;
        self.file.seek(SeekFrom::Start(self.committed_end))?;
        self.file.write_all(&frame_header)?;
        self.file.write_all(&payload)?;
        self.file.sync_data()?;

        let superblock = encode_superblock(next_generation, next_end);
        let first_slot = (next_generation % 2) * HEADER_SLOT_SIZE;
        let second_slot = if first_slot == 0 { HEADER_SLOT_SIZE } else { 0 };
        // Keep one prior copy while publishing the new generation, then make
        // both slots agree. A successful commit retains a redundant current
        // superblock so one later damaged copy cannot silently roll data back.
        for (successful_header_writes, slot) in [first_slot, second_slot].into_iter().enumerate() {
            #[cfg(test)]
            let write_result = if self.fail_superblock_write_after == Some(successful_header_writes)
            {
                Err(io::Error::other("injected superblock write failure"))
            } else {
                write_superblock(&mut self.file, slot, &superblock)
            };
            #[cfg(not(test))]
            let write_result = {
                let _ = successful_header_writes;
                write_superblock(&mut self.file, slot, &superblock)
            };
            if let Err(error) = write_result {
                self.needs_reopen = true;
                return Err(Error::CommitUncertain(error));
            }
        }

        self.generation = next_generation;
        self.committed_end = next_end;
        self.key_index.apply_prepared(index_changes);
        Ok(())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Number of bytes in the committed file prefix, including its header.
    pub fn committed_size(&self) -> u64 {
        self.committed_end
    }

    /// Conservative tracked-memory estimate for the volatile key-to-frame
    /// index. It counts both live-key copies plus 192 bytes of map/set overhead.
    pub fn index_memory_estimate_bytes(&self) -> usize {
        self.key_index.estimated_bytes
    }

    /// Number of distinct live keys represented in the volatile index.
    pub fn indexed_key_count(&self) -> usize {
        self.key_index.entries.len()
    }

    /// Return the first `limit` keys with a prefix, in bytewise order, after
    /// an optional exclusive key cursor. The scan allocates space only for the
    /// requested page and is bounded independently of the number of matches.
    pub(crate) fn keys_with_prefix(
        &self,
        prefix: &[u8],
        after: Option<&[u8]>,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>> {
        self.ensure_usable()?;
        check_length("prefix", prefix.len(), MAX_KEY_SIZE)?;
        if limit == 0 || limit > MAX_PREFIX_SCAN_PAGE {
            return Err(Error::LengthLimit {
                kind: "prefix scan page",
                actual: limit as u64,
                max: MAX_PREFIX_SCAN_PAGE as u64,
            });
        }
        if after.is_some_and(|key| !key.starts_with(prefix)) {
            return Err(Error::Corrupt(
                "prefix scan cursor does not match its prefix",
            ));
        }

        let lower = after
            .map(|key| std::ops::Bound::Excluded(key.to_vec()))
            .unwrap_or_else(|| std::ops::Bound::Included(prefix.to_vec()));
        let mut output = Vec::with_capacity(limit);
        let mut bytes = 0usize;
        for key in self
            .key_index
            .ordered_keys
            .range((lower, std::ops::Bound::Unbounded))
        {
            if !key.starts_with(prefix) {
                break;
            }
            bytes = bytes.checked_add(key.len()).ok_or(Error::LengthLimit {
                kind: "prefix scan page",
                actual: u64::MAX,
                max: MAX_PREFIX_SCAN_BYTES as u64,
            })?;
            check_length("prefix scan page", bytes, MAX_PREFIX_SCAN_BYTES)?;
            output.push(key.clone());
            if output.len() == limit {
                break;
            }
        }
        Ok(output)
    }

    /// Path passed to [`Database::open`].
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn ensure_usable(&self) -> Result<()> {
        if self.needs_reopen {
            Err(Error::DatabaseNeedsReopen)
        } else {
            Ok(())
        }
    }
}

/// Copy a closed, fully verified V2 database to a new destination.
///
/// The source is opened with an exclusive OS file lock and is never repaired
/// or truncated by this operation. Any incomplete header pair, committed-data
/// corruption, or uncommitted/trailing bytes cause a fail-closed error. The
/// destination must not exist. Publication uses a private staging directory
/// in the destination parent, a no-overwrite hard link, and directory sync.
///
/// This is suitable for local offline backup and restore-to-new-path. It is
/// not an online snapshot API and assumes a trusted parent directory and
/// filesystem; hostile processes with the same UID are outside the threat
/// model.
pub fn copy_verified_database_to_new_path(
    source: impl AsRef<Path>,
    destination: impl AsRef<Path>,
) -> Result<VerifiedDatabaseCopyReport> {
    #[cfg(target_os = "linux")]
    {
        copy_verified_database_to_new_path_linux(source.as_ref(), destination.as_ref(), |_| false)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (source.as_ref(), destination.as_ref());
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "verified local backup and restore are currently supported only on Linux",
        )
        .into())
    }
}

#[cfg(target_os = "linux")]
const BACKUP_O_NOFOLLOW: i32 = 0x20000;
#[cfg(target_os = "linux")]
const BACKUP_O_NONBLOCK: i32 = 0x800;
#[cfg(target_os = "linux")]
const BACKUP_MAX_STAGE_ATTEMPTS: usize = 32;
#[cfg(target_os = "linux")]
const BACKUP_STAGE_FILE_NAME: &str = "database.nx4";

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerifiedCopyFaultPoint {
    AfterCopy,
    BeforePublish,
    DestinationAppearsBeforePublish,
    AfterLinkBeforeDirectorySync,
    AfterPublish,
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct BackupFileIdentity {
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
impl BackupFileIdentity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[cfg(target_os = "linux")]
fn backup_fd_child_path(directory: &File, name: &std::ffi::OsStr) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name)
}

#[cfg(target_os = "linux")]
fn cleanup_empty_backup_stage(
    parent: &File,
    stage_name: &std::ffi::OsStr,
    expected_identity: BackupFileIdentity,
) -> io::Result<()> {
    let anchor = backup_fd_child_path(parent, stage_name);
    match fs::symlink_metadata(&anchor) {
        Ok(metadata)
            if metadata.is_dir() && BackupFileIdentity::of(&metadata) == expected_identity =>
        {
            fs::remove_dir(anchor)?;
            parent.sync_all()
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(io::Error::other(
            "new backup staging directory changed before ownership was established",
        )),
    }
}

#[cfg(target_os = "linux")]
fn canonical_parent_and_name(path: &Path) -> Result<(PathBuf, std::ffi::OsString, PathBuf)> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let parent = absolute
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path needs a parent"))?;
    let name = absolute
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path needs a file name"))?
        .to_os_string();
    let canonical_parent = fs::canonicalize(parent)?;
    let full_path = canonical_parent.join(&name);
    Ok((canonical_parent, name, full_path))
}

#[cfg(target_os = "linux")]
fn open_existing_database_without_recovery(path: &Path) -> Result<Database> {
    let (_, _, full_path) = canonical_parent_and_name(path)?;
    let mut options = OpenOptions::new();
    options
        .read(true)
        .write(true)
        .custom_flags(BACKUP_O_NOFOLLOW | BACKUP_O_NONBLOCK);
    let mut file = options.open(&full_path)?;
    match file.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => return Err(Error::DatabaseBusy),
        Err(TryLockError::Error(error)) => return Err(error.into()),
    }

    let metadata = file.metadata()?;
    let visible = fs::symlink_metadata(&full_path)?;
    if !metadata.is_file()
        || visible.file_type().is_symlink()
        || !visible.is_file()
        || BackupFileIdentity::of(&metadata) != BackupFileIdentity::of(&visible)
    {
        return Err(Error::Corrupt(
            "backup source path is not a stable regular file",
        ));
    }
    let physical_len = metadata.len();
    if physical_len == 0 {
        return Err(Error::InitializationIncomplete);
    }
    if physical_len >= LEGACY_V1_MAGIC.len() as u64 {
        let mut magic = [0; 8];
        file.seek(SeekFrom::Start(0))?;
        file.read_exact(&mut magic)?;
        if &magic == LEGACY_V1_MAGIC {
            return Err(Error::IncompatibleFormat(1));
        }
        if &magic != HEADER_MAGIC {
            return Err(Error::Corrupt(
                "backup source is not a supported V2 database",
            ));
        }
    }
    if physical_len < HEADER_AREA_SIZE {
        return Err(Error::Corrupt("file is shorter than both header pages"));
    }

    let first = decode_superblock(&mut file, 0)?;
    let second = decode_superblock(&mut file, HEADER_SLOT_SIZE)?;
    let (first, second) = match (first, second) {
        (Some(first), Some(second)) => (first, second),
        _ => {
            return Err(Error::Corrupt(
                "backup source needs header recovery; source was left unchanged",
            ));
        }
    };
    if first.generation != second.generation || first.committed_end != second.committed_end {
        return Err(Error::Corrupt(
            "backup source has mismatched headers and needs recovery",
        ));
    }
    let selected = first;
    if selected.committed_end < HEADER_AREA_SIZE {
        return Err(Error::Corrupt("committed end is before the data area"));
    }
    if selected.committed_end > physical_len {
        return Err(Error::Corrupt("committed data is truncated"));
    }
    if selected.committed_end != physical_len {
        return Err(Error::Corrupt(
            "backup source has an uncommitted tail; refusing to repair or copy it",
        ));
    }

    let mut key_index = KeyIndex::default();
    verify_committed_log(&mut file, selected, &mut key_index)?;
    Ok(Database {
        file,
        path: full_path,
        generation: selected.generation,
        committed_end: selected.committed_end,
        key_index,
        needs_reopen: false,
        #[cfg(test)]
        fail_superblock_write_after: None,
    })
}

#[cfg(target_os = "linux")]
fn verify_backup_source_unchanged(
    database: &mut Database,
    expected_identity: BackupFileIdentity,
    expected_mode: u32,
) -> Result<KeyIndex> {
    let metadata = database.file.metadata()?;
    if !metadata.is_file()
        || BackupFileIdentity::of(&metadata) != expected_identity
        || metadata.mode() & 0o777 != expected_mode
    {
        return Err(Error::Corrupt(
            "backup source identity or permissions changed while copying",
        ));
    }
    verify_backup_source_path_binding(database, expected_identity)?;
    if metadata.len() != database.committed_end {
        return Err(Error::Corrupt("backup source length changed while copying"));
    }
    let first = decode_superblock(&mut database.file, 0)?;
    let second = decode_superblock(&mut database.file, HEADER_SLOT_SIZE)?;
    let (Some(first), Some(second)) = (first, second) else {
        return Err(Error::Corrupt(
            "backup source headers changed while copying",
        ));
    };
    if first.generation != database.generation
        || second.generation != database.generation
        || first.committed_end != database.committed_end
        || second.committed_end != database.committed_end
    {
        return Err(Error::Corrupt(
            "backup source generation changed while copying",
        ));
    }
    let mut rebuilt = KeyIndex::default();
    verify_committed_log(&mut database.file, first, &mut rebuilt)?;
    Ok(rebuilt)
}

#[cfg(target_os = "linux")]
fn verify_backup_source_path_binding(
    database: &Database,
    expected_identity: BackupFileIdentity,
) -> Result<()> {
    let visible = fs::symlink_metadata(&database.path)?;
    if visible.file_type().is_symlink()
        || !visible.is_file()
        || BackupFileIdentity::of(&visible) != expected_identity
    {
        return Err(Error::Corrupt(
            "backup source path was replaced while copying",
        ));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
struct BackupStageGuard {
    parent_path: PathBuf,
    parent: File,
    parent_identity: BackupFileIdentity,
    destination_name: std::ffi::OsString,
    stage_name: std::ffi::OsString,
    stage_path: PathBuf,
    stage: File,
    stage_identity: BackupFileIdentity,
    file_name: std::ffi::OsString,
    file_identity: BackupFileIdentity,
    armed: bool,
}

#[cfg(target_os = "linux")]
impl BackupStageGuard {
    fn stage_anchor(&self) -> PathBuf {
        backup_fd_child_path(&self.parent, &self.stage_name)
    }

    fn file_anchor(&self) -> PathBuf {
        backup_fd_child_path(&self.stage, &self.file_name)
    }

    fn destination_anchor(&self) -> PathBuf {
        backup_fd_child_path(&self.parent, &self.destination_name)
    }

    fn verify_parent(&self) -> Result<()> {
        let held = self.parent.metadata()?;
        let visible = fs::metadata(&self.parent_path)?;
        if !held.is_dir()
            || BackupFileIdentity::of(&held) != self.parent_identity
            || BackupFileIdentity::of(&visible) != self.parent_identity
        {
            return Err(Error::Corrupt(
                "backup destination parent changed during operation",
            ));
        }
        Ok(())
    }

    fn verify_stage_and_file(&self, file: &File) -> Result<()> {
        self.verify_parent()?;
        let held_dir = self.stage.metadata()?;
        let anchored_dir = fs::symlink_metadata(self.stage_anchor())?;
        let visible_dir = fs::symlink_metadata(&self.stage_path)?;
        if !held_dir.is_dir()
            || !anchored_dir.is_dir()
            || !visible_dir.is_dir()
            || BackupFileIdentity::of(&held_dir) != self.stage_identity
            || BackupFileIdentity::of(&anchored_dir) != self.stage_identity
            || BackupFileIdentity::of(&visible_dir) != self.stage_identity
            || held_dir.mode() & 0o777 != 0o700
        {
            return Err(Error::Corrupt(
                "backup staging directory identity or permissions changed",
            ));
        }
        let held_file = file.metadata()?;
        let anchored_file = fs::symlink_metadata(self.file_anchor())?;
        if !held_file.is_file()
            || !anchored_file.is_file()
            || BackupFileIdentity::of(&held_file) != self.file_identity
            || BackupFileIdentity::of(&anchored_file) != self.file_identity
        {
            return Err(Error::Corrupt("backup staging file identity changed"));
        }
        Ok(())
    }

    fn ensure_destination_absent(&self) -> Result<()> {
        self.verify_parent()?;
        match fs::symlink_metadata(self.destination_anchor()) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "backup destination already exists; refusing to overwrite it",
            )
            .into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    #[cfg(test)]
    fn create_test_destination(&self, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(BACKUP_O_NOFOLLOW | BACKUP_O_NONBLOCK)
            .open(self.destination_anchor())?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn publish(&self, file: &File, after_link: impl FnOnce() -> bool) -> Result<()> {
        self.verify_stage_and_file(file)?;
        self.ensure_destination_absent()?;
        fs::hard_link(self.file_anchor(), self.destination_anchor()).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                io::Error::new(
                    io::ErrorKind::AlreadyExists,
                    "backup destination appeared during publication; it was not overwritten",
                )
            } else {
                io::Error::new(
                    error.kind(),
                    format!("could not publish verified copy: {error}"),
                )
            }
        })?;
        let anchored = fs::symlink_metadata(self.destination_anchor())?;
        let visible = fs::symlink_metadata(self.parent_path.join(&self.destination_name))?;
        let held = file.metadata()?;
        if !anchored.is_file()
            || !visible.is_file()
            || BackupFileIdentity::of(&anchored) != self.file_identity
            || BackupFileIdentity::of(&visible) != self.file_identity
            || BackupFileIdentity::of(&held) != self.file_identity
        {
            return Err(Error::Corrupt(
                "published destination does not identify the verified staged file",
            ));
        }
        self.verify_parent()?;
        if after_link() {
            return Err(io::Error::other(
                "destination may be visible; an injected fault stopped before directory sync",
            )
            .into());
        }
        self.parent.sync_all().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!("destination may be visible but its directory sync failed: {error}"),
            )
            .into()
        })
    }

    fn cleanup_owned_stage(&mut self) -> io::Result<()> {
        if !self.armed {
            return Ok(());
        }
        self.verify_parent()
            .map_err(|error| io::Error::other(error.to_string()))?;
        match fs::symlink_metadata(self.file_anchor()) {
            Ok(metadata)
                if metadata.is_file()
                    && BackupFileIdentity::of(&metadata) == self.file_identity =>
            {
                fs::remove_file(self.file_anchor())?;
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            _ => return Err(io::Error::other("backup staging file was replaced")),
        }
        self.stage.sync_all()?;
        let anchored_dir = fs::symlink_metadata(self.stage_anchor())?;
        let visible_dir = fs::symlink_metadata(&self.stage_path)?;
        if !anchored_dir.is_dir()
            || !visible_dir.is_dir()
            || BackupFileIdentity::of(&anchored_dir) != self.stage_identity
            || BackupFileIdentity::of(&visible_dir) != self.stage_identity
        {
            return Err(io::Error::other("backup staging directory was replaced"));
        }
        fs::remove_dir(self.stage_anchor())?;
        self.parent.sync_all()?;
        self.armed = false;
        Ok(())
    }
}

#[cfg(target_os = "linux")]
impl Drop for BackupStageGuard {
    fn drop(&mut self) {
        let _ = self.cleanup_owned_stage();
    }
}

#[cfg(target_os = "linux")]
fn create_backup_stage(destination: &Path) -> Result<(File, BackupStageGuard)> {
    let (parent_path, destination_name, full_destination) = canonical_parent_and_name(destination)?;
    let parent = File::open(&parent_path)?;
    let parent_metadata = parent.metadata()?;
    if !parent_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "backup destination parent is not a directory",
        )
        .into());
    }
    if parent_metadata.mode() & 0o022 != 0 && parent_metadata.mode() & 0o1000 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "backup requires an owner-managed or sticky destination parent",
        )
        .into());
    }
    let parent_identity = BackupFileIdentity::of(&parent_metadata);
    if BackupFileIdentity::of(&fs::metadata(&parent_path)?) != parent_identity {
        return Err(Error::Corrupt(
            "backup destination parent changed during open",
        ));
    }
    match fs::symlink_metadata(&full_destination) {
        Ok(_) => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "backup destination already exists; refusing to overwrite it",
            )
            .into());
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let mut random = File::open("/dev/urandom")?;
    for _ in 0..BACKUP_MAX_STAGE_ATTEMPTS {
        let mut nonce = [0u8; 16];
        random.read_exact(&mut nonce)?;
        let mut hex = String::with_capacity(nonce.len() * 2);
        for byte in nonce {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        let stage_name: std::ffi::OsString =
            format!(".nx4-backup-{}-{hex}", std::process::id()).into();
        let stage_anchor = backup_fd_child_path(&parent, &stage_name);
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&stage_anchor) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
        let visible_stage = fs::symlink_metadata(&stage_anchor)?;
        if !visible_stage.is_dir() {
            return Err(Error::Corrupt(
                "new backup staging entry is not a directory",
            ));
        }
        let stage_identity = BackupFileIdentity::of(&visible_stage);
        let stage_setup = (|| -> Result<File> {
            fs::set_permissions(&stage_anchor, fs::Permissions::from_mode(0o700))?;
            let stage = File::open(&stage_anchor)?;
            if BackupFileIdentity::of(&stage.metadata()?) != stage_identity
                || stage.metadata()?.mode() & 0o777 != 0o700
            {
                return Err(Error::Corrupt(
                    "backup staging directory changed during creation",
                ));
            }
            Ok(stage)
        })();
        let stage = match stage_setup {
            Ok(stage) => stage,
            Err(error) => {
                let cleanup = cleanup_empty_backup_stage(&parent, &stage_name, stage_identity);
                if let Err(cleanup_error) = cleanup {
                    return Err(io::Error::other(format!(
                        "{error}; staging cleanup also failed: {cleanup_error}"
                    ))
                    .into());
                }
                return Err(error);
            }
        };
        let file_name: std::ffi::OsString = BACKUP_STAGE_FILE_NAME.into();
        let staged_path = backup_fd_child_path(&stage, &file_name);
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(BACKUP_O_NOFOLLOW | BACKUP_O_NONBLOCK);
        let file = match options.open(&staged_path) {
            Ok(file) => file,
            Err(error) => {
                let cleanup = cleanup_empty_backup_stage(&parent, &stage_name, stage_identity);
                if let Err(cleanup_error) = cleanup {
                    return Err(io::Error::other(format!(
                        "could not create backup staging file: {error}; staging cleanup also failed: {cleanup_error}"
                    ))
                    .into());
                }
                return Err(error.into());
            }
        };
        let file_metadata = file.metadata()?;
        let file_identity = BackupFileIdentity::of(&file_metadata);
        let stage_path = parent_path.join(&stage_name);
        let guard = BackupStageGuard {
            parent_path,
            parent,
            parent_identity,
            destination_name,
            stage_name,
            stage_path,
            stage,
            stage_identity,
            file_name,
            file_identity,
            armed: true,
        };
        fs::set_permissions(guard.file_anchor(), fs::Permissions::from_mode(0o600))?;
        let checked_file = file.metadata()?;
        if !checked_file.is_file() || checked_file.mode() & 0o777 != 0o600 {
            return Err(Error::Corrupt("backup staging file is not mode 0600"));
        }
        return Ok((file, guard));
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "could not create a unique backup staging directory after {BACKUP_MAX_STAGE_ATTEMPTS} attempts"
        ),
    )
    .into())
}

#[cfg(target_os = "linux")]
fn copy_exact_bytes(source: &mut File, destination: &mut File, bytes: u64) -> Result<()> {
    source.seek(SeekFrom::Start(0))?;
    destination.seek(SeekFrom::Start(0))?;
    let mut remaining = bytes;
    let mut buffer = [0u8; VERIFIED_COPY_CHUNK_BYTES];
    while remaining != 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64)).expect("bounded chunk");
        source.read_exact(&mut buffer[..count])?;
        destination.write_all(&buffer[..count])?;
        remaining -= count as u64;
    }
    if source.metadata()?.len() != bytes || destination.metadata()?.len() != bytes {
        return Err(Error::Corrupt(
            "database length changed during verified copy",
        ));
    }
    destination.sync_all()?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn compare_exact_files(left: &mut File, right: &mut File, bytes: u64) -> Result<()> {
    if left.metadata()?.len() != bytes || right.metadata()?.len() != bytes {
        return Err(Error::Corrupt("verified-copy file lengths do not match"));
    }
    left.seek(SeekFrom::Start(0))?;
    right.seek(SeekFrom::Start(0))?;
    let mut left_buffer = [0u8; VERIFIED_COPY_CHUNK_BYTES];
    let mut right_buffer = [0u8; VERIFIED_COPY_CHUNK_BYTES];
    let mut remaining = bytes;
    while remaining != 0 {
        let count =
            usize::try_from(remaining.min(left_buffer.len() as u64)).expect("bounded chunk");
        left.read_exact(&mut left_buffer[..count])?;
        right.read_exact(&mut right_buffer[..count])?;
        if left_buffer[..count] != right_buffer[..count] {
            return Err(Error::Corrupt("verified-copy bytes differ from source"));
        }
        remaining -= count as u64;
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn copy_verified_database_to_new_path_linux(
    source_path: &Path,
    destination_path: &Path,
    mut fault: impl FnMut(VerifiedCopyFaultPoint) -> bool,
) -> Result<VerifiedDatabaseCopyReport> {
    let mut source = open_existing_database_without_recovery(source_path)?;
    let source_identity = BackupFileIdentity::of(&source.file.metadata()?);
    let source_generation = source.generation;
    let source_bytes = source.committed_end;
    let source_mode = source.file.metadata()?.mode() & 0o777;
    source.key_index = KeyIndex::default();
    let mut source_index =
        verify_backup_source_unchanged(&mut source, source_identity, source_mode)?;
    source.key_index = source_index;

    let (mut staged_file, mut guard) = create_backup_stage(destination_path)?;
    copy_exact_bytes(&mut source.file, &mut staged_file, source_bytes)?;
    if fault(VerifiedCopyFaultPoint::AfterCopy) {
        return Err(io::Error::other("injected failure after verified copy").into());
    }
    drop(staged_file);

    source.key_index = KeyIndex::default();
    let staged = open_existing_database_without_recovery(&guard.file_anchor())?;
    if staged.generation != source_generation || staged.committed_end != source_bytes {
        return Err(Error::Corrupt(
            "staged database generation or committed size does not match source",
        ));
    }
    let staged_lock = staged.file.try_clone()?;
    let staged_identity = BackupFileIdentity::of(&staged.file.metadata()?);
    if staged_identity != guard.file_identity {
        return Err(Error::Corrupt(
            "staged database identity changed during verify",
        ));
    }
    drop(staged);
    #[cfg(test)]
    assert!(matches!(
        open_existing_database_without_recovery(&guard.file_anchor()),
        Err(Error::DatabaseBusy)
    ));

    source.key_index = KeyIndex::default();
    source_index = verify_backup_source_unchanged(&mut source, source_identity, source_mode)?;
    source.key_index = source_index;
    let mut staged_compare = staged_lock.try_clone()?;
    compare_exact_files(&mut source.file, &mut staged_compare, source_bytes)?;
    let source_mode_ceiling = source_mode & 0o600;
    fs::set_permissions(
        guard.file_anchor(),
        fs::Permissions::from_mode(source_mode_ceiling),
    )?;
    staged_lock.sync_all()?;
    let staged_mode = staged_lock.metadata()?.mode() & 0o777;
    if staged_mode & !source_mode != 0 || staged_mode & 0o600 != source_mode_ceiling {
        return Err(Error::Corrupt(
            "staged database permissions exceed the source permission ceiling",
        ));
    }
    guard.verify_stage_and_file(&staged_lock)?;
    source.key_index = KeyIndex::default();
    source.key_index = verify_backup_source_unchanged(&mut source, source_identity, source_mode)?;
    if source.generation != source_generation || source.committed_end != source_bytes {
        return Err(Error::Corrupt(
            "source generation changed before publication",
        ));
    }
    let mut staged_compare = staged_lock.try_clone()?;
    compare_exact_files(&mut source.file, &mut staged_compare, source_bytes)?;
    if fault(VerifiedCopyFaultPoint::BeforePublish) {
        return Err(io::Error::other("injected failure before publication").into());
    }
    verify_backup_source_path_binding(&source, source_identity)?;
    if fault(VerifiedCopyFaultPoint::DestinationAppearsBeforePublish) {
        #[cfg(test)]
        guard.create_test_destination(b"late destination must be preserved")?;
        #[cfg(not(test))]
        return Err(io::Error::other("destination appeared before publication").into());
    }
    guard.publish(&staged_lock, || {
        fault(VerifiedCopyFaultPoint::AfterLinkBeforeDirectorySync)
    })?;
    if fault(VerifiedCopyFaultPoint::AfterPublish) {
        return Err(io::Error::other(
            "destination is complete but a post-publication fault was injected",
        )
        .into());
    }
    guard.cleanup_owned_stage().map_err(|error| {
        io::Error::other(format!(
            "destination was published, but backup staging cleanup failed: {error}"
        ))
    })?;
    Ok(VerifiedDatabaseCopyReport {
        generation: source_generation,
        bytes: source_bytes,
    })
}

fn check_length(kind: &'static str, actual: usize, max: usize) -> Result<()> {
    if actual > max {
        Err(Error::LengthLimit {
            kind,
            actual: actual as u64,
            max: max as u64,
        })
    } else {
        Ok(())
    }
}

fn encode_superblock(generation: u64, committed_end: u64) -> [u8; HEADER_PAGE_SIZE] {
    let mut bytes = [0u8; HEADER_PAGE_SIZE];
    bytes[0..8].copy_from_slice(HEADER_MAGIC);
    bytes[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes[12..16].copy_from_slice(&(HEADER_PAGE_SIZE as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&generation.to_le_bytes());
    bytes[24..32].copy_from_slice(&committed_end.to_le_bytes());
    let checksum = superblock_checksum(&bytes);
    bytes[HEADER_CHECKSUM_START..HEADER_CHECKSUM_END].copy_from_slice(&checksum.to_le_bytes());
    bytes
}

fn write_superblock(file: &mut File, slot: u64, bytes: &[u8; HEADER_PAGE_SIZE]) -> io::Result<()> {
    file.seek(SeekFrom::Start(slot))?;
    file.write_all(bytes)?;
    file.sync_all()
}

fn decode_superblock(file: &mut File, slot: u64) -> Result<Option<Superblock>> {
    let mut bytes = [0u8; HEADER_PAGE_SIZE];
    file.seek(SeekFrom::Start(slot))?;
    file.read_exact(&mut bytes)?;
    if &bytes[..8] != HEADER_MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().expect("fixed slice"));
    let page_size = u32::from_le_bytes(bytes[12..16].try_into().expect("fixed slice"));
    let expected_checksum = u32::from_le_bytes(
        bytes[HEADER_CHECKSUM_START..HEADER_CHECKSUM_END]
            .try_into()
            .expect("fixed slice"),
    );
    if superblock_checksum(&bytes) != expected_checksum {
        return Ok(None);
    }
    if version != FORMAT_VERSION {
        return Err(Error::IncompatibleFormat(version));
    }
    if page_size != HEADER_PAGE_SIZE as u32 {
        return Err(Error::IncompatibleLayout { version, page_size });
    }
    if bytes[32..40].iter().any(|byte| *byte != 0) {
        return Err(Error::Corrupt("unsupported superblock flags"));
    }
    Ok(Some(Superblock {
        generation: u64::from_le_bytes(bytes[16..24].try_into().expect("fixed slice")),
        committed_end: u64::from_le_bytes(bytes[24..32].try_into().expect("fixed slice")),
        slot,
    }))
}

fn superblock_checksum(bytes: &[u8; HEADER_PAGE_SIZE]) -> u32 {
    let mut checksum = Crc32::new();
    checksum.update(&bytes[..HEADER_CHECKSUM_START]);
    checksum.update(&bytes[HEADER_CHECKSUM_END..]);
    checksum.finalize()
}

fn encode_frame_header(
    generation: u64,
    operation_count: usize,
    payload: &[u8],
) -> [u8; FRAME_HEADER_BYTES] {
    let mut bytes = [0u8; FRAME_HEADER_BYTES];
    bytes[0..4].copy_from_slice(FRAME_MAGIC);
    bytes[4..6].copy_from_slice(&1u16.to_le_bytes());
    bytes[6..8].copy_from_slice(&(FRAME_HEADER_BYTES as u16).to_le_bytes());
    bytes[8..16].copy_from_slice(&generation.to_le_bytes());
    bytes[16..20].copy_from_slice(&(operation_count as u32).to_le_bytes());
    bytes[24..32].copy_from_slice(&(payload.len() as u64).to_le_bytes());
    bytes[32..36].copy_from_slice(&crc32(payload).to_le_bytes());
    let checksum = crc32(&bytes[..36]);
    bytes[36..40].copy_from_slice(&checksum.to_le_bytes());
    bytes
}

#[derive(Clone, Copy, Debug)]
struct Frame {
    start: u64,
    generation: u64,
    operation_count: usize,
    payload_len: u64,
    payload_checksum: u32,
    payload_start: u64,
    end: u64,
}

#[cfg(test)]
thread_local! {
    static FRAME_PAYLOAD_CHECKSUM_STATS: std::cell::Cell<(usize, u64)> = const {
        std::cell::Cell::new((0, 0))
    };
}

#[cfg(test)]
pub(crate) fn reset_frame_payload_checksum_stats() {
    FRAME_PAYLOAD_CHECKSUM_STATS.with(|stats| stats.set((0, 0)));
}

#[cfg(test)]
pub(crate) fn frame_payload_checksum_stats() -> (usize, u64) {
    FRAME_PAYLOAD_CHECKSUM_STATS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn record_frame_payload_checksum(payload_len: u64) {
    FRAME_PAYLOAD_CHECKSUM_STATS.with(|stats| {
        let (frames, bytes) = stats.get();
        stats.set((frames + 1, bytes.saturating_add(payload_len)));
    });
}

fn read_frame_header(
    file: &mut File,
    offset: u64,
    committed_end: u64,
    expected_generation: u64,
) -> Result<Frame> {
    let mut bytes = [0u8; FRAME_HEADER_BYTES];
    file.seek(SeekFrom::Start(offset))?;
    read_exact_or_corrupt(file, &mut bytes, "truncated batch header")?;
    if &bytes[..4] != FRAME_MAGIC {
        return Err(Error::Corrupt("invalid batch marker"));
    }
    let version = u16::from_le_bytes(bytes[4..6].try_into().expect("fixed slice"));
    let header_size = u16::from_le_bytes(bytes[6..8].try_into().expect("fixed slice"));
    let header_checksum = u32::from_le_bytes(bytes[36..40].try_into().expect("fixed slice"));
    if crc32(&bytes[..36]) != header_checksum {
        return Err(Error::Corrupt("invalid batch header checksum"));
    }
    if version != 1 || header_size != FRAME_HEADER_BYTES as u16 {
        return Err(Error::Corrupt("unsupported batch record header"));
    }
    let generation = u64::from_le_bytes(bytes[8..16].try_into().expect("fixed slice"));
    if generation != expected_generation {
        return Err(Error::Corrupt("non-contiguous batch generations"));
    }
    let operation_count =
        u32::from_le_bytes(bytes[16..20].try_into().expect("fixed slice")) as usize;
    let payload_len = u64::from_le_bytes(bytes[24..32].try_into().expect("fixed slice"));
    if operation_count == 0 || operation_count > MAX_BATCH_OPERATIONS {
        return Err(Error::Corrupt("invalid batch operation count"));
    }
    if payload_len > MAX_BATCH_SIZE as u64 {
        return Err(Error::Corrupt("batch payload exceeds the format limit"));
    }
    let payload_start = offset
        .checked_add(FRAME_HEADER_BYTES as u64)
        .ok_or(Error::Corrupt("batch offset overflow"))?;
    let end = payload_start
        .checked_add(payload_len)
        .ok_or(Error::Corrupt("batch length overflow"))?;
    if end > committed_end {
        return Err(Error::Corrupt("batch extends beyond committed data"));
    }
    Ok(Frame {
        start: offset,
        generation,
        operation_count,
        payload_len,
        payload_checksum: u32::from_le_bytes(bytes[32..36].try_into().expect("fixed slice")),
        payload_start,
        end,
    })
}

/// If `target` is `None`, verify only. Otherwise return the last matching
/// operation in this frame as `Some(Some(value))` or `Some(None)` for delete.
fn scan_frame_payload(
    file: &mut File,
    frame: Frame,
    target: Option<&[u8]>,
    mut changes: Option<&mut FrameIndexChanges>,
) -> Result<Option<Option<Vec<u8>>>> {
    #[cfg(test)]
    record_frame_payload_checksum(frame.payload_len);
    let mut reader = BufReader::with_capacity(FRAME_READ_BUFFER_SIZE, file);
    reader.seek(SeekFrom::Start(frame.payload_start))?;
    let mut consumed = 0u64;
    let mut checksum = Crc32::new();
    let mut found = None;

    for _ in 0..frame.operation_count {
        ensure_payload_room(consumed, OP_HEADER_BYTES as u64, frame.payload_len)?;
        let mut op_header = [0u8; OP_HEADER_BYTES];
        read_exact_or_corrupt(&mut reader, &mut op_header, "truncated operation header")?;
        checksum.update(&op_header);
        consumed += OP_HEADER_BYTES as u64;

        let kind = op_header[0];
        let key_len = u32::from_le_bytes(op_header[1..5].try_into().expect("fixed slice")) as usize;
        let value_len = u64::from_le_bytes(op_header[5..13].try_into().expect("fixed slice"));
        if key_len > MAX_KEY_SIZE {
            return Err(Error::Corrupt("key length exceeds the format limit"));
        }
        if value_len > MAX_VALUE_SIZE as u64 {
            return Err(Error::Corrupt("value length exceeds the format limit"));
        }
        if kind != 1 && kind != 2 {
            return Err(Error::Corrupt("unknown operation kind"));
        }
        if kind == 2 && value_len != 0 {
            return Err(Error::Corrupt("delete operation contains a value"));
        }
        let body_len = (key_len as u64)
            .checked_add(value_len)
            .ok_or(Error::Corrupt("operation length overflow"))?;
        ensure_payload_room(consumed, body_len, frame.payload_len)?;

        let mut key = vec![0u8; key_len];
        read_exact_crc(&mut reader, &mut key, &mut checksum)?;
        consumed += key_len as u64;
        let is_target = target.is_some_and(|requested| requested == key);
        if kind == 1 {
            if let Some(changes) = changes.as_deref_mut() {
                record_frame_index_change(
                    changes,
                    &key,
                    Some(KeyLocation {
                        frame_offset: frame.start,
                        generation: frame.generation,
                    }),
                )?;
            }
            let value = if is_target {
                let mut value = vec![0u8; value_len as usize];
                read_exact_crc(&mut reader, &mut value, &mut checksum)?;
                Some(value)
            } else {
                skip_crc(&mut reader, value_len, &mut checksum)?;
                None
            };
            if is_target {
                found = Some(Some(value.expect("target value was read")));
            }
        } else {
            if let Some(changes) = changes.as_deref_mut() {
                record_frame_index_change(changes, &key, None)?;
            }
            if is_target {
                found = Some(None);
            }
        }
        consumed += value_len;
    }

    if consumed != frame.payload_len {
        return Err(Error::Corrupt(
            "batch payload length does not match operations",
        ));
    }
    if checksum.finalize() != frame.payload_checksum {
        return Err(Error::Corrupt("batch payload checksum mismatch"));
    }
    Ok(found)
}

/// Validate one frame and return the final operation for each requested key.
/// This keeps page reads bounded while avoiding one checksum pass per key.
fn scan_frame_payload_many(
    file: &mut File,
    frame: Frame,
    targets: &HashSet<Vec<u8>>,
) -> Result<HashMap<Vec<u8>, Option<Vec<u8>>>> {
    #[cfg(test)]
    record_frame_payload_checksum(frame.payload_len);
    let mut reader = BufReader::with_capacity(FRAME_READ_BUFFER_SIZE, file);
    reader.seek(SeekFrom::Start(frame.payload_start))?;
    let mut consumed = 0u64;
    let mut checksum = Crc32::new();
    let mut found = HashMap::new();

    for _ in 0..frame.operation_count {
        ensure_payload_room(consumed, OP_HEADER_BYTES as u64, frame.payload_len)?;
        let mut op_header = [0u8; OP_HEADER_BYTES];
        read_exact_or_corrupt(&mut reader, &mut op_header, "truncated operation header")?;
        checksum.update(&op_header);
        consumed += OP_HEADER_BYTES as u64;

        let kind = op_header[0];
        let key_len = u32::from_le_bytes(op_header[1..5].try_into().expect("fixed slice")) as usize;
        let value_len = u64::from_le_bytes(op_header[5..13].try_into().expect("fixed slice"));
        if key_len > MAX_KEY_SIZE {
            return Err(Error::Corrupt("key length exceeds the format limit"));
        }
        if value_len > MAX_VALUE_SIZE as u64 {
            return Err(Error::Corrupt("value length exceeds the format limit"));
        }
        if kind != 1 && kind != 2 {
            return Err(Error::Corrupt("unknown operation kind"));
        }
        if kind == 2 && value_len != 0 {
            return Err(Error::Corrupt("delete operation contains a value"));
        }
        let body_len = (key_len as u64)
            .checked_add(value_len)
            .ok_or(Error::Corrupt("operation length overflow"))?;
        ensure_payload_room(consumed, body_len, frame.payload_len)?;

        let mut key = vec![0u8; key_len];
        read_exact_crc(&mut reader, &mut key, &mut checksum)?;
        consumed += key_len as u64;
        let is_target = targets.contains(&key);
        if kind == 1 {
            if is_target {
                let mut value = vec![0u8; value_len as usize];
                read_exact_crc(&mut reader, &mut value, &mut checksum)?;
                found.insert(key, Some(value));
            } else {
                skip_crc(&mut reader, value_len, &mut checksum)?;
            }
        } else if is_target {
            found.insert(key, None);
        }
        consumed += value_len;
    }

    if consumed != frame.payload_len {
        return Err(Error::Corrupt(
            "batch payload length does not match operations",
        ));
    }
    if checksum.finalize() != frame.payload_checksum {
        return Err(Error::Corrupt("batch payload checksum mismatch"));
    }
    Ok(found)
}

fn record_frame_index_change(
    changes: &mut FrameIndexChanges,
    key: &[u8],
    location: Option<KeyLocation>,
) -> Result<()> {
    if let Some(existing) = changes.get_mut(key) {
        *existing = location;
        return Ok(());
    }
    changes
        .try_reserve(1)
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    changes.insert(key.to_vec(), location);
    Ok(())
}

fn build_frame_index_changes(
    batch: &Batch,
    frame_offset: u64,
    generation: u64,
) -> Result<FrameIndexChanges> {
    let mut changes = FrameIndexChanges::new();
    changes
        .try_reserve(batch.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    let location = KeyLocation {
        frame_offset,
        generation,
    };
    for operation in &batch.operations {
        match operation {
            Operation::Put { key, .. } => {
                changes.insert(key.clone(), Some(location));
            }
            Operation::Delete { key } => {
                changes.insert(key.clone(), None);
            }
        }
    }
    Ok(changes)
}

fn ensure_payload_room(consumed: u64, needed: u64, total: u64) -> Result<()> {
    if consumed.checked_add(needed).is_none_or(|end| end > total) {
        Err(Error::Corrupt("operation extends beyond batch payload"))
    } else {
        Ok(())
    }
}

fn read_exact_crc<R: Read>(reader: &mut R, bytes: &mut [u8], checksum: &mut Crc32) -> Result<()> {
    read_exact_or_corrupt(reader, bytes, "truncated operation data")?;
    checksum.update(bytes);
    Ok(())
}

fn read_exact_or_corrupt<R: Read>(
    reader: &mut R,
    bytes: &mut [u8],
    reason: &'static str,
) -> Result<()> {
    reader.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            Error::Corrupt(reason)
        } else {
            Error::Io(error)
        }
    })
}

fn skip_crc<R: Read>(reader: &mut R, mut count: u64, checksum: &mut Crc32) -> Result<()> {
    let mut chunk = [0u8; 8192];
    while count != 0 {
        let size = usize::try_from(count.min(chunk.len() as u64)).expect("bounded chunk");
        read_exact_or_corrupt(reader, &mut chunk[..size], "truncated operation data")?;
        checksum.update(&chunk[..size]);
        count -= size as u64;
    }
    Ok(())
}

fn verify_committed_log(
    file: &mut File,
    header: Superblock,
    key_index: &mut KeyIndex,
) -> Result<()> {
    if header.generation == 0 {
        if header.committed_end != HEADER_AREA_SIZE {
            return Err(Error::Corrupt("generation zero has a non-empty log"));
        }
        return Ok(());
    }
    let mut offset = HEADER_AREA_SIZE;
    let mut generation = 1;
    while offset < header.committed_end {
        let frame = read_frame_header(file, offset, header.committed_end, generation)?;
        let mut changes = FrameIndexChanges::new();
        scan_frame_payload(file, frame, None, Some(&mut changes))?;
        key_index.prepare(&changes)?;
        key_index.apply_prepared(changes);
        offset = frame.end;
        generation = generation
            .checked_add(1)
            .ok_or(Error::Corrupt("generation counter overflow"))?;
    }
    if offset != header.committed_end || generation - 1 != header.generation {
        return Err(Error::Corrupt("superblock does not match committed log"));
    }
    Ok(())
}

fn encode_payload(batch: &Batch) -> Vec<u8> {
    let mut payload = Vec::with_capacity(batch.encoded_size);
    for operation in &batch.operations {
        match operation {
            Operation::Put { key, value } => {
                payload.push(1);
                payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
                payload.extend_from_slice(&(value.len() as u64).to_le_bytes());
                payload.extend_from_slice(key);
                payload.extend_from_slice(value);
            }
            Operation::Delete { key } => {
                payload.push(2);
                payload.extend_from_slice(&(key.len() as u32).to_le_bytes());
                payload.extend_from_slice(&0u64.to_le_bytes());
                payload.extend_from_slice(key);
            }
        }
    }
    payload
}

struct Crc32(u32);

const fn build_crc32_ieee_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut index = 0;
    while index < table.len() {
        let mut value = index as u32;
        let mut bit = 0;
        while bit < 8 {
            value = if value & 1 == 0 {
                value >> 1
            } else {
                (value >> 1) ^ 0xedb8_8320
            };
            bit += 1;
        }
        table[index] = value;
        index += 1;
    }
    table
}

const CRC32_IEEE_TABLE: [u32; 256] = build_crc32_ieee_table();

impl Crc32 {
    fn new() -> Self {
        Self(!0)
    }

    fn update(&mut self, bytes: &[u8]) {
        self.0 = crc32_update(self.0, bytes);
    }

    fn finalize(self) -> u32 {
        !self.0
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut checksum = Crc32::new();
    checksum.update(bytes);
    checksum.finalize()
}

fn crc32_update(mut checksum: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        let index = ((checksum ^ u32::from(*byte)) & 0xff) as usize;
        checksum = (checksum >> 8) ^ CRC32_IEEE_TABLE[index];
    }
    checksum
}

#[cfg(unix)]
fn sync_parent_directory(path: &Path) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    File::open(parent)?.sync_all()
}

#[cfg(not(unix))]
fn sync_parent_directory(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static NEXT_TEMP: AtomicU64 = AtomicU64::new(0);

    struct TempDb(PathBuf);

    impl TempDb {
        fn new() -> Self {
            let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
            Self(std::env::temp_dir().join(format!("nx4-test-{}-{id}.db", std::process::id())))
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDb {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn legacy_bitwise_crc32(bytes: &[u8]) -> u32 {
        !legacy_bitwise_crc32_update(!0u32, bytes)
    }

    fn legacy_bitwise_crc32_update(mut checksum: u32, bytes: &[u8]) -> u32 {
        for byte in bytes {
            checksum ^= u32::from(*byte);
            for _ in 0..8 {
                let mask = 0u32.wrapping_sub(checksum & 1);
                checksum = (checksum >> 1) ^ (0xedb8_8320 & mask);
            }
        }
        checksum
    }

    fn legacy_v2_superblock(generation: u64, committed_end: u64) -> [u8; HEADER_PAGE_SIZE] {
        let mut bytes = [0u8; HEADER_PAGE_SIZE];
        bytes[0..8].copy_from_slice(HEADER_MAGIC);
        bytes[8..12].copy_from_slice(&FORMAT_VERSION.to_le_bytes());
        bytes[12..16].copy_from_slice(&(HEADER_PAGE_SIZE as u32).to_le_bytes());
        bytes[16..24].copy_from_slice(&generation.to_le_bytes());
        bytes[24..32].copy_from_slice(&committed_end.to_le_bytes());
        let checksum = legacy_bitwise_crc32_update(
            legacy_bitwise_crc32_update(!0u32, &bytes[..HEADER_CHECKSUM_START]),
            &bytes[HEADER_CHECKSUM_END..],
        );
        bytes[HEADER_CHECKSUM_START..HEADER_CHECKSUM_END]
            .copy_from_slice(&(!checksum).to_le_bytes());
        bytes
    }

    fn refresh_frame_checksums(file: &mut File) {
        let mut header = [0u8; FRAME_HEADER_BYTES];
        file.seek(SeekFrom::Start(HEADER_AREA_SIZE)).unwrap();
        file.read_exact(&mut header).unwrap();
        let payload_len = u64::from_le_bytes(header[24..32].try_into().unwrap()) as usize;
        let mut payload = vec![0; payload_len];
        file.read_exact(&mut payload).unwrap();
        header[32..36].copy_from_slice(&crc32(&payload).to_le_bytes());
        let header_checksum = crc32(&header[..36]);
        header[36..40].copy_from_slice(&header_checksum.to_le_bytes());
        file.seek(SeekFrom::Start(HEADER_AREA_SIZE)).unwrap();
        file.write_all(&header).unwrap();
        file.sync_all().unwrap();
    }

    #[test]
    fn initial_superblocks_are_redundant_aligned_pages() {
        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let mut file = File::open(path.path()).unwrap();
        let mut first = [0u8; HEADER_PAGE_SIZE];
        let mut second = [0u8; HEADER_PAGE_SIZE];
        file.read_exact(&mut first).unwrap();
        file.read_exact(&mut second).unwrap();
        assert_eq!(first, encode_superblock(0, HEADER_AREA_SIZE));
        assert_eq!(second, first);
        assert_eq!(
            std::fs::metadata(path.path()).unwrap().len(),
            HEADER_AREA_SIZE
        );
    }

    #[test]
    fn existing_empty_file_is_not_initialized_by_a_contender() {
        let path = TempDb::new();
        drop(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path.path())
                .unwrap(),
        );
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        lock.lock().unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::DatabaseBusy)
        ));
        drop(lock);
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::InitializationIncomplete)
        ));
        assert_eq!(std::fs::metadata(path.path()).unwrap().len(), 0);
    }

    #[test]
    fn independent_handle_is_busy_until_first_handle_drops() {
        let path = TempDb::new();
        let db = Database::open(path.path()).unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::DatabaseBusy)
        ));
        drop(db);
        assert!(Database::open(path.path()).is_ok());
    }

    #[test]
    fn lock_follows_hardlink_alias() {
        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let hardlink_path = path.path().with_extension("hardlink");
        std::fs::hard_link(path.path(), &hardlink_path).unwrap();

        let db = Database::open(path.path()).unwrap();
        assert!(matches!(
            Database::open(&hardlink_path),
            Err(Error::DatabaseBusy)
        ));
        drop(db);

        std::fs::remove_file(hardlink_path).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn lock_follows_symlink_alias() {
        use std::os::unix::fs::symlink;

        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let symlink_path = path.path().with_extension("symlink");
        symlink(path.path(), &symlink_path).unwrap();
        let db = Database::open(path.path()).unwrap();
        assert!(matches!(
            Database::open(&symlink_path),
            Err(Error::DatabaseBusy)
        ));
        drop(db);
        std::fs::remove_file(symlink_path).unwrap();
    }

    #[test]
    fn interrupted_second_initial_header_is_repaired_from_first() {
        let path = TempDb::new();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path.path())
            .unwrap();
        file.set_len(HEADER_AREA_SIZE).unwrap();
        let initial = encode_superblock(0, HEADER_AREA_SIZE);
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&initial).unwrap();
        file.sync_all().unwrap();
        file.seek(SeekFrom::Start(HEADER_SLOT_SIZE)).unwrap();
        file.write_all(&initial[..32]).unwrap();
        file.sync_all().unwrap();
        drop(file);

        drop(Database::open(path.path()).unwrap());
        let mut file = File::open(path.path()).unwrap();
        let mut first = [0; HEADER_PAGE_SIZE];
        let mut second = [0; HEADER_PAGE_SIZE];
        file.read_exact(&mut first).unwrap();
        file.read_exact(&mut second).unwrap();
        assert_eq!(first, encode_superblock(0, HEADER_AREA_SIZE));
        assert_eq!(second, first);
    }

    #[test]
    fn persists_binary_values_and_atomic_batches_across_reopen() {
        let path = TempDb::new();
        {
            let mut db = Database::open(path.path()).unwrap();
            db.put(b"user\0id", &[0, 1, 255]).unwrap();
            let mut batch = Batch::new();
            batch.put(b"same", b"old").unwrap();
            batch.put(b"same", b"new").unwrap();
            batch.delete(b"gone").unwrap();
            db.write_batch(batch).unwrap();
            assert_eq!(db.generation(), 2);
        }
        let mut db = Database::open(path.path()).unwrap();
        assert_eq!(db.get(b"user\0id").unwrap(), Some(vec![0, 1, 255]));
        assert_eq!(db.get(b"same").unwrap(), Some(b"new".to_vec()));
        assert_eq!(db.get(b"gone").unwrap(), None);
    }

    #[test]
    fn key_index_rebuilds_deterministically_with_duplicate_keys_and_tombstones() {
        let path = TempDb::new();
        let first_estimate;
        {
            let mut db = Database::open(path.path()).unwrap();
            let mut batch = Batch::new();
            batch.put(b"same", b"old").unwrap();
            batch.put(b"gone", b"temporary").unwrap();
            batch.put(b"same", b"new").unwrap();
            batch.delete(b"gone").unwrap();
            batch.put(b"gone", b"reborn").unwrap();
            db.write_batch(batch).unwrap();
            assert_eq!(db.key_index.entries.len(), 2);
            assert_eq!(db.get(b"same").unwrap(), Some(b"new".to_vec()));
            assert_eq!(db.get(b"gone").unwrap(), Some(b"reborn".to_vec()));

            let mut delete_batch = Batch::new();
            delete_batch.delete(b"same").unwrap();
            delete_batch.put(b"same", b"last").unwrap();
            db.write_batch(delete_batch).unwrap();
            assert_eq!(db.get(b"same").unwrap(), Some(b"last".to_vec()));
            first_estimate = db.index_memory_estimate_bytes();
        }
        let mut reopened = Database::open(path.path()).unwrap();
        assert_eq!(reopened.index_memory_estimate_bytes(), first_estimate);
        assert_eq!(reopened.key_index.entries.len(), 2);
        assert_eq!(reopened.get(b"same").unwrap(), Some(b"last".to_vec()));
        assert_eq!(reopened.get(b"gone").unwrap(), Some(b"reborn".to_vec()));
    }

    #[test]
    fn key_index_capacity_is_checked_before_any_durable_write() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.key_index.max_entries = 1;
        db.key_index.max_bytes = 1024;
        db.put(b"first", b"one").unwrap();
        let generation = db.generation();
        let committed_size = db.committed_size();
        assert!(matches!(
            db.put(b"second", b"two"),
            Err(Error::KeyIndexCapacityExceeded { .. })
        ));
        assert_eq!(db.generation(), generation);
        assert_eq!(db.committed_size(), committed_size);
        assert_eq!(db.get(b"second").unwrap(), None);

        // A delete plus insert in one batch fits because removals are applied
        // before additions and capacity is checked on final live keys.
        let mut replace = Batch::new();
        replace.delete(b"first").unwrap();
        replace.put(b"second", b"two").unwrap();
        db.write_batch(replace).unwrap();
        assert_eq!(db.get(b"first").unwrap(), None);
        assert_eq!(db.get(b"second").unwrap(), Some(b"two".to_vec()));
        assert_eq!(db.key_index.entries.len(), 1);
    }

    #[test]
    fn indexed_reads_still_check_the_selected_frame_checksum() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let key = b"checked";
        db.put(key, b"value").unwrap();
        let value_offset = HEADER_AREA_SIZE
            + FRAME_HEADER_BYTES as u64
            + OP_HEADER_BYTES as u64
            + key.len() as u64;
        db.file.seek(SeekFrom::Start(value_offset)).unwrap();
        db.file.write_all(b"X").unwrap();
        db.file.sync_data().unwrap();
        assert!(matches!(
            db.get(key),
            Err(Error::Corrupt("batch payload checksum mismatch"))
        ));
    }

    #[test]
    fn crc32_matches_ieee_golden_vectors_and_chunk_boundaries() {
        for (bytes, expected) in [
            (&b""[..], 0x0000_0000),
            (&b"123456789"[..], 0xcbf4_3926),
            (
                &b"The quick brown fox jumps over the lazy dog"[..],
                0x414f_a339,
            ),
        ] {
            assert_eq!(crc32(bytes), expected);
        }

        let bytes = (0..(FRAME_READ_BUFFER_SIZE * 2 + 17))
            .map(|index| (index.wrapping_mul(37) ^ (index >> 3)) as u8)
            .collect::<Vec<_>>();
        let expected = legacy_bitwise_crc32(&bytes);
        assert_eq!(crc32(&bytes), expected);
        for chunk_size in [1, 2, 7, 13, 255, 8191, 8192, 8193, bytes.len()] {
            let mut checksum = Crc32::new();
            for chunk in bytes.chunks(chunk_size) {
                checksum.update(chunk);
            }
            assert_eq!(checksum.finalize(), expected, "chunk size {chunk_size}");
        }
    }

    #[test]
    fn table_driven_crc_keeps_existing_v2_frame_bytes_compatible() {
        let path = TempDb::new();
        // Golden bytes from the v2 bitwise IEEE CRC implementation. This
        // guards both the payload checksum and the frame-header checksum.
        const EXPECTED_FRAME: [u8; 55] = [
            0x4e, 0x58, 0x34, 0x54, 0x01, 0x00, 0x28, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x0f, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x22, 0x34, 0x8a, 0x23, 0x10, 0xbe, 0x6a, 0xda, 0x01, 0x01,
            0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x6b, 0x76,
        ];
        let committed_end = HEADER_AREA_SIZE + EXPECTED_FRAME.len() as u64;
        let old_header = legacy_v2_superblock(1, committed_end);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.path())
            .unwrap();
        file.write_all(&old_header).unwrap();
        file.write_all(&old_header).unwrap();
        file.write_all(&EXPECTED_FRAME).unwrap();
        file.sync_all().unwrap();
        drop(file);
        let bytes_before_open = std::fs::read(path.path()).unwrap();

        let mut reopened = Database::open(path.path()).unwrap();
        assert_eq!(reopened.generation(), 1);
        assert_eq!(reopened.get(b"k").unwrap(), Some(b"v".to_vec()));
        drop(reopened);
        assert_eq!(std::fs::read(path.path()).unwrap(), bytes_before_open);
    }

    #[test]
    fn frame_scans_cross_the_bounded_read_buffer_boundary() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let sizes = [
            FRAME_READ_BUFFER_SIZE - 1,
            FRAME_READ_BUFFER_SIZE,
            FRAME_READ_BUFFER_SIZE + 1,
        ];
        let keys = sizes
            .iter()
            .enumerate()
            .map(|(index, _)| format!("buffer-boundary-{index}").into_bytes())
            .collect::<Vec<_>>();
        let values = sizes
            .iter()
            .enumerate()
            .map(|(index, size)| vec![b'a' + index as u8; *size])
            .collect::<Vec<_>>();
        let mut batch = Batch::new();
        for (key, value) in keys.iter().zip(&values) {
            batch.put(key, value).unwrap();
        }
        db.write_batch(batch).unwrap();

        for (key, expected) in keys.iter().zip(&values) {
            assert_eq!(db.get(key).unwrap().as_ref(), Some(expected));
        }
        let actual = db.get_many(&keys).unwrap();
        assert_eq!(actual, values.into_iter().map(Some).collect::<Vec<_>>());
    }

    #[test]
    fn frame_scan_detects_post_open_corruption_in_an_unrelated_operation() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let mut batch = Batch::new();
        batch.put(b"requested", b"safe-value").unwrap();
        batch.put(b"unrelated", b"other-value").unwrap();
        db.write_batch(batch).unwrap();

        let unrelated_value_offset = HEADER_AREA_SIZE
            + FRAME_HEADER_BYTES as u64
            + OP_HEADER_BYTES as u64
            + b"requested".len() as u64
            + b"safe-value".len() as u64
            + OP_HEADER_BYTES as u64
            + b"unrelated".len() as u64;
        let mut out_of_band = OpenOptions::new().write(true).open(path.path()).unwrap();
        out_of_band
            .seek(SeekFrom::Start(unrelated_value_offset))
            .unwrap();
        out_of_band.write_all(b"X").unwrap();
        out_of_band.sync_data().unwrap();

        assert!(matches!(
            db.get(b"requested"),
            Err(Error::Corrupt("batch payload checksum mismatch"))
        ));
    }

    #[test]
    fn uncertain_header_publication_never_updates_the_live_index() {
        for fail_after in [0, 1] {
            let path = TempDb::new();
            let mut db = Database::open(path.path()).unwrap();
            db.fail_superblock_write_after = Some(fail_after);
            assert!(matches!(
                db.put(b"uncertain", b"value"),
                Err(Error::CommitUncertain(_))
            ));
            assert!(!db.key_index.entries.contains_key(b"uncertain".as_slice()));
            assert!(matches!(
                db.get(b"uncertain"),
                Err(Error::DatabaseNeedsReopen)
            ));
            drop(db);

            let mut reopened = Database::open(path.path()).unwrap();
            let committed = fail_after == 1;
            assert_eq!(reopened.generation(), u64::from(committed));
            assert_eq!(reopened.get(b"uncertain").unwrap().is_some(), committed);
            assert_eq!(
                reopened
                    .key_index
                    .entries
                    .contains_key(b"uncertain".as_slice()),
                committed
            );
        }
    }

    #[test]
    fn public_raw_mutations_reject_the_document_namespace() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let reserved = [DOCUMENT_NAMESPACE_PREFIX, b"record"].concat();
        let generation = db.generation();
        let committed_size = db.committed_size();
        assert!(matches!(
            db.put(&reserved, b"raw"),
            Err(Error::ReservedKeyNamespace)
        ));
        assert!(matches!(
            db.delete(&reserved),
            Err(Error::ReservedKeyNamespace)
        ));
        let mut batch = Batch::new();
        assert!(matches!(
            batch.put(&reserved, b"raw"),
            Err(Error::ReservedKeyNamespace)
        ));
        assert!(matches!(
            batch.delete(&reserved),
            Err(Error::ReservedKeyNamespace)
        ));
        assert_eq!(db.generation(), generation);
        assert_eq!(db.committed_size(), committed_size);
    }

    #[test]
    fn incomplete_tail_is_discarded_without_losing_the_committed_prefix() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"stable", b"yes").unwrap();
        let committed = db.committed_size();
        drop(db);
        let mut file = OpenOptions::new().append(true).open(path.path()).unwrap();
        file.write_all(b"NX4T\x01\x00partial-frame").unwrap();
        drop(file);

        let mut db = Database::open(path.path()).unwrap();
        assert_eq!(db.get(b"stable").unwrap(), Some(b"yes".to_vec()));
        assert_eq!(std::fs::metadata(path.path()).unwrap().len(), committed);
    }

    #[test]
    fn torn_new_superblock_recovers_previous_generation() {
        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let mut batch = Batch::new();
        batch.put(b"key", b"value").unwrap();
        let payload = encode_payload(&batch);
        let frame_header = encode_frame_header(1, batch.len(), &payload);
        let next_end = HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + payload.len() as u64;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(HEADER_AREA_SIZE)).unwrap();
        file.write_all(&frame_header).unwrap();
        file.write_all(&payload).unwrap();
        file.sync_data().unwrap();
        let candidate = encode_superblock(1, next_end);
        file.seek(SeekFrom::Start(HEADER_SLOT_SIZE)).unwrap();
        file.write_all(&candidate[..20]).unwrap();
        file.sync_all().unwrap();

        let mut db = Database::open(path.path()).unwrap();
        assert_eq!(db.generation(), 0);
        assert_eq!(db.get(b"key").unwrap(), None);
    }

    #[test]
    fn torn_second_commit_page_keeps_first_synced_generation() {
        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let mut batch = Batch::new();
        batch.put(b"key", b"value").unwrap();
        let payload = encode_payload(&batch);
        let frame_header = encode_frame_header(1, batch.len(), &payload);
        let next_end = HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + payload.len() as u64;
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(HEADER_AREA_SIZE)).unwrap();
        file.write_all(&frame_header).unwrap();
        file.write_all(&payload).unwrap();
        file.sync_data().unwrap();
        let candidate = encode_superblock(1, next_end);
        file.seek(SeekFrom::Start(HEADER_SLOT_SIZE)).unwrap();
        file.write_all(&candidate).unwrap();
        file.sync_all().unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&candidate[..32]).unwrap();
        file.sync_all().unwrap();
        drop(file);

        let mut db = Database::open(path.path()).unwrap();
        assert_eq!(db.generation(), 1);
        assert_eq!(db.get(b"key").unwrap(), Some(b"value".to_vec()));
    }

    #[test]
    fn one_damaged_copy_after_commit_keeps_latest_generation() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"key", b"value").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(HEADER_SLOT_SIZE + 32)).unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_all().unwrap();

        let mut db = Database::open(path.path()).unwrap();
        assert_eq!(db.generation(), 1);
        assert_eq!(db.get(b"key").unwrap(), Some(b"value".to_vec()));
    }

    #[test]
    fn truncated_committed_data_fails_closed() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"key", b"value").unwrap();
        let committed = db.committed_size();
        drop(db);
        OpenOptions::new()
            .write(true)
            .open(path.path())
            .unwrap()
            .set_len(committed - 1)
            .unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn malformed_lengths_are_rejected_before_payload_allocation() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"k", b"v").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(
            HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + 1,
        ))
        .unwrap();
        file.write_all(&u32::MAX.to_le_bytes()).unwrap();
        refresh_frame_checksums(&mut file);
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt("key length exceeds the format limit"))
        ));
    }

    #[test]
    fn oversized_claimed_value_length_is_rejected_before_allocation() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"k", b"v").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(
            HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + 5,
        ))
        .unwrap();
        file.write_all(&u64::MAX.to_le_bytes()).unwrap();
        refresh_frame_checksums(&mut file);
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt("value length exceeds the format limit"))
        ));
    }

    #[test]
    fn oversized_claimed_batch_length_is_rejected_before_scanning() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"k", b"v").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        let frame_offset = HEADER_AREA_SIZE;
        file.seek(SeekFrom::Start(frame_offset + 24)).unwrap();
        file.write_all(&((MAX_BATCH_SIZE as u64) + 1).to_le_bytes())
            .unwrap();
        let mut header = [0u8; FRAME_HEADER_BYTES];
        file.seek(SeekFrom::Start(frame_offset)).unwrap();
        file.read_exact(&mut header).unwrap();
        let header_checksum = crc32(&header[..36]);
        header[36..40].copy_from_slice(&header_checksum.to_le_bytes());
        file.seek(SeekFrom::Start(frame_offset)).unwrap();
        file.write_all(&header).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt("batch payload exceeds the format limit"))
        ));
    }

    #[test]
    fn oversized_write_is_rejected_before_copy_or_commit() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"stable", b"old").unwrap();
        let value = vec![0; MAX_VALUE_SIZE + 1];
        let mut batch = Batch::new();
        assert!(matches!(
            batch.put(b"large", &value),
            Err(Error::LengthLimit { kind: "value", .. })
        ));
        assert_eq!(db.get(b"stable").unwrap(), Some(b"old".to_vec()));
        assert_eq!(db.generation(), 1);
    }

    #[test]
    fn incompatible_superblock_version_is_not_silently_rolled_back() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"key", b"value").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        for slot in [0, HEADER_SLOT_SIZE] {
            let header = encode_superblock(1, std::fs::metadata(path.path()).unwrap().len());
            let mut header = header;
            header[8..12].copy_from_slice(&(FORMAT_VERSION + 1).to_le_bytes());
            let header_checksum = superblock_checksum(&header);
            header[HEADER_CHECKSUM_START..HEADER_CHECKSUM_END]
                .copy_from_slice(&header_checksum.to_le_bytes());
            file.seek(SeekFrom::Start(slot)).unwrap();
            file.write_all(&header).unwrap();
        }
        file.sync_all().unwrap();
        assert!(
            matches!(Database::open(path.path()), Err(Error::IncompatibleFormat(version)) if version == FORMAT_VERSION + 1)
        );
    }

    #[test]
    fn previous_superblock_layout_is_explicitly_rejected() {
        let path = TempDb::new();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path.path())
            .unwrap();
        file.set_len(4096).unwrap();
        let mut legacy = [0u8; 40];
        legacy[0..8].copy_from_slice(LEGACY_V1_MAGIC);
        legacy[8..12].copy_from_slice(&1u32.to_le_bytes());
        legacy[12..16].copy_from_slice(&40u32.to_le_bytes());
        legacy[16..24].copy_from_slice(&0u64.to_le_bytes());
        legacy[24..32].copy_from_slice(&4096u64.to_le_bytes());
        let legacy_checksum = crc32(&legacy[..32]);
        legacy[32..36].copy_from_slice(&legacy_checksum.to_le_bytes());
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&legacy).unwrap();
        file.sync_all().unwrap();
        drop(file);

        assert!(matches!(
            Database::open(path.path()),
            Err(Error::IncompatibleFormat(1))
        ));
    }

    #[test]
    fn incompatible_page_size_is_not_accepted_as_current_format() {
        let path = TempDb::new();
        drop(Database::open(path.path()).unwrap());
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        let mut header = encode_superblock(0, HEADER_AREA_SIZE);
        header[12..16].copy_from_slice(&64u32.to_le_bytes());
        let checksum = superblock_checksum(&header);
        header[HEADER_CHECKSUM_START..HEADER_CHECKSUM_END].copy_from_slice(&checksum.to_le_bytes());
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&header).unwrap();
        file.sync_all().unwrap();

        assert!(matches!(
            Database::open(path.path()),
            Err(Error::IncompatibleLayout {
                version: FORMAT_VERSION,
                page_size: 64
            })
        ));
    }

    #[test]
    fn corrupted_committed_payload_fails_on_open() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"key", b"value").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(
            HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + OP_HEADER_BYTES as u64,
        ))
        .unwrap();
        file.write_all(b"x").unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt("batch payload checksum mismatch"))
        ));
    }

    #[test]
    fn two_corrupt_superblocks_fail_closed() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        db.put(b"key", b"value").unwrap();
        drop(db);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(path.path())
            .unwrap();
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(b"BADHEADER").unwrap();
        file.seek(SeekFrom::Start(HEADER_SLOT_SIZE)).unwrap();
        file.write_all(b"BADHEADER").unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Database::open(path.path()),
            Err(Error::Corrupt("no valid superblock"))
        ));
    }

    #[test]
    fn prefix_scan_pages_are_ordered_exclusive_and_bounded() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let mut batch = Batch::new();
        for key in [b"p/d".as_slice(), b"other", b"p/a", b"p/c", b"p/b"] {
            batch.put(key, b"v").unwrap();
        }
        db.write_batch(batch).unwrap();

        let first = db.keys_with_prefix(b"p/", None, 2).unwrap();
        assert_eq!(first, vec![b"p/a".to_vec(), b"p/b".to_vec()]);
        let second = db.keys_with_prefix(b"p/", Some(&first[1]), 2).unwrap();
        assert_eq!(second, vec![b"p/c".to_vec(), b"p/d".to_vec()]);
        assert!(
            db.keys_with_prefix(b"p/", Some(&second[1]), 2)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            db.keys_with_prefix(b"p/", Some(b"other"), 2),
            Err(Error::Corrupt(
                "prefix scan cursor does not match its prefix"
            ))
        ));
        assert!(matches!(
            db.keys_with_prefix(b"p/", None, MAX_PREFIX_SCAN_PAGE + 1),
            Err(Error::LengthLimit { .. })
        ));
        drop(db);
        let db = Database::open(path.path()).unwrap();
        assert_eq!(
            db.keys_with_prefix(b"p/", None, 4).unwrap(),
            vec![
                b"p/a".to_vec(),
                b"p/b".to_vec(),
                b"p/c".to_vec(),
                b"p/d".to_vec()
            ]
        );
    }

    #[test]
    fn grouped_multi_get_returns_last_values_and_missing_keys() {
        let path = TempDb::new();
        let mut db = Database::open(path.path()).unwrap();
        let mut batch = Batch::new();
        batch.put(b"a", b"old").unwrap();
        batch.put(b"b", b"middle").unwrap();
        batch.put(b"a", b"latest").unwrap();
        db.write_batch(batch).unwrap();
        assert_eq!(
            db.get_many(&[
                b"a".to_vec(),
                b"b".to_vec(),
                b"missing".to_vec(),
                b"a".to_vec()
            ])
            .unwrap(),
            vec![
                Some(b"latest".to_vec()),
                Some(b"middle".to_vec()),
                None,
                Some(b"latest".to_vec())
            ]
        );
    }

    #[cfg(target_os = "linux")]
    struct BackupTempDir(PathBuf);

    #[cfg(target_os = "linux")]
    impl BackupTempDir {
        fn new() -> Self {
            loop {
                let id = NEXT_TEMP.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir()
                    .join(format!("nx4-backup-test-{}-{id}", std::process::id()));
                match std::fs::create_dir(&path) {
                    Ok(()) => return Self(path),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(error) => panic!("could not create backup scratch directory: {error}"),
                }
            }
        }

        fn file(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }

        fn staging_entries(&self) -> usize {
            std::fs::read_dir(&self.0)
                .unwrap()
                .filter_map(std::result::Result::ok)
                .filter(|entry| {
                    entry
                        .file_name()
                        .to_string_lossy()
                        .starts_with(".nx4-backup-")
                })
                .count()
        }
    }

    #[cfg(target_os = "linux")]
    impl Drop for BackupTempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_is_exact_bounded_and_permission_capped() {
        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let destination = directory.file("backup.nx4");
        let value = vec![0x5a; VERIFIED_COPY_CHUNK_BYTES * 19 + 7];
        let mut database = Database::open(&source).unwrap();
        database.put(b"large", &value).unwrap();
        database.put(b"empty", b"").unwrap();
        drop(database);
        std::fs::set_permissions(&source, std::fs::Permissions::from_mode(0o640)).unwrap();
        let source_bytes = std::fs::read(&source).unwrap();

        let report = copy_verified_database_to_new_path(&source, &destination).unwrap();
        assert_eq!(report.generation, 2);
        assert_eq!(report.bytes, source_bytes.len() as u64);
        assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
        assert_eq!(std::fs::read(&destination).unwrap(), source_bytes);
        assert_eq!(
            std::fs::metadata(&destination).unwrap().mode() & 0o777,
            0o600
        );
        assert_eq!(directory.staging_entries(), 0);

        let mut restored = Database::open(&destination).unwrap();
        assert_eq!(restored.generation(), report.generation);
        assert_eq!(restored.get(b"large").unwrap(), Some(value));
        assert_eq!(restored.get(b"empty").unwrap(), Some(Vec::new()));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_refuses_busy_torn_corrupt_wrong_format_and_alias_sources() {
        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let destination = directory.file("dest.nx4");
        let mut database = Database::open(&source).unwrap();
        database.put(b"key", b"durable").unwrap();
        let original = std::fs::read(&source).unwrap();
        assert!(matches!(
            copy_verified_database_to_new_path(&source, &destination),
            Err(Error::DatabaseBusy)
        ));
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert!(!destination.exists());
        drop(database);

        let tail_destination = directory.file("tail-copy.nx4");
        let mut with_tail = OpenOptions::new().append(true).open(&source).unwrap();
        with_tail.write_all(b"incomplete tail").unwrap();
        with_tail.sync_all().unwrap();
        drop(with_tail);
        let tailed_bytes = std::fs::read(&source).unwrap();
        assert!(copy_verified_database_to_new_path(&source, &tail_destination).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), tailed_bytes);
        assert!(!tail_destination.exists());
        std::fs::write(&source, &original).unwrap();

        let corrupt_destination = directory.file("corrupt-copy.nx4");
        let mut corrupted = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&source)
            .unwrap();
        corrupted
            .seek(SeekFrom::Start(
                HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + 2,
            ))
            .unwrap();
        let mut byte = [0u8; 1];
        corrupted.read_exact(&mut byte).unwrap();
        byte[0] ^= 0x80;
        corrupted
            .seek(SeekFrom::Start(
                HEADER_AREA_SIZE + FRAME_HEADER_BYTES as u64 + 2,
            ))
            .unwrap();
        corrupted.write_all(&byte).unwrap();
        corrupted.sync_all().unwrap();
        drop(corrupted);
        let corrupted_bytes = std::fs::read(&source).unwrap();
        assert!(copy_verified_database_to_new_path(&source, &corrupt_destination).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), corrupted_bytes);
        assert!(!corrupt_destination.exists());

        let wrong_format = directory.file("wrong-format.nx4");
        let wrong_destination = directory.file("wrong-format-copy.nx4");
        std::fs::write(&wrong_format, b"NX4DB001 incompatible legacy fixture").unwrap();
        let wrong_bytes = std::fs::read(&wrong_format).unwrap();
        assert!(matches!(
            copy_verified_database_to_new_path(&wrong_format, &wrong_destination),
            Err(Error::IncompatibleFormat(1))
        ));
        assert_eq!(std::fs::read(&wrong_format).unwrap(), wrong_bytes);
        assert!(!wrong_destination.exists());

        let experimental_v3 = directory.file("experimental-v3.nx4");
        let v3_destination = directory.file("v3-copy.nx4");
        std::fs::write(&experimental_v3, b"NX4V3\0\r\nexperimental fixture").unwrap();
        let v3_bytes = std::fs::read(&experimental_v3).unwrap();
        assert!(copy_verified_database_to_new_path(&experimental_v3, &v3_destination).is_err());
        assert_eq!(std::fs::read(&experimental_v3).unwrap(), v3_bytes);
        assert!(!v3_destination.exists());

        let truncated = directory.file("truncated.nx4");
        let truncated_destination = directory.file("truncated-copy.nx4");
        std::fs::write(&truncated, &original[..HEADER_AREA_SIZE as usize - 1]).unwrap();
        let truncated_bytes = std::fs::read(&truncated).unwrap();
        assert!(copy_verified_database_to_new_path(&truncated, &truncated_destination).is_err());
        assert_eq!(std::fs::read(&truncated).unwrap(), truncated_bytes);
        assert!(!truncated_destination.exists());

        let symlink_source = directory.file("source-link.nx4");
        std::os::unix::fs::symlink(&wrong_format, &symlink_source).unwrap();
        let symlink_destination = directory.file("symlink-copy.nx4");
        assert!(copy_verified_database_to_new_path(&symlink_source, &symlink_destination).is_err());
        assert!(!symlink_destination.exists());
        assert_eq!(std::fs::read(&wrong_format).unwrap(), wrong_bytes);

        let missing_source = directory.file("missing.nx4");
        let missing_destination = directory.file("missing-copy.nx4");
        assert!(copy_verified_database_to_new_path(&missing_source, &missing_destination).is_err());
        assert!(!missing_source.exists());
        assert!(!missing_destination.exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_refuses_existing_hardlink_symlink_and_late_destinations() {
        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let mut database = Database::open(&source).unwrap();
        database.put(b"key", b"value").unwrap();
        drop(database);
        let original = std::fs::read(&source).unwrap();

        let hardlink_destination = directory.file("hardlink.nx4");
        std::fs::hard_link(&source, &hardlink_destination).unwrap();
        assert!(copy_verified_database_to_new_path(&source, &hardlink_destination).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert_eq!(std::fs::read(&hardlink_destination).unwrap(), original);

        let symlink_destination = directory.file("symlink.nx4");
        std::os::unix::fs::symlink(&source, &symlink_destination).unwrap();
        assert!(copy_verified_database_to_new_path(&source, &symlink_destination).is_err());
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert!(
            std::fs::symlink_metadata(&symlink_destination)
                .unwrap()
                .file_type()
                .is_symlink()
        );

        let late_destination = directory.file("late.nx4");
        assert!(
            copy_verified_database_to_new_path_linux(&source, &late_destination, |point| point
                == VerifiedCopyFaultPoint::DestinationAppearsBeforePublish)
            .is_err()
        );
        assert_eq!(
            std::fs::read(&late_destination).unwrap(),
            b"late destination must be preserved"
        );
        assert_eq!(std::fs::read(&source).unwrap(), original);
        assert_eq!(directory.staging_entries(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_faults_leave_old_or_complete_new_destination() {
        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let mut database = Database::open(&source).unwrap();
        database.put(b"key", b"durable").unwrap();
        drop(database);
        let source_bytes = std::fs::read(&source).unwrap();

        for (index, fault_point) in [
            VerifiedCopyFaultPoint::AfterCopy,
            VerifiedCopyFaultPoint::BeforePublish,
        ]
        .into_iter()
        .enumerate()
        {
            let destination = directory.file(&format!("before-{index}.nx4"));
            assert!(
                copy_verified_database_to_new_path_linux(&source, &destination, |point| point
                    == fault_point)
                .is_err()
            );
            assert!(!destination.exists());
            assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
            assert_eq!(directory.staging_entries(), 0);
        }

        let linked = directory.file("after-link.nx4");
        assert!(
            copy_verified_database_to_new_path_linux(&source, &linked, |point| point
                == VerifiedCopyFaultPoint::AfterLinkBeforeDirectorySync)
            .is_err()
        );
        assert_eq!(std::fs::read(&linked).unwrap(), source_bytes);
        assert_eq!(directory.staging_entries(), 0);
        let linked_check = Database::open(&linked).unwrap();
        assert_eq!(linked_check.generation(), 1);
        drop(linked_check);

        let published = directory.file("after-publish.nx4");
        assert!(
            copy_verified_database_to_new_path_linux(&source, &published, |point| point
                == VerifiedCopyFaultPoint::AfterPublish)
            .is_err()
        );
        assert_eq!(std::fs::read(&published).unwrap(), source_bytes);
        assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
        assert_eq!(directory.staging_entries(), 0);
        let verified = Database::open(&published).unwrap();
        assert_eq!(verified.generation(), 1);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_detects_source_path_replacement_before_publish() {
        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let moved = directory.file("moved-source.nx4");
        let destination = directory.file("dest.nx4");
        let mut database = Database::open(&source).unwrap();
        database.put(b"key", b"original").unwrap();
        drop(database);
        let original = std::fs::read(&source).unwrap();
        let mut replaced = false;
        let result = copy_verified_database_to_new_path_linux(&source, &destination, |point| {
            if point == VerifiedCopyFaultPoint::BeforePublish && !replaced {
                std::fs::rename(&source, &moved).unwrap();
                std::fs::write(&source, b"replacement path entry").unwrap();
                replaced = true;
            }
            false
        });
        assert!(result.is_err());
        assert!(replaced);
        assert_eq!(std::fs::read(&moved).unwrap(), original);
        assert_eq!(std::fs::read(&source).unwrap(), b"replacement path entry");
        assert!(!destination.exists());
        assert_eq!(directory.staging_entries(), 0);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_process_crash_before_publish_keeps_destination_absent() {
        const SOURCE_ENV: &str = "NX4_TEST_BACKUP_CRASH_SOURCE";
        const DEST_ENV: &str = "NX4_TEST_BACKUP_CRASH_DESTINATION";
        const READY_ENV: &str = "NX4_TEST_BACKUP_CRASH_READY";

        let directory = BackupTempDir::new();
        let source = directory.file("source.nx4");
        let destination = directory.file("backup.nx4");
        let ready = directory.file("ready");
        let mut database = Database::open(&source).unwrap();
        database.put(b"key", b"durable value").unwrap();
        drop(database);
        let source_bytes = std::fs::read(&source).unwrap();

        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("tests::verified_copy_crash_child")
            .arg("--nocapture")
            .env(SOURCE_ENV, &source)
            .env(DEST_ENV, &destination)
            .env(READY_ENV, &ready)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !ready.exists() {
            if let Some(status) = child.try_wait().unwrap() {
                panic!("backup crash helper exited before pausing: {status}");
            }
            assert!(std::time::Instant::now() < deadline);
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        child.kill().unwrap();
        child.wait().unwrap();

        assert!(!destination.exists());
        assert_eq!(std::fs::read(&source).unwrap(), source_bytes);
        assert_eq!(directory.staging_entries(), 1);
        let staging = std::fs::read_dir(&directory.0)
            .unwrap()
            .filter_map(std::result::Result::ok)
            .find(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".nx4-backup-")
            })
            .unwrap();
        assert_eq!(
            std::fs::metadata(staging.path()).unwrap().mode() & 0o777,
            0o700
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn verified_copy_crash_child() {
        let (Ok(source), Ok(destination), Ok(ready)) = (
            std::env::var("NX4_TEST_BACKUP_CRASH_SOURCE"),
            std::env::var("NX4_TEST_BACKUP_CRASH_DESTINATION"),
            std::env::var("NX4_TEST_BACKUP_CRASH_READY"),
        ) else {
            return;
        };
        let result = copy_verified_database_to_new_path_linux(
            Path::new(&source),
            Path::new(&destination),
            |point| {
                if point == VerifiedCopyFaultPoint::AfterCopy {
                    std::fs::write(&ready, b"ready").unwrap();
                    loop {
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
                false
            },
        );
        assert!(result.is_ok());
    }
}
