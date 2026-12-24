//! Experimental, opt-in v3 page-index storage.
//!
//! This module is deliberately separate from [`crate::Database`] and the CLI.
//! Call [`ExperimentalV3::create`] only with a new disposable path. It is a
//! single-file append-only prototype with a checksummed variable-length
//! copy-on-write B+tree. V2 opens and writes never enter this module.
//!
//! The initial generation can bulk-build a tree from an unsorted transaction.
//! Later generations are capped at 256 operations; duplicate keys are
//! coalesced to one final tree mutation per key. There is no compaction;
//! committed history and obsolete pages grow the file until an explicit,
//! separately reviewed replacement protocol exists. `compact_copy_to` can
//! build a verified logical copy at a new path, but never replaces a source
//! or an existing destination. Its Linux staging directory is private and
//! descriptor-anchored; it assumes a trusted parent/filesystem and does not
//! claim resistance to a hostile process with the same UID.

use crate::{Error, Result, crc32, crc32_update, sync_parent_directory};
#[cfg(target_os = "linux")]
use std::ffi::OsStr;
use std::fs::{File, OpenOptions, TryLockError};
use std::io::{self, Read, Seek, SeekFrom, Write};
#[cfg(target_os = "linux")]
use std::os::fd::AsRawFd;
#[cfg(target_os = "linux")]
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"NX4V3\0\r\n";
const PAGE_MAGIC: &[u8; 4] = b"NX3P";
const TX_MAGIC: &[u8; 4] = b"NX3T";
const VERSION: u32 = 3;
const PAGE_SIZE: usize = 4096;
const SLOT_SIZE: u64 = PAGE_SIZE as u64;
const DATA_START: u64 = (PAGE_SIZE * 2) as u64;
const HEADER_CRC: usize = 56;
const PAGE_CRC: usize = 20;
const TX_HEADER_SIZE: usize = 40;
const OP_HEADER_SIZE: usize = 15;
const PAGE_HEADER_SIZE: usize = 32;
const LEAF_ENTRY_OVERHEAD: usize = 26;
const MAX_GENERATIONS: u64 = 1_000_000;
/// Hard bound for the replayed live-key verification state at open and commit.
pub const MAX_V3_VERIFICATION_KEYS: usize = 500_000;
/// Tracked bound for replayed keys and locators; excludes the one bounded
/// transaction frame, offset vector, and per-transaction preflight scratch.
pub const MAX_V3_VERIFICATION_MEMORY_BYTES: usize = 64 * 1024 * 1024;
const V3_VERIFICATION_ENTRY_OVERHEAD: usize = 192;

#[derive(Clone, Copy)]
struct VerificationBudget {
    max_live_keys: usize,
    max_memory_bytes: usize,
}

impl VerificationBudget {
    const fn production() -> Self {
        Self {
            max_live_keys: MAX_V3_VERIFICATION_KEYS,
            max_memory_bytes: MAX_V3_VERIFICATION_MEMORY_BYTES,
        }
    }
}

fn check_verification_budget(
    live_keys: usize,
    estimated_bytes: usize,
    budget: VerificationBudget,
) -> Result<()> {
    check_len("v3 verification keys", live_keys, budget.max_live_keys)?;
    check_len(
        "v3 verification memory estimate",
        estimated_bytes,
        budget.max_memory_bytes,
    )
}

fn apply_budget_transition(
    live_keys: &mut usize,
    estimated_bytes: &mut usize,
    key: &[u8],
    was_present: bool,
    will_be_present: bool,
    budget: VerificationBudget,
) -> Result<()> {
    if was_present != will_be_present {
        if will_be_present {
            *live_keys = live_keys
                .checked_add(1)
                .ok_or(Error::Corrupt("v3 verification key count overflow"))?;
            *estimated_bytes = estimated_bytes
                .checked_add(verification_entry_cost(key))
                .ok_or(Error::Corrupt("v3 verification estimate overflow"))?;
        } else {
            *live_keys = live_keys
                .checked_sub(1)
                .ok_or(Error::Corrupt("v3 live-key count underflow"))?;
            *estimated_bytes = estimated_bytes
                .checked_sub(verification_entry_cost(key))
                .ok_or(Error::Corrupt("v3 verification estimate underflow"))?;
        }
    }
    check_verification_budget(*live_keys, *estimated_bytes, budget)
}

/// The explicit maximum key size for the v3 page format. Keys are bytewise
/// ordered and never truncated. The limit leaves room for at least six worst
/// case entries in a leaf and at least seven child fences in an internal page.
pub const MAX_V3_KEY_SIZE: usize = 512;
/// Maximum value bytes in one v3 put.
pub const MAX_V3_VALUE_SIZE: usize = 16 * 1024 * 1024;
/// Maximum encoded transaction payload.
pub const MAX_V3_TRANSACTION_SIZE: usize = 32 * 1024 * 1024;
/// Maximum operations in the initial bulk-build generation.
pub const MAX_V3_INITIAL_OPERATIONS: usize = 500_000;
/// Maximum operations in a later path-copy transaction.
pub const MAX_V3_INCREMENTAL_OPERATIONS: usize = 256;
/// Maximum returned page size, matching the existing document scan limit.
pub const MAX_V3_PAGE_KEYS: usize = 512;
/// Returned key/value pairs from one experimental page scan.
pub type V3Page = Vec<(Vec<u8>, Vec<u8>)>;

/// Measurements and generation semantics for an experimental V3 compact copy.
/// The destination is logically equivalent but has a newly built history;
/// callers must discard cursors created against the source.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V3CompactionReport {
    pub source_generation: u64,
    pub destination_generation: u64,
    pub live_keys: u64,
    pub source_bytes: u64,
    pub destination_bytes: u64,
    /// A sibling temporary path may remain if cleanup or its directory sync
    /// failed after the destination was safely published.
    pub temporary_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
enum Operation {
    Put { key: Vec<u8>, value: Vec<u8> },
    Delete { key: Vec<u8> },
}

/// An atomic v3 transaction. Duplicate keys are applied in order; the last
/// operation determines the visible value or deletion.
#[derive(Clone, Debug, Default)]
pub struct V3Batch {
    operations: Vec<Operation>,
    encoded_size: usize,
}

impl V3Batch {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn put(&mut self, key: &[u8], value: &[u8]) -> Result<&mut Self> {
        check_len("v3 key", key.len(), MAX_V3_KEY_SIZE)?;
        check_len("v3 value", value.len(), MAX_V3_VALUE_SIZE)?;
        let addition = OP_HEADER_SIZE
            .checked_add(key.len())
            .and_then(|size| size.checked_add(value.len()))
            .ok_or_else(|| length_error("v3 transaction", u64::MAX, MAX_V3_TRANSACTION_SIZE))?;
        self.reserve(addition, MAX_V3_INITIAL_OPERATIONS)?;
        self.operations.push(Operation::Put {
            key: key.to_vec(),
            value: value.to_vec(),
        });
        Ok(self)
    }

    pub fn delete(&mut self, key: &[u8]) -> Result<&mut Self> {
        check_len("v3 key", key.len(), MAX_V3_KEY_SIZE)?;
        let addition = OP_HEADER_SIZE
            .checked_add(key.len())
            .ok_or_else(|| length_error("v3 transaction", u64::MAX, MAX_V3_TRANSACTION_SIZE))?;
        self.reserve(addition, MAX_V3_INITIAL_OPERATIONS)?;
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

    fn reserve(&mut self, addition: usize, max_operations: usize) -> Result<()> {
        if self.operations.len() >= max_operations {
            return Err(Error::TooManyOperations);
        }
        let next = self
            .encoded_size
            .checked_add(addition)
            .ok_or_else(|| length_error("v3 transaction", u64::MAX, MAX_V3_TRANSACTION_SIZE))?;
        check_len("v3 transaction", next, MAX_V3_TRANSACTION_SIZE)?;
        self.encoded_size = next;
        Ok(())
    }
}

/// A deterministic, generation-bound cursor. Any successful write makes a
/// previously returned cursor stale; reopening or rescanning starts a new one.
/// A cursor contains no database identity and is unsupported across files,
/// even when two files happen to have the same generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct V3Cursor {
    generation: u64,
    last_key: Vec<u8>,
}

impl V3Cursor {
    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn last_key(&self) -> &[u8] {
        &self.last_key
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Header {
    generation: u64,
    committed_end: u64,
    root: u64,
    live_keys: u64,
    latest_tx: u64,
    slot: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Locator {
    tx_offset: u64,
    op_index: u32,
    op_offset: u32,
    generation: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct LeafEntry {
    key: Vec<u8>,
    locator: Locator,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct Child {
    max_key: Vec<u8>,
    offset: u64,
}

#[derive(Clone, Debug)]
enum Node {
    Leaf(Vec<LeafEntry>),
    Internal(Vec<Child>),
}

#[derive(Clone, Copy, Debug)]
struct TxMeta {
    generation: u64,
    previous: u64,
    payload_len: usize,
    op_count: u32,
}

#[derive(Default)]
struct ReplayModel {
    entries: std::collections::BTreeMap<Vec<u8>, Locator>,
    estimated_bytes: usize,
}

struct PreflightPlan {
    final_indices: Vec<(usize, bool)>,
    live_keys: u64,
    verification_memory_estimate: usize,
}

struct PreflightState {
    root: u64,
    live_keys: u64,
    verification_memory_estimate: usize,
    committed_end: u64,
    generation: u64,
    budget: VerificationBudget,
}

impl ReplayModel {
    fn apply_frame(
        &mut self,
        tx_offset: u64,
        generation: u64,
        op_count: u32,
        payload: &[u8],
        budget: VerificationBudget,
    ) -> Result<()> {
        let mut cursor = 0usize;
        for op_index in 0..op_count {
            let op_offset = u32::try_from(cursor)
                .map_err(|_| Error::Corrupt("v3 operation offset overflow"))?;
            let kind = payload[cursor];
            let key_len =
                u16::from_le_bytes(payload[cursor + 1..cursor + 3].try_into().unwrap()) as usize;
            let value_len =
                u32::from_le_bytes(payload[cursor + 3..cursor + 7].try_into().unwrap()) as usize;
            cursor += OP_HEADER_SIZE;
            let key = &payload[cursor..cursor + key_len];
            cursor += key_len + value_len;
            match kind {
                1 => self.put(
                    key,
                    Locator {
                        tx_offset,
                        op_index,
                        op_offset,
                        generation,
                    },
                    budget,
                )?,
                2 => self.delete(key, budget)?,
                _ => return Err(Error::Corrupt("unknown v3 transaction operation")),
            }
        }
        if cursor != payload.len() {
            return Err(Error::Corrupt("v3 replay did not consume the transaction"));
        }
        Ok(())
    }

    fn put(&mut self, key: &[u8], locator: Locator, budget: VerificationBudget) -> Result<()> {
        let present = self.entries.contains_key(key);
        let mut live_keys = self.entries.len();
        let mut estimated_bytes = self.estimated_bytes;
        apply_budget_transition(
            &mut live_keys,
            &mut estimated_bytes,
            key,
            present,
            true,
            budget,
        )?;
        if let Some(existing) = self.entries.get_mut(key) {
            *existing = locator;
        } else {
            let mut owned_key = Vec::new();
            owned_key
                .try_reserve_exact(key.len())
                .map_err(|_| Error::KeyIndexAllocationFailed)?;
            owned_key.extend_from_slice(key);
            self.entries.insert(owned_key, locator);
        }
        self.estimated_bytes = estimated_bytes;
        Ok(())
    }

    fn delete(&mut self, key: &[u8], budget: VerificationBudget) -> Result<()> {
        let present = self.entries.contains_key(key);
        let mut live_keys = self.entries.len();
        let mut estimated_bytes = self.estimated_bytes;
        apply_budget_transition(
            &mut live_keys,
            &mut estimated_bytes,
            key,
            present,
            false,
            budget,
        )?;
        if present {
            self.entries.remove(key);
        }
        self.estimated_bytes = estimated_bytes;
        Ok(())
    }
}

fn verification_entry_cost(key: &[u8]) -> usize {
    key.len()
        .saturating_mul(2)
        .saturating_add(V3_VERIFICATION_ENTRY_OVERHEAD)
}

/// An exclusively locked, explicitly opened experimental v3 database.
pub struct ExperimentalV3 {
    file: File,
    path: PathBuf,
    generation: u64,
    committed_end: u64,
    root: u64,
    live_keys: u64,
    verification_memory_estimate: usize,
    latest_tx: u64,
    needs_reopen: bool,
    #[cfg(test)]
    fail_after_data_sync: bool,
    #[cfg(test)]
    fail_header_before: Option<usize>,
    #[cfg(all(test, target_os = "linux"))]
    compact_fault: Option<CompactFault>,
}

#[cfg(all(test, target_os = "linux"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CompactFault {
    AfterFirstBatch,
    BeforePublish,
    DestinationAppearsBeforeLink,
    AfterLink,
    AfterDirectorySync,
}

impl ExperimentalV3 {
    /// Create and initialize a new v3 file. Existing paths are rejected; this
    /// function never upgrades, truncates, or replaces an existing database.
    pub fn create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)?;
        Self::initialize_created(path, file)
    }

    fn initialize_created(path: PathBuf, mut file: File) -> Result<Self> {
        file.lock()?;
        file.set_len(DATA_START)?;
        let initial = encode_header(0, DATA_START, 0, 0, 0);
        write_header(&mut file, 0, &initial)?;
        write_header(&mut file, SLOT_SIZE, &initial)?;
        sync_parent_directory(&path)?;
        Ok(Self {
            file,
            path,
            generation: 0,
            committed_end: DATA_START,
            root: 0,
            live_keys: 0,
            verification_memory_estimate: 0,
            latest_tx: 0,
            needs_reopen: false,
            #[cfg(test)]
            fail_after_data_sync: false,
            #[cfg(test)]
            fail_header_before: None,
            #[cfg(all(test, target_os = "linux"))]
            compact_fault: None,
        })
    }

    /// Open an existing v3 file. Existing v2 files return `IncompatibleFormat`
    /// and are left byte-for-byte unchanged.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        Self::open_with_budget(path, VerificationBudget::production())
    }

    fn open_with_budget(path: impl AsRef<Path>, budget: VerificationBudget) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(Error::DatabaseBusy),
            Err(TryLockError::Error(error)) => return Err(error.into()),
        }

        let verified = verify_file_state(&mut file, budget)?;
        let physical_len = verified.physical_len;
        let first = verified.first;
        let second = verified.second;
        let selected = verified.selected;
        let replay = verified.replay;

        if physical_len > selected.committed_end {
            file.set_len(selected.committed_end)?;
            file.sync_all()?;
        }
        let current = encode_header(
            selected.generation,
            selected.committed_end,
            selected.root,
            selected.live_keys,
            selected.latest_tx,
        );
        if !first.is_some_and(|header| headers_match(header, selected)) {
            write_header(&mut file, 0, &current)?;
        }
        if !second.is_some_and(|header| headers_match(header, selected)) {
            write_header(&mut file, SLOT_SIZE, &current)?;
        }

        Ok(Self {
            file,
            path,
            generation: selected.generation,
            committed_end: selected.committed_end,
            root: selected.root,
            live_keys: selected.live_keys,
            verification_memory_estimate: replay.estimated_bytes,
            latest_tx: selected.latest_tx,
            needs_reopen: false,
            #[cfg(test)]
            fail_after_data_sync: false,
            #[cfg(test)]
            fail_header_before: None,
            #[cfg(all(test, target_os = "linux"))]
            compact_fault: None,
        })
    }

    /// Build a fully verified compact copy at a new path without replacing
    /// this database or any existing destination. The source remains locked
    /// throughout. Linux publication uses a private 0700 sibling directory,
    /// a 0600 staged file, descriptor-anchored paths, and a no-overwrite hard
    /// link while the verified copy remains locked.
    ///
    /// This is an experimental Linux-oriented proof, not an in-place
    /// compactor. A crash before publication can leave a hidden sibling temp
    /// file; a crash around directory sync can leave the complete destination
    /// either visible or absent. The source remains intact in either case.
    #[cfg(target_os = "linux")]
    pub fn compact_copy_to(&mut self, destination: impl AsRef<Path>) -> Result<V3CompactionReport> {
        self.ensure_usable()?;
        let destination = destination.as_ref().to_path_buf();
        let source_mode = self.file.metadata()?.mode() & 0o777;
        let (mut output, mut temporary_guard) = create_compaction_temp(&destination)?;
        temporary_guard.ensure_destination_absent()?;

        let verified = verify_file_state(&mut self.file, VerificationBudget::production())?;
        let selected = verified.selected;
        if verified.physical_len != self.committed_end
            || !verified
                .first
                .is_some_and(|header| headers_match(header, selected))
            || !verified
                .second
                .is_some_and(|header| headers_match(header, selected))
            || selected.generation != self.generation
            || selected.committed_end != self.committed_end
            || selected.root != self.root
            || selected.live_keys != self.live_keys
            || selected.latest_tx != self.latest_tx
        {
            return Err(Error::Corrupt(
                "v3 source changed outside its open handle before compact copy",
            ));
        }
        drop(verified);

        let mut source_cursor = None;
        let mut batch = V3Batch::new();
        #[cfg(test)]
        let mut injected_after_first = false;
        loop {
            let (page, next) = scan_page_with_bounded_retry(self, source_cursor.as_ref())?;
            if page.is_empty() {
                break;
            }
            for (key, value) in page {
                let operation_bytes = OP_HEADER_SIZE + key.len() + value.len();
                let operation_limit = if output.generation == 0 {
                    MAX_V3_INITIAL_OPERATIONS
                } else {
                    MAX_V3_INCREMENTAL_OPERATIONS
                };
                if !batch.is_empty()
                    && (batch.len() >= operation_limit
                        || batch.encoded_size.saturating_add(operation_bytes)
                            > MAX_V3_TRANSACTION_SIZE)
                {
                    output.write_batch(std::mem::take(&mut batch))?;
                    #[cfg(test)]
                    if !injected_after_first
                        && self.compact_fault == Some(CompactFault::AfterFirstBatch)
                    {
                        return Err(io::Error::other(
                            "injected failure after first compact-copy batch",
                        )
                        .into());
                    }
                    #[cfg(test)]
                    {
                        injected_after_first = true;
                    }
                }
                batch.put(&key, &value)?;
            }
            source_cursor = next;
        }
        if !batch.is_empty() {
            output.write_batch(batch)?;
            #[cfg(test)]
            if !injected_after_first && self.compact_fault == Some(CompactFault::AfterFirstBatch) {
                return Err(
                    io::Error::other("injected failure after first compact-copy batch").into(),
                );
            }
        }
        let destination_generation = output.generation();
        let destination_bytes = output.committed_size();
        drop(output);

        let mut checked_copy = ExperimentalV3::open(temporary_guard.secure_file_path())?;
        compare_logical_contents(self, &mut checked_copy)?;

        let final_source_check =
            verify_file_state(&mut self.file, VerificationBudget::production())?;
        if final_source_check.physical_len != self.committed_end
            || !final_source_check
                .first
                .is_some_and(|header| headers_match(header, selected))
            || !final_source_check
                .second
                .is_some_and(|header| headers_match(header, selected))
            || final_source_check.selected != selected
            || self.file.metadata()?.mode() & 0o777 != source_mode
        {
            return Err(Error::Corrupt(
                "v3 source changed while compact copy was being built",
            ));
        }

        #[cfg(test)]
        if self.compact_fault == Some(CompactFault::BeforePublish) {
            return Err(
                io::Error::other("injected failure before compact-copy publication").into(),
            );
        }

        let destination_mode = source_mode & 0o600;
        checked_copy
            .file
            .set_permissions(std::fs::Permissions::from_mode(destination_mode))?;
        checked_copy.file.sync_all()?;
        temporary_guard.verify_staged_file(&checked_copy.file)?;
        #[cfg(test)]
        if self.compact_fault == Some(CompactFault::DestinationAppearsBeforeLink) {
            temporary_guard.link_verified_destination_with_race(&checked_copy.file)?;
        } else {
            temporary_guard.link_verified_destination(&checked_copy.file)?;
        }
        #[cfg(not(test))]
        temporary_guard.link_verified_destination(&checked_copy.file)?;

        #[cfg(test)]
        if self.compact_fault == Some(CompactFault::AfterLink) {
            return Err(io::Error::other(format!(
                "injected failure after compact-copy link; destination may be visible: {}",
                destination.display()
            ))
            .into());
        }
        temporary_guard.sync_parent_after_publish(&destination, &checked_copy.file)?;
        #[cfg(test)]
        if self.compact_fault == Some(CompactFault::AfterDirectorySync) {
            return Err(io::Error::other(format!(
                "injected failure after compact-copy directory sync; destination is complete: {}",
                destination.display()
            ))
            .into());
        }

        temporary_guard.verify_published_destination(&checked_copy.file)?;
        let cleanup_uncertain = !temporary_guard.cleanup_owned_file();
        let reported_temporary_path = temporary_guard.report_path();
        drop(checked_copy);

        Ok(V3CompactionReport {
            source_generation: self.generation,
            destination_generation,
            live_keys: self.live_keys,
            source_bytes: self.committed_end,
            destination_bytes,
            temporary_path: cleanup_uncertain.then_some(reported_temporary_path),
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn compact_copy_to(
        &mut self,
        _destination: impl AsRef<Path>,
    ) -> Result<V3CompactionReport> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "experimental v3 compact-copy is currently supported only on Linux",
        )
        .into())
    }

    pub fn generation(&self) -> u64 {
        self.generation
    }

    pub fn live_key_count(&self) -> u64 {
        self.live_keys
    }

    pub fn committed_size(&self) -> u64 {
        self.committed_end
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Read one value through a bounded page path, then recheck the complete
    /// source transaction checksum and the exact key/operation locator.
    pub fn get(&mut self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        self.ensure_usable()?;
        check_len("v3 key", key.len(), MAX_V3_KEY_SIZE)?;
        let Some(locator) = tree_get(
            &mut self.file,
            self.root,
            key,
            self.committed_end,
            self.generation,
        )?
        else {
            return Ok(None);
        };
        read_located_value(&mut self.file, key, &locator, self.committed_end)
    }

    /// Return a bytewise sorted page and a cursor for the next page. The
    /// traversal skips complete subtrees using their stored maximum-key
    /// fences. Returned values are revalidated against committed transactions.
    pub fn scan_page(
        &mut self,
        after: Option<&V3Cursor>,
        limit: usize,
    ) -> Result<(V3Page, Option<V3Cursor>)> {
        self.ensure_usable()?;
        if limit == 0 || limit > MAX_V3_PAGE_KEYS {
            return Err(length_error("v3 scan page", limit as u64, MAX_V3_PAGE_KEYS));
        }
        let after_key = if let Some(cursor) = after {
            if cursor.generation != self.generation {
                return Err(Error::StaleCursor);
            }
            Some(cursor.last_key.as_slice())
        } else {
            None
        };
        let entries = tree_page(
            &mut self.file,
            self.root,
            after_key,
            limit,
            self.committed_end,
            self.generation,
        )?;
        let mut output = Vec::with_capacity(entries.len());
        let mut returned_bytes = 0usize;
        for entry in entries {
            let value = read_located_value(
                &mut self.file,
                &entry.key,
                &entry.locator,
                self.committed_end,
            )?
            .ok_or(Error::Corrupt("v3 live leaf points to a delete operation"))?;
            returned_bytes = returned_bytes
                .saturating_add(entry.key.len())
                .saturating_add(value.len());
            check_len(
                "v3 scan page bytes",
                returned_bytes,
                MAX_V3_TRANSACTION_SIZE,
            )?;
            output.push((entry.key, value));
        }
        let next = output.last().map(|(key, _)| V3Cursor {
            generation: self.generation,
            last_key: key.clone(),
        });
        Ok((output, next))
    }

    /// Commit one transaction. The initial transaction is bulk-built from an
    /// unsorted batch. Later transactions copy the modified B+tree paths and
    /// have an explicit 256-operation cap to bound write amplification.
    pub fn write_batch(&mut self, batch: V3Batch) -> Result<()> {
        self.write_batch_with_budget(batch, VerificationBudget::production())
    }

    fn write_batch_with_budget(
        &mut self,
        batch: V3Batch,
        budget: VerificationBudget,
    ) -> Result<()> {
        self.ensure_usable()?;
        if batch.is_empty() {
            return Ok(());
        }
        let operation_limit = if self.generation == 0 {
            MAX_V3_INITIAL_OPERATIONS
        } else {
            MAX_V3_INCREMENTAL_OPERATIONS
        };
        if batch.operations.len() > operation_limit {
            return Err(Error::TooManyOperations);
        }
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or(Error::Corrupt("v3 generation overflow"))?;
        if next_generation > MAX_GENERATIONS {
            return Err(length_error(
                "v3 transaction history",
                next_generation,
                MAX_GENERATIONS as usize,
            ));
        }
        let preflight = preflight_final_state(
            &mut self.file,
            PreflightState {
                root: self.root,
                live_keys: self.live_keys,
                verification_memory_estimate: self.verification_memory_estimate,
                committed_end: self.committed_end,
                generation: self.generation,
                budget,
            },
            &batch.operations,
        )?;
        let tx_offset = self.committed_end;
        let (_tx, tx_bytes, op_offsets) =
            encode_tx(&batch.operations, next_generation, self.latest_tx)?;
        let new_end = self
            .committed_end
            .checked_add(tx_bytes.len() as u64)
            .ok_or(Error::Corrupt("v3 file offset overflow"))?;
        self.file.set_len(self.committed_end)?;
        self.file.seek(SeekFrom::Start(tx_offset))?;
        self.file.write_all(&tx_bytes)?;

        let mut append_end = new_end;
        let (new_root, new_count) = if self.generation == 0 {
            let root = bulk_build(
                &mut self.file,
                &batch.operations,
                tx_offset,
                next_generation,
                &op_offsets,
                &mut append_end,
            )?;
            (root.map_or(0, |child| child.offset), preflight.live_keys)
        } else {
            let mut root = self.root;
            for (index, existed_before) in preflight.final_indices {
                let op = &batch.operations[index];
                let key = operation_key(op);
                if !existed_before && matches!(op, Operation::Delete { .. }) {
                    continue;
                }
                let locator = Locator {
                    tx_offset,
                    op_index: index as u32,
                    op_offset: op_offsets[index],
                    generation: next_generation,
                };
                root = mutate_tree(
                    &mut self.file,
                    root,
                    key,
                    matches!(op, Operation::Put { .. }).then_some(locator),
                    append_end,
                    next_generation,
                    &mut append_end,
                )?;
            }
            (root, preflight.live_keys)
        };
        let committed_end = append_end;
        self.file.set_len(committed_end)?;
        self.file.sync_data()?;
        #[cfg(test)]
        if self.fail_after_data_sync {
            self.needs_reopen = true;
            return Err(Error::CommitUncertain(io::Error::other(
                "injected failure after v3 data sync",
            )));
        }

        let encoded = encode_header(
            next_generation,
            committed_end,
            new_root,
            new_count,
            tx_offset,
        );
        let first_slot = (next_generation % 2) * SLOT_SIZE;
        let second_slot = if first_slot == 0 { SLOT_SIZE } else { 0 };
        for (index, slot) in [first_slot, second_slot].into_iter().enumerate() {
            #[cfg(test)]
            let result = if self.fail_header_before == Some(index) {
                Err(io::Error::other(
                    "injected v3 superblock publication failure",
                ))
            } else {
                write_header(&mut self.file, slot, &encoded)
            };
            #[cfg(not(test))]
            let result = {
                let _ = index;
                write_header(&mut self.file, slot, &encoded)
            };
            if let Err(error) = result {
                self.needs_reopen = true;
                return Err(Error::CommitUncertain(error));
            }
        }
        self.generation = next_generation;
        self.committed_end = committed_end;
        self.root = new_root;
        self.live_keys = new_count;
        self.verification_memory_estimate = preflight.verification_memory_estimate;
        self.latest_tx = tx_offset;
        Ok(())
    }

    fn ensure_usable(&self) -> Result<()> {
        if self.needs_reopen {
            Err(Error::DatabaseNeedsReopen)
        } else {
            Ok(())
        }
    }
}

struct VerifiedFileState {
    physical_len: u64,
    first: Option<Header>,
    second: Option<Header>,
    selected: Header,
    replay: ReplayModel,
}

/// Validate exactly the committed prefix and its complete log-to-root proof
/// without truncating tails or repairing headers. This is shared by open and
/// compact-copy so the latter never relies only on an old in-memory handle.
fn verify_file_state(file: &mut File, budget: VerificationBudget) -> Result<VerifiedFileState> {
    let physical_len = file.metadata()?.len();
    if physical_len == 0 {
        return Err(Error::InitializationIncomplete);
    }
    if physical_len < DATA_START {
        return Err(Error::Corrupt("v3 file is shorter than both header pages"));
    }
    let first = decode_header(file, 0)?;
    let second = decode_header(file, SLOT_SIZE)?;
    let selected = match (first, second) {
        (None, None) => return Err(Error::Corrupt("no valid v3 superblock")),
        (Some(header), None) | (None, Some(header)) => header,
        (Some(a), Some(b)) if a.generation > b.generation => a,
        (Some(a), Some(b)) if b.generation > a.generation => b,
        (Some(a), Some(b)) if headers_match(a, b) => a,
        (Some(_), Some(_)) => return Err(Error::Corrupt("conflicting v3 superblocks")),
    };
    if selected.committed_end < DATA_START || selected.committed_end > physical_len {
        return Err(Error::Corrupt("v3 committed end is outside the file"));
    }
    if selected.generation > MAX_GENERATIONS {
        return Err(length_error(
            "v3 transaction history",
            selected.generation,
            MAX_GENERATIONS as usize,
        ));
    }
    let tx_offsets = collect_tx_offsets(file, selected)?;
    let mut replay = ReplayModel::default();
    let mut previous = 0;
    for (index, tx_offset) in tx_offsets.iter().copied().enumerate() {
        let (tx, payload) = read_tx_payload(file, tx_offset, selected.committed_end)?;
        let expected_generation = index as u64 + 1;
        if tx.generation != expected_generation || tx.previous != previous {
            return Err(Error::Corrupt(
                "v3 transaction chain links are inconsistent",
            ));
        }
        replay.apply_frame(tx_offset, tx.generation, tx.op_count, &payload, budget)?;
        previous = tx_offset;
    }
    if previous != selected.latest_tx {
        return Err(Error::Corrupt(
            "v3 transaction chain does not end at the superblock",
        ));
    }
    let tree_count = validate_tree(
        file,
        selected.root,
        selected.generation,
        selected.committed_end,
        0,
    )?;
    if tree_count != selected.live_keys {
        return Err(Error::Corrupt(
            "v3 root key count does not match its superblock",
        ));
    }
    if (selected.generation == 0) != (selected.latest_tx == 0)
        || (selected.live_keys == 0) != (selected.root == 0)
    {
        return Err(Error::Corrupt("v3 root/header fields are inconsistent"));
    }
    if replay.entries.len() as u64 != selected.live_keys {
        return Err(Error::Corrupt(
            "v3 root does not match replayed live-key count",
        ));
    }
    verify_root_matches_replay(
        file,
        selected.root,
        &replay.entries,
        selected.committed_end,
        selected.generation,
    )?;
    Ok(VerifiedFileState {
        physical_len,
        first,
        second,
        selected,
        replay,
    })
}

#[cfg(target_os = "linux")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct FileIdentity {
    device: u64,
    inode: u64,
}

#[cfg(target_os = "linux")]
impl FileIdentity {
    fn of(metadata: &std::fs::Metadata) -> Self {
        Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        }
    }
}

#[cfg(target_os = "linux")]
fn fd_child_path(directory: &File, name: &OsStr) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", directory.as_raw_fd())).join(name)
}

#[cfg(target_os = "linux")]
struct TempPathGuard {
    parent_path: PathBuf,
    parent: File,
    parent_identity: FileIdentity,
    destination_name: std::ffi::OsString,
    stage_name: std::ffi::OsString,
    stage_path: PathBuf,
    stage: File,
    stage_identity: FileIdentity,
    file_name: std::ffi::OsString,
    file_identity: FileIdentity,
    armed: bool,
}

#[cfg(target_os = "linux")]
impl TempPathGuard {
    fn secure_stage_path(&self) -> PathBuf {
        fd_child_path(&self.parent, &self.stage_name)
    }

    fn secure_file_path(&self) -> PathBuf {
        fd_child_path(&self.stage, &self.file_name)
    }

    fn report_path(&self) -> PathBuf {
        self.stage_path.join(&self.file_name)
    }

    fn destination_anchor(&self) -> PathBuf {
        fd_child_path(&self.parent, &self.destination_name)
    }

    fn verify_parent_binding(&self) -> Result<()> {
        let held = self.parent.metadata()?;
        let visible = std::fs::metadata(&self.parent_path)?;
        if !held.is_dir()
            || FileIdentity::of(&held) != self.parent_identity
            || FileIdentity::of(&visible) != self.parent_identity
        {
            return Err(Error::Corrupt(
                "v3 compact-copy destination parent changed during operation",
            ));
        }
        Ok(())
    }

    fn verify_staging_directory(&self) -> Result<()> {
        let held = self.stage.metadata()?;
        let anchored = std::fs::symlink_metadata(self.secure_stage_path())?;
        let visible = std::fs::symlink_metadata(&self.stage_path)?;
        if !held.is_dir()
            || !anchored.is_dir()
            || !visible.is_dir()
            || FileIdentity::of(&held) != self.stage_identity
            || FileIdentity::of(&anchored) != self.stage_identity
            || FileIdentity::of(&visible) != self.stage_identity
            || held.mode() & 0o777 != 0o700
        {
            return Err(Error::Corrupt(
                "v3 compact-copy staging directory identity or mode changed",
            ));
        }
        self.verify_parent_binding()
    }

    fn verify_staged_file(&self, file: &File) -> Result<()> {
        self.verify_staging_directory()?;
        let held = file.metadata()?;
        let anchored = std::fs::symlink_metadata(self.secure_file_path())?;
        if !held.is_file()
            || !anchored.is_file()
            || FileIdentity::of(&held) != self.file_identity
            || FileIdentity::of(&anchored) != self.file_identity
        {
            return Err(Error::Corrupt(
                "v3 compact-copy staged file identity changed",
            ));
        }
        Ok(())
    }

    fn ensure_destination_absent(&self) -> Result<()> {
        self.verify_parent_binding()?;
        match std::fs::symlink_metadata(self.destination_anchor()) {
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "v3 compact-copy destination already exists",
            )
            .into()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error.into()),
        }
    }

    fn link_verified_destination(&self, file: &File) -> Result<()> {
        self.link_verified_destination_inner(file, false)
    }

    #[cfg(test)]
    fn link_verified_destination_with_race(&self, file: &File) -> Result<()> {
        self.link_verified_destination_inner(file, true)
    }

    fn link_verified_destination_inner(&self, file: &File, simulate_race: bool) -> Result<()> {
        #[cfg(not(test))]
        let _ = simulate_race;
        self.verify_staged_file(file)?;
        self.ensure_destination_absent()?;
        #[cfg(test)]
        if simulate_race {
            self.create_test_destination(b"late destination")?;
        }
        std::fs::hard_link(self.secure_file_path(), self.destination_anchor()).map_err(
            |error| {
                if error.kind() == io::ErrorKind::AlreadyExists {
                    error
                } else {
                    io::Error::new(
                        error.kind(),
                        format!("could not publish v3 compact copy: {error}"),
                    )
                }
            },
        )?;
        self.verify_published_destination(file)
    }

    fn verify_published_destination(&self, file: &File) -> Result<()> {
        self.verify_staging_directory()?;
        let anchored = std::fs::symlink_metadata(self.destination_anchor())?;
        let public_path = self.parent_path.join(&self.destination_name);
        let visible = std::fs::symlink_metadata(public_path)?;
        let held = file.metadata()?;
        if !anchored.is_file()
            || !visible.is_file()
            || !held.is_file()
            || FileIdentity::of(&anchored) != self.file_identity
            || FileIdentity::of(&visible) != self.file_identity
            || FileIdentity::of(&held) != self.file_identity
        {
            return Err(Error::Corrupt(
                "v3 compact-copy published path does not identify the verified file",
            ));
        }
        self.verify_parent_binding()
    }

    fn sync_parent_after_publish(&self, destination: &Path, file: &File) -> Result<()> {
        self.verify_published_destination(file)?;
        self.parent.sync_all().map_err(|error| {
            io::Error::new(
                error.kind(),
                format!(
                    "v3 compact-copy destination {} may be visible but its parent sync failed: {error}",
                    destination.display()
                ),
            )
            .into()
        })
    }

    #[cfg(test)]
    fn create_test_destination(&self, bytes: &[u8]) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(self.destination_anchor())?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    fn cleanup_owned_file(&mut self) -> bool {
        if !self.armed {
            return true;
        }
        let result = (|| -> io::Result<()> {
            let staged = std::fs::symlink_metadata(self.secure_file_path())?;
            if !staged.is_file() || FileIdentity::of(&staged) != self.file_identity {
                return Err(io::Error::other("staged file path was replaced"));
            }
            std::fs::remove_file(self.secure_file_path())?;

            let anchored_dir = std::fs::symlink_metadata(self.secure_stage_path())?;
            let visible_dir = std::fs::symlink_metadata(&self.stage_path)?;
            if !anchored_dir.is_dir()
                || !visible_dir.is_dir()
                || FileIdentity::of(&anchored_dir) != self.stage_identity
                || FileIdentity::of(&visible_dir) != self.stage_identity
            {
                return Err(io::Error::other("staging directory path was replaced"));
            }
            std::fs::remove_dir(self.secure_stage_path())?;
            self.parent.sync_all()?;
            Ok(())
        })();
        self.armed = false;
        result.is_ok()
    }
}

#[cfg(target_os = "linux")]
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        let _ = self.cleanup_owned_file();
    }
}

#[cfg(target_os = "linux")]
fn create_compaction_temp(destination: &Path) -> Result<(ExperimentalV3, TempPathGuard)> {
    const MAX_STAGE_ATTEMPTS: usize = 32;
    const TEMP_FILE_NAME: &str = "compact.nx4";
    let parent_path = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
        .to_path_buf();
    let destination_name = destination
        .file_name()
        .ok_or(Error::Corrupt(
            "v3 compact-copy destination has no file name",
        ))?
        .to_os_string();
    let parent = File::open(&parent_path)?;
    let parent_metadata = parent.metadata()?;
    if !parent_metadata.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotADirectory,
            "v3 compact-copy destination parent is not a directory",
        )
        .into());
    }
    // A non-sticky shared writable parent lets other UIDs replace entries.
    // Sticky temp directories and owner-managed parents preserve entry ownership.
    if parent_metadata.mode() & 0o022 != 0 && parent_metadata.mode() & 0o1000 == 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "v3 compact-copy requires an owner-managed or sticky destination parent",
        )
        .into());
    }
    let parent_identity = FileIdentity::of(&parent_metadata);
    if FileIdentity::of(&std::fs::metadata(&parent_path)?) != parent_identity {
        return Err(Error::Corrupt(
            "v3 compact-copy destination parent changed during open",
        ));
    }
    let guard_parent = parent.try_clone()?;
    let mut random = File::open("/dev/urandom")?;
    for _ in 0..MAX_STAGE_ATTEMPTS {
        let mut nonce = [0u8; 16];
        random.read_exact(&mut nonce)?;
        let mut hex = String::with_capacity(nonce.len() * 2);
        for byte in nonce {
            use std::fmt::Write as _;
            let _ = write!(hex, "{byte:02x}");
        }
        let stage_name: std::ffi::OsString =
            format!(".nx4-v3-compact-{}-{hex}", std::process::id()).into();
        let secure_stage_path = fd_child_path(&guard_parent, &stage_name);
        let mut builder = std::fs::DirBuilder::new();
        builder.mode(0o700);
        match builder.create(&secure_stage_path) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        }
        let created_stage = std::fs::symlink_metadata(&secure_stage_path)?;
        if !created_stage.is_dir() {
            return Err(Error::Corrupt(
                "v3 compact-copy staging entry is not a directory",
            ));
        }
        let stage_identity = FileIdentity::of(&created_stage);
        std::fs::set_permissions(&secure_stage_path, std::fs::Permissions::from_mode(0o700))?;
        let stage = File::open(&secure_stage_path)?;
        if FileIdentity::of(&stage.metadata()?) != stage_identity
            || stage.metadata()?.mode() & 0o777 != 0o700
        {
            return Err(Error::Corrupt(
                "v3 compact-copy staging directory changed during creation",
            ));
        }
        let stage_path = parent_path.join(&stage_name);
        let file_name: std::ffi::OsString = TEMP_FILE_NAME.into();
        let secure_file_path = fd_child_path(&stage, &file_name);
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&secure_file_path)?;
        file.set_permissions(std::fs::Permissions::from_mode(0o600))?;
        let file_metadata = file.metadata()?;
        if !file_metadata.is_file() || file_metadata.mode() & 0o777 != 0o600 {
            return Err(Error::Corrupt(
                "v3 compact-copy staged file is not mode 0600",
            ));
        }
        let file_identity = FileIdentity::of(&file_metadata);
        let guard = TempPathGuard {
            parent_path,
            parent: guard_parent,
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
        let output = ExperimentalV3::initialize_created(secure_file_path, file)?;
        return Ok((output, guard));
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("could not create a unique v3 compact-copy staging directory after {MAX_STAGE_ATTEMPTS} attempts"),
    )
    .into())
}

fn scan_page_with_bounded_retry(
    source: &mut ExperimentalV3,
    after: Option<&V3Cursor>,
) -> Result<(V3Page, Option<V3Cursor>)> {
    let mut limit = 64usize;
    loop {
        match source.scan_page(after, limit) {
            Ok(page) => return Ok(page),
            Err(Error::LengthLimit {
                kind: "v3 scan page bytes",
                ..
            }) if limit > 1 => limit = (limit / 2).max(1),
            Err(error) => return Err(error),
        }
    }
}

fn compare_logical_contents(
    source: &mut ExperimentalV3,
    destination: &mut ExperimentalV3,
) -> Result<()> {
    let mut source_cursor = None;
    let mut destination_cursor = None;
    loop {
        let (source_page, next_source) =
            scan_page_with_bounded_retry(source, source_cursor.as_ref())?;
        let (destination_page, next_destination) =
            scan_page_with_bounded_retry(destination, destination_cursor.as_ref())?;
        if source_page.len() != destination_page.len() || source_page != destination_page {
            return Err(Error::Corrupt(
                "v3 compact copy does not match source logical contents",
            ));
        }
        if source_page.is_empty() {
            return Ok(());
        }
        source_cursor = next_source;
        destination_cursor = next_destination;
    }
}

fn check_len(kind: &'static str, actual: usize, max: usize) -> Result<()> {
    if actual > max {
        Err(length_error(kind, actual as u64, max))
    } else {
        Ok(())
    }
}

fn length_error(kind: &'static str, actual: u64, max: usize) -> Error {
    Error::LengthLimit {
        kind,
        actual,
        max: max as u64,
    }
}

fn operation_key(operation: &Operation) -> &[u8] {
    match operation {
        Operation::Put { key, .. } | Operation::Delete { key } => key,
    }
}

fn preflight_final_state(
    file: &mut File,
    state: PreflightState,
    operations: &[Operation],
) -> Result<PreflightPlan> {
    // Sort only to look up each starting key once and to build the final COW
    // plan. Budget transitions below still follow the caller's log order.
    let mut order = Vec::new();
    order
        .try_reserve_exact(operations.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    order.extend(0..operations.len());
    order.sort_unstable_by(|left, right| {
        operation_key(&operations[*left])
            .cmp(operation_key(&operations[*right]))
            .then_with(|| left.cmp(right))
    });

    let mut operation_groups = Vec::new();
    operation_groups
        .try_reserve_exact(operations.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    operation_groups.resize(operations.len(), 0usize);
    let mut group_presence = Vec::new();
    group_presence
        .try_reserve_exact(operations.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    let mut final_indices = Vec::new();
    final_indices
        .try_reserve_exact(order.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    let mut pos = 0;
    while pos < order.len() {
        let key = operation_key(&operations[order[pos]]);
        let present_before = if state.root == 0 {
            false
        } else {
            tree_get(file, state.root, key, state.committed_end, state.generation)?.is_some()
        };
        let group_index = group_presence.len();
        let mut last = order[pos];
        while pos < order.len() && operation_key(&operations[order[pos]]) == key {
            operation_groups[order[pos]] = group_index;
            last = order[pos];
            pos += 1;
        }
        group_presence.push(present_before);
        final_indices.push((last, present_before));
        debug_assert!(pos > 0);
    }

    let mut next_count = usize::try_from(state.live_keys)
        .map_err(|_| Error::Corrupt("v3 verification key count overflow"))?;
    let mut next_memory = state.verification_memory_estimate;
    check_verification_budget(next_count, next_memory, state.budget)?;
    for (index, operation) in operations.iter().enumerate() {
        let group_index = operation_groups[index];
        let present = group_presence[group_index];
        let will_be_present = matches!(operation, Operation::Put { .. });
        apply_budget_transition(
            &mut next_count,
            &mut next_memory,
            operation_key(operation),
            present,
            will_be_present,
            state.budget,
        )?;
        group_presence[group_index] = will_be_present;
    }
    Ok(PreflightPlan {
        final_indices,
        live_keys: u64::try_from(next_count)
            .map_err(|_| Error::Corrupt("v3 verification key count overflow"))?,
        verification_memory_estimate: next_memory,
    })
}

fn encode_header(
    generation: u64,
    committed_end: u64,
    root: u64,
    live_keys: u64,
    latest_tx: u64,
) -> [u8; PAGE_SIZE] {
    let mut bytes = [0u8; PAGE_SIZE];
    bytes[0..8].copy_from_slice(MAGIC);
    bytes[8..12].copy_from_slice(&VERSION.to_le_bytes());
    bytes[12..16].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&generation.to_le_bytes());
    bytes[24..32].copy_from_slice(&committed_end.to_le_bytes());
    bytes[32..40].copy_from_slice(&root.to_le_bytes());
    bytes[40..48].copy_from_slice(&live_keys.to_le_bytes());
    bytes[48..56].copy_from_slice(&latest_tx.to_le_bytes());
    let checksum = crc32(&bytes);
    bytes[HEADER_CRC..HEADER_CRC + 4].copy_from_slice(&checksum.to_le_bytes());
    bytes
}

fn write_header(file: &mut File, slot: u64, page: &[u8; PAGE_SIZE]) -> io::Result<()> {
    file.seek(SeekFrom::Start(slot))?;
    file.write_all(page)?;
    file.sync_all()
}

fn decode_header(file: &mut File, slot: u64) -> Result<Option<Header>> {
    let mut bytes = [0u8; PAGE_SIZE];
    file.seek(SeekFrom::Start(slot))?;
    file.read_exact(&mut bytes)?;
    if &bytes[0..8] != MAGIC {
        if &bytes[0..8] == b"NX4DB\0\r\n" || &bytes[0..8] == b"NX4DB001" {
            return Err(Error::IncompatibleFormat(2));
        }
        return Ok(None);
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != VERSION {
        return Err(Error::IncompatibleFormat(version));
    }
    let page_size = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
    if page_size != PAGE_SIZE as u32 {
        return Err(Error::IncompatibleLayout { version, page_size });
    }
    let stored = u32::from_le_bytes(bytes[HEADER_CRC..HEADER_CRC + 4].try_into().unwrap());
    bytes[HEADER_CRC..HEADER_CRC + 4].fill(0);
    if crc32(&bytes) != stored {
        return Ok(None);
    }
    if bytes[60..PAGE_SIZE].iter().any(|byte| *byte != 0) {
        return Err(Error::Corrupt("unsupported v3 superblock flags"));
    }
    Ok(Some(Header {
        generation: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        committed_end: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        root: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
        live_keys: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        latest_tx: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
        slot,
    }))
}

fn headers_match(a: Header, b: Header) -> bool {
    a.generation == b.generation
        && a.committed_end == b.committed_end
        && a.root == b.root
        && a.live_keys == b.live_keys
        && a.latest_tx == b.latest_tx
}

fn encode_tx(
    operations: &[Operation],
    generation: u64,
    previous: u64,
) -> Result<(TxMeta, Vec<u8>, Vec<u32>)> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve(TX_HEADER_SIZE)
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    bytes.resize(TX_HEADER_SIZE, 0);
    let mut op_offsets = Vec::new();
    op_offsets
        .try_reserve_exact(operations.len())
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    for (index, operation) in operations.iter().enumerate() {
        let key = operation_key(operation);
        check_len("v3 key", key.len(), MAX_V3_KEY_SIZE)?;
        let op_offset = u32::try_from(bytes.len() - TX_HEADER_SIZE)
            .map_err(|_| Error::Corrupt("v3 operation offset overflow"))?;
        op_offsets.push(op_offset);
        let start = bytes.len();
        bytes.push(match operation {
            Operation::Put { .. } => 1,
            Operation::Delete { .. } => 2,
        });
        bytes.extend_from_slice(&(key.len() as u16).to_le_bytes());
        let value = match operation {
            Operation::Put { value, .. } => value.as_slice(),
            Operation::Delete { .. } => &[],
        };
        bytes.extend_from_slice(&(value.len() as u32).to_le_bytes());
        bytes.extend_from_slice(&(index as u32).to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(key);
        bytes.extend_from_slice(value);
        let op_checksum = checksum_v3_operation(&bytes[start..]);
        bytes[start + 11..start + 15].copy_from_slice(&op_checksum.to_le_bytes());
        if bytes.len() > MAX_V3_TRANSACTION_SIZE + TX_HEADER_SIZE {
            return Err(length_error(
                "v3 transaction",
                bytes.len() as u64,
                MAX_V3_TRANSACTION_SIZE + TX_HEADER_SIZE,
            ));
        }
    }
    let payload_len = bytes.len() - TX_HEADER_SIZE;
    bytes[0..4].copy_from_slice(TX_MAGIC);
    bytes[4..6].copy_from_slice(&VERSION.to_le_bytes()[0..2]);
    bytes[8..16].copy_from_slice(&generation.to_le_bytes());
    bytes[16..24].copy_from_slice(&previous.to_le_bytes());
    bytes[24..28].copy_from_slice(&(operations.len() as u32).to_le_bytes());
    bytes[28..32].copy_from_slice(&(payload_len as u32).to_le_bytes());
    let header_checksum = checksum_v3_tx_header(&bytes[..TX_HEADER_SIZE]);
    bytes[36..40].copy_from_slice(&header_checksum.to_le_bytes());
    let checksum = crc32(&bytes);
    bytes[32..36].copy_from_slice(&checksum.to_le_bytes());
    let meta = TxMeta {
        generation,
        previous,
        payload_len,
        op_count: operations.len() as u32,
    };
    Ok((meta, bytes, op_offsets))
}

fn checksum_v3_tx_header(header: &[u8]) -> u32 {
    let mut bytes = [0u8; TX_HEADER_SIZE];
    bytes.copy_from_slice(header);
    bytes[32..40].fill(0);
    crc32(&bytes)
}

fn checksum_v3_operation(operation: &[u8]) -> u32 {
    let mut header = [0u8; OP_HEADER_SIZE];
    header.copy_from_slice(&operation[..OP_HEADER_SIZE]);
    header[11..15].fill(0);
    let mut checksum = !0;
    checksum = crc32_update(checksum, &header);
    checksum = crc32_update(checksum, &operation[OP_HEADER_SIZE..]);
    !checksum
}

fn read_tx_payload(file: &mut File, offset: u64, committed_end: u64) -> Result<(TxMeta, Vec<u8>)> {
    let meta = read_tx_header(file, offset, committed_end)?;
    let total = TX_HEADER_SIZE
        .checked_add(meta.payload_len)
        .ok_or(Error::Corrupt("v3 transaction length overflow"))?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(total)
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    let mut header = [0u8; TX_HEADER_SIZE];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut header)?;
    bytes.extend_from_slice(&header);
    bytes.resize(total, 0);
    file.seek(SeekFrom::Start(offset + TX_HEADER_SIZE as u64))?;
    file.read_exact(&mut bytes[TX_HEADER_SIZE..])?;
    let stored = u32::from_le_bytes(bytes[32..36].try_into().unwrap());
    bytes[32..36].fill(0);
    if crc32(&bytes) != stored {
        return Err(Error::Corrupt("v3 transaction checksum mismatch"));
    }
    validate_ops_payload(&bytes[TX_HEADER_SIZE..], meta.op_count)?;
    bytes.drain(..TX_HEADER_SIZE);
    Ok((meta, bytes))
}

fn read_tx_header(file: &mut File, offset: u64, committed_end: u64) -> Result<TxMeta> {
    let header_end = offset
        .checked_add(TX_HEADER_SIZE as u64)
        .ok_or(Error::Corrupt("v3 transaction offset overflow"))?;
    if offset < DATA_START || header_end > committed_end {
        return Err(Error::Corrupt(
            "v3 transaction offset is outside committed data",
        ));
    }
    let mut header = [0u8; TX_HEADER_SIZE];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut header)?;
    if &header[0..4] != TX_MAGIC || u16::from_le_bytes(header[4..6].try_into().unwrap()) != 3 {
        return Err(Error::Corrupt("invalid v3 transaction header"));
    }
    if header[6..8] != [0, 0] {
        return Err(Error::Corrupt("unsupported v3 transaction flags"));
    }
    let header_stored = u32::from_le_bytes(header[36..40].try_into().unwrap());
    if checksum_v3_tx_header(&header) != header_stored {
        return Err(Error::Corrupt("v3 transaction header checksum mismatch"));
    }
    let generation = u64::from_le_bytes(header[8..16].try_into().unwrap());
    let previous = u64::from_le_bytes(header[16..24].try_into().unwrap());
    let op_count = u32::from_le_bytes(header[24..28].try_into().unwrap());
    let payload_len = u32::from_le_bytes(header[28..32].try_into().unwrap()) as usize;
    let operation_limit = if generation == 1 {
        MAX_V3_INITIAL_OPERATIONS
    } else {
        MAX_V3_INCREMENTAL_OPERATIONS
    };
    if payload_len > MAX_V3_TRANSACTION_SIZE
        || generation == 0
        || op_count == 0
        || op_count as usize > operation_limit
    {
        return Err(Error::Corrupt(
            "v3 transaction length or operation count is invalid",
        ));
    }
    let end = offset
        .checked_add(TX_HEADER_SIZE as u64)
        .and_then(|value| value.checked_add(payload_len as u64))
        .ok_or(Error::Corrupt("v3 transaction end overflow"))?;
    if end > committed_end {
        return Err(Error::Corrupt("v3 committed transaction is truncated"));
    }
    Ok(TxMeta {
        generation,
        previous,
        payload_len,
        op_count,
    })
}

fn validate_ops_payload(payload: &[u8], op_count: u32) -> Result<()> {
    let mut cursor = 0usize;
    for expected_index in 0..op_count {
        if payload.len().saturating_sub(cursor) < OP_HEADER_SIZE {
            return Err(Error::Corrupt("truncated v3 operation header"));
        }
        let kind = payload[cursor];
        let key_len =
            u16::from_le_bytes(payload[cursor + 1..cursor + 3].try_into().unwrap()) as usize;
        let value_len =
            u32::from_le_bytes(payload[cursor + 3..cursor + 7].try_into().unwrap()) as usize;
        let op_index = u32::from_le_bytes(payload[cursor + 7..cursor + 11].try_into().unwrap());
        let stored = u32::from_le_bytes(payload[cursor + 11..cursor + 15].try_into().unwrap());
        if op_index != expected_index {
            return Err(Error::Corrupt("v3 operation indexes are not sequential"));
        }
        if key_len > MAX_V3_KEY_SIZE || value_len > MAX_V3_VALUE_SIZE {
            return Err(Error::Corrupt(
                "v3 operation length exceeds the format limit",
            ));
        }
        if kind == 2 && value_len != 0 || !matches!(kind, 1 | 2) {
            return Err(Error::Corrupt("invalid v3 operation kind or delete length"));
        }
        let total = OP_HEADER_SIZE
            .checked_add(key_len)
            .and_then(|length| length.checked_add(value_len))
            .ok_or(Error::Corrupt("v3 operation length overflow"))?;
        let operation_end = cursor
            .checked_add(total)
            .ok_or(Error::Corrupt("v3 operation cursor overflow"))?;
        if operation_end > payload.len() {
            return Err(Error::Corrupt("truncated v3 operation payload"));
        }
        if checksum_v3_operation(&payload[cursor..operation_end]) != stored {
            return Err(Error::Corrupt("v3 operation checksum mismatch"));
        }
        cursor = operation_end;
    }
    if cursor != payload.len() {
        return Err(Error::Corrupt("v3 transaction has trailing payload bytes"));
    }
    Ok(())
}

fn collect_tx_offsets(file: &mut File, header: Header) -> Result<Vec<u64>> {
    let mut offset = header.latest_tx;
    let mut expected_generation = header.generation;
    let mut offsets = Vec::new();
    offsets
        .try_reserve_exact(expected_generation as usize)
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    while expected_generation > 0 {
        if offset == 0 {
            return Err(Error::Corrupt("v3 transaction chain ended early"));
        }
        let tx = read_tx_header(file, offset, header.committed_end)?;
        if tx.generation != expected_generation {
            return Err(Error::Corrupt("v3 transaction chain generation mismatch"));
        }
        if tx.previous != 0 && tx.previous >= offset {
            return Err(Error::Corrupt("v3 transaction chain is not append ordered"));
        }
        offsets.push(offset);
        offset = tx.previous;
        expected_generation -= 1;
    }
    if offset != 0 {
        return Err(Error::Corrupt(
            "v3 transaction chain has an unexpected predecessor",
        ));
    }
    offsets.reverse();
    Ok(offsets)
}

fn encode_node(node: &Node, generation: u64) -> Result<[u8; PAGE_SIZE]> {
    let mut page = [0u8; PAGE_SIZE];
    page[0..4].copy_from_slice(PAGE_MAGIC);
    page[4..6].copy_from_slice(&3u16.to_le_bytes());
    page[8..16].copy_from_slice(&generation.to_le_bytes());
    let count = match node {
        Node::Leaf(entries) => {
            page[6] = 1;
            page[16..18].copy_from_slice(&(entries.len() as u16).to_le_bytes());
            let mut cursor = PAGE_HEADER_SIZE;
            for entry in entries {
                if entry.key.len() > MAX_V3_KEY_SIZE {
                    return Err(length_error(
                        "v3 key",
                        entry.key.len() as u64,
                        MAX_V3_KEY_SIZE,
                    ));
                }
                page[cursor..cursor + 2].copy_from_slice(&(entry.key.len() as u16).to_le_bytes());
                cursor += 2;
                page[cursor..cursor + entry.key.len()].copy_from_slice(&entry.key);
                cursor += entry.key.len();
                page[cursor..cursor + 8].copy_from_slice(&entry.locator.tx_offset.to_le_bytes());
                cursor += 8;
                page[cursor..cursor + 4].copy_from_slice(&entry.locator.op_index.to_le_bytes());
                cursor += 4;
                page[cursor..cursor + 4].copy_from_slice(&entry.locator.op_offset.to_le_bytes());
                cursor += 4;
                page[cursor..cursor + 8].copy_from_slice(&entry.locator.generation.to_le_bytes());
                cursor += 8;
            }
            cursor
        }
        Node::Internal(children) => {
            page[6] = 2;
            page[16..18].copy_from_slice(&(children.len() as u16).to_le_bytes());
            let mut cursor = PAGE_HEADER_SIZE;
            for child in children {
                page[cursor..cursor + 2]
                    .copy_from_slice(&(child.max_key.len() as u16).to_le_bytes());
                cursor += 2;
                page[cursor..cursor + child.max_key.len()].copy_from_slice(&child.max_key);
                cursor += child.max_key.len();
                page[cursor..cursor + 8].copy_from_slice(&child.offset.to_le_bytes());
                cursor += 8;
            }
            cursor
        }
    };
    if count > PAGE_SIZE {
        return Err(Error::Corrupt("v3 tree node does not fit in one page"));
    }
    page[18..20].copy_from_slice(&(count as u16).to_le_bytes());
    let checksum = crc32(&page);
    page[PAGE_CRC..PAGE_CRC + 4].copy_from_slice(&checksum.to_le_bytes());
    Ok(page)
}

fn decode_node(
    file: &mut File,
    offset: u64,
    committed_end: u64,
    max_generation: u64,
) -> Result<(Node, u64)> {
    let page_end = offset
        .checked_add(PAGE_SIZE as u64)
        .ok_or(Error::Corrupt("v3 page offset overflow"))?;
    if offset < DATA_START || !offset.is_multiple_of(PAGE_SIZE as u64) || page_end > committed_end {
        return Err(Error::Corrupt(
            "v3 page offset is unaligned or outside committed data",
        ));
    }
    let mut page = [0u8; PAGE_SIZE];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut page)?;
    if &page[0..4] != PAGE_MAGIC || u16::from_le_bytes(page[4..6].try_into().unwrap()) != 3 {
        return Err(Error::Corrupt("invalid v3 tree page header"));
    }
    if page[7] != 0 || page[24..PAGE_HEADER_SIZE].iter().any(|byte| *byte != 0) {
        return Err(Error::Corrupt("unsupported v3 tree page flags"));
    }
    let generation = u64::from_le_bytes(page[8..16].try_into().unwrap());
    if generation == 0 || generation > max_generation {
        return Err(Error::Corrupt(
            "v3 page generation is outside committed history",
        ));
    }
    let used = u16::from_le_bytes(page[18..20].try_into().unwrap()) as usize;
    if !(PAGE_HEADER_SIZE..=PAGE_SIZE).contains(&used) || page[used..].iter().any(|byte| *byte != 0)
    {
        return Err(Error::Corrupt("invalid v3 page used length or padding"));
    }
    let stored = u32::from_le_bytes(page[PAGE_CRC..PAGE_CRC + 4].try_into().unwrap());
    page[PAGE_CRC..PAGE_CRC + 4].fill(0);
    if crc32(&page) != stored {
        return Err(Error::Corrupt("v3 page checksum mismatch"));
    }
    let count = u16::from_le_bytes(page[16..18].try_into().unwrap()) as usize;
    // The same bounded page can hold substantially more compact internal
    // fences than leaf entries; parsing still fails on any missing bytes.
    if count > PAGE_SIZE / 10 {
        return Err(Error::Corrupt("v3 page entry count exceeds its capacity"));
    }
    let mut cursor = PAGE_HEADER_SIZE;
    match page[6] {
        1 => {
            let mut entries = Vec::with_capacity(count);
            for _ in 0..count {
                if used.saturating_sub(cursor) < 2 {
                    return Err(Error::Corrupt("truncated v3 leaf entry"));
                }
                let key_len =
                    u16::from_le_bytes(page[cursor..cursor + 2].try_into().unwrap()) as usize;
                cursor += 2;
                if key_len > MAX_V3_KEY_SIZE
                    || used.saturating_sub(cursor) < key_len + LEAF_ENTRY_OVERHEAD - 2
                {
                    return Err(Error::Corrupt("invalid v3 leaf key length"));
                }
                let key = page[cursor..cursor + key_len].to_vec();
                cursor += key_len;
                let tx_offset = u64::from_le_bytes(page[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                let op_index = u32::from_le_bytes(page[cursor..cursor + 4].try_into().unwrap());
                cursor += 4;
                let op_offset = u32::from_le_bytes(page[cursor..cursor + 4].try_into().unwrap());
                cursor += 4;
                let entry_generation =
                    u64::from_le_bytes(page[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                if entries
                    .last()
                    .is_some_and(|previous: &LeafEntry| previous.key >= key)
                {
                    return Err(Error::Corrupt("v3 leaf keys are not strictly ordered"));
                }
                entries.push(LeafEntry {
                    key,
                    locator: Locator {
                        tx_offset,
                        op_index,
                        op_offset,
                        generation: entry_generation,
                    },
                });
            }
            if cursor != used {
                return Err(Error::Corrupt("v3 leaf has trailing entry bytes"));
            }
            Ok((Node::Leaf(entries), generation))
        }
        2 => {
            if count == 0 {
                return Err(Error::Corrupt("v3 internal page has no children"));
            }
            let mut children = Vec::with_capacity(count);
            let mut previous_max: Option<Vec<u8>> = None;
            for _ in 0..count {
                if used.saturating_sub(cursor) < 2 {
                    return Err(Error::Corrupt("truncated v3 internal fence"));
                }
                let length =
                    u16::from_le_bytes(page[cursor..cursor + 2].try_into().unwrap()) as usize;
                cursor += 2;
                if length == 0
                    || length > MAX_V3_KEY_SIZE
                    || used.saturating_sub(cursor) < length + 8
                {
                    return Err(Error::Corrupt("invalid v3 internal fence length"));
                }
                let max_key = page[cursor..cursor + length].to_vec();
                cursor += length;
                if previous_max
                    .as_ref()
                    .is_some_and(|previous| previous >= &max_key)
                {
                    return Err(Error::Corrupt(
                        "v3 internal fences are not strictly ordered",
                    ));
                }
                if used.saturating_sub(cursor) < 8 {
                    return Err(Error::Corrupt("truncated v3 child offset"));
                }
                let child_offset = u64::from_le_bytes(page[cursor..cursor + 8].try_into().unwrap());
                cursor += 8;
                previous_max = Some(max_key.clone());
                children.push(Child {
                    max_key,
                    offset: child_offset,
                });
            }
            if cursor != used {
                return Err(Error::Corrupt("v3 internal page has trailing bytes"));
            }
            Ok((Node::Internal(children), generation))
        }
        _ => Err(Error::Corrupt("unknown v3 page kind")),
    }
}

fn write_node(
    file: &mut File,
    node: &Node,
    generation: u64,
    append_end: &mut u64,
) -> Result<Child> {
    let page = encode_node(node, generation)?;
    let offset = align_page(*append_end);
    if offset > *append_end {
        file.seek(SeekFrom::Start(*append_end))?;
        let padding = vec![0u8; (offset - *append_end) as usize];
        file.write_all(&padding)?;
    }
    file.seek(SeekFrom::Start(offset))?;
    file.write_all(&page)?;
    *append_end = offset + PAGE_SIZE as u64;
    let max_key = match node {
        Node::Leaf(entries) => entries.last().map(|entry| entry.key.clone()),
        Node::Internal(children) => children.last().map(|child| child.max_key.clone()),
    }
    .ok_or(Error::Corrupt("cannot write an empty v3 page"))?;
    Ok(Child { max_key, offset })
}

fn align_page(offset: u64) -> u64 {
    offset.saturating_add(PAGE_SIZE as u64 - 1) & !(PAGE_SIZE as u64 - 1)
}

fn validate_tree(
    file: &mut File,
    offset: u64,
    max_generation: u64,
    committed_end: u64,
    depth: usize,
) -> Result<u64> {
    if offset == 0 {
        return Ok(0);
    }
    if depth > 32 {
        return Err(Error::Corrupt("v3 tree exceeds the maximum depth"));
    }
    let (node, _) = decode_node(file, offset, committed_end, max_generation)?;
    match node {
        Node::Leaf(entries) => {
            for entry in &entries {
                if entry.locator.generation == 0
                    || entry.locator.generation > max_generation
                    || entry.locator.tx_offset < DATA_START
                    || entry.locator.tx_offset >= committed_end
                {
                    return Err(Error::Corrupt(
                        "v3 leaf locator is outside committed history",
                    ));
                }
            }
            Ok(entries.len() as u64)
        }
        Node::Internal(children) => {
            let mut total = 0u64;
            let mut previous_max: Option<Vec<u8>> = None;
            for child in children {
                let (child_node, _) =
                    decode_node(file, child.offset, committed_end, max_generation)?;
                let (child_min, child_max, child_count) = validate_node_contents(
                    file,
                    child.offset,
                    child_node,
                    max_generation,
                    committed_end,
                    depth + 1,
                )?;
                if child_count == 0 || child_max != child.max_key {
                    return Err(Error::Corrupt(
                        "v3 internal fence does not match child maximum",
                    ));
                }
                if previous_max
                    .as_ref()
                    .is_some_and(|previous| previous >= &child_min)
                {
                    return Err(Error::Corrupt(
                        "v3 child key ranges overlap or are unordered",
                    ));
                }
                previous_max = Some(child_max);
                total = total
                    .checked_add(child_count)
                    .ok_or(Error::Corrupt("v3 key count overflow"))?;
            }
            Ok(total)
        }
    }
}

fn validate_node_contents(
    file: &mut File,
    offset: u64,
    node: Node,
    max_generation: u64,
    committed_end: u64,
    depth: usize,
) -> Result<(Vec<u8>, Vec<u8>, u64)> {
    if depth > 32 {
        return Err(Error::Corrupt("v3 tree exceeds the maximum depth"));
    }
    match node {
        Node::Leaf(entries) => {
            if entries.is_empty() {
                return Err(Error::Corrupt("v3 tree contains an empty leaf"));
            }
            for entry in &entries {
                if entry.locator.generation == 0
                    || entry.locator.generation > max_generation
                    || entry.locator.tx_offset < DATA_START
                    || entry.locator.tx_offset >= committed_end
                {
                    return Err(Error::Corrupt(
                        "v3 leaf locator is outside committed history",
                    ));
                }
            }
            Ok((
                entries[0].key.clone(),
                entries.last().unwrap().key.clone(),
                entries.len() as u64,
            ))
        }
        Node::Internal(children) => {
            let mut total = 0u64;
            let mut first = None;
            let mut previous_max: Option<Vec<u8>> = None;
            for child in children {
                let (child_node, _) =
                    decode_node(file, child.offset, committed_end, max_generation)?;
                let (child_min, child_max, child_count) = validate_node_contents(
                    file,
                    child.offset,
                    child_node,
                    max_generation,
                    committed_end,
                    depth + 1,
                )?;
                if child_count == 0 || child_max != child.max_key {
                    return Err(Error::Corrupt(
                        "v3 internal fence does not match child maximum",
                    ));
                }
                if previous_max
                    .as_ref()
                    .is_some_and(|previous| previous >= &child_min)
                {
                    return Err(Error::Corrupt(
                        "v3 child key ranges overlap or are unordered",
                    ));
                }
                if first.is_none() {
                    first = Some(child_min);
                }
                previous_max = Some(child_max);
                total += child_count;
            }
            let min = first.ok_or(Error::Corrupt("v3 tree contains an empty internal page"))?;
            let max = previous_max.unwrap();
            let _ = offset;
            Ok((min, max, total))
        }
    }
}

fn tree_get(
    file: &mut File,
    mut offset: u64,
    key: &[u8],
    end: u64,
    generation: u64,
) -> Result<Option<Locator>> {
    let mut depth = 0;
    while offset != 0 {
        if depth > 32 {
            return Err(Error::Corrupt("v3 tree exceeds the maximum depth"));
        }
        let (node, _) = decode_node(file, offset, end, generation)?;
        match node {
            Node::Leaf(entries) => {
                return Ok(entries
                    .binary_search_by(|entry| entry.key.as_slice().cmp(key))
                    .ok()
                    .map(|index| entries[index].locator.clone()));
            }
            Node::Internal(children) => {
                let index = children
                    .iter()
                    .position(|child| key <= child.max_key.as_slice())
                    .unwrap_or(children.len() - 1);
                offset = children[index].offset;
            }
        }
        depth += 1;
    }
    Ok(None)
}

fn tree_page(
    file: &mut File,
    offset: u64,
    after: Option<&[u8]>,
    limit: usize,
    end: u64,
    generation: u64,
) -> Result<Vec<LeafEntry>> {
    #[allow(clippy::too_many_arguments)]
    fn visit(
        file: &mut File,
        offset: u64,
        after: Option<&[u8]>,
        limit: usize,
        end: u64,
        generation: u64,
        depth: usize,
        output: &mut Vec<LeafEntry>,
    ) -> Result<()> {
        if output.len() >= limit || offset == 0 {
            return Ok(());
        }
        if depth > 32 {
            return Err(Error::Corrupt("v3 tree exceeds the maximum depth"));
        }
        let (node, _) = decode_node(file, offset, end, generation)?;
        match node {
            Node::Leaf(entries) => {
                for entry in entries {
                    if after.is_none_or(|cursor| entry.key.as_slice() > cursor) {
                        output.push(entry);
                        if output.len() == limit {
                            break;
                        }
                    }
                }
            }
            Node::Internal(children) => {
                for child in children {
                    if after.is_some_and(|cursor| child.max_key.as_slice() <= cursor) {
                        continue;
                    }
                    visit(
                        file,
                        child.offset,
                        after,
                        limit,
                        end,
                        generation,
                        depth + 1,
                        output,
                    )?;
                    if output.len() == limit {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
    let mut output = Vec::with_capacity(limit);
    visit(file, offset, after, limit, end, generation, 0, &mut output)?;
    Ok(output)
}

fn verify_root_matches_replay(
    file: &mut File,
    root: u64,
    expected: &std::collections::BTreeMap<Vec<u8>, Locator>,
    end: u64,
    generation: u64,
) -> Result<()> {
    let mut expected_entries = expected.iter();
    let mut after: Option<Vec<u8>> = None;
    loop {
        let page = tree_page(
            file,
            root,
            after.as_deref(),
            MAX_V3_PAGE_KEYS,
            end,
            generation,
        )?;
        if page.is_empty() {
            break;
        }
        for actual in page {
            let Some((expected_key, expected_locator)) = expected_entries.next() else {
                return Err(Error::Corrupt(
                    "v3 root has a key absent from replayed transactions",
                ));
            };
            if expected_key.as_slice() != actual.key || expected_locator != &actual.locator {
                return Err(Error::Corrupt(
                    "v3 root does not match replayed committed operations",
                ));
            }
            after = Some(actual.key);
        }
    }
    if expected_entries.next().is_some() {
        return Err(Error::Corrupt(
            "v3 root omits a key from replayed committed transactions",
        ));
    }
    Ok(())
}

fn read_located_value(
    file: &mut File,
    key: &[u8],
    locator: &Locator,
    end: u64,
) -> Result<Option<Vec<u8>>> {
    let tx = read_tx_header(file, locator.tx_offset, end)?;
    if tx.generation != locator.generation || locator.op_index >= tx.op_count {
        return Err(Error::Corrupt(
            "v3 locator generation or operation index is invalid",
        ));
    }
    let op_offset = locator.op_offset as usize;
    let op_end = op_offset
        .checked_add(OP_HEADER_SIZE)
        .ok_or(Error::Corrupt("v3 operation offset overflow"))?;
    if op_end > tx.payload_len {
        return Err(Error::Corrupt(
            "v3 operation offset is outside its transaction",
        ));
    }
    let absolute = locator
        .tx_offset
        .checked_add(TX_HEADER_SIZE as u64)
        .and_then(|offset| offset.checked_add(op_offset as u64))
        .ok_or(Error::Corrupt("v3 operation offset overflow"))?;
    let mut header = [0u8; OP_HEADER_SIZE];
    file.seek(SeekFrom::Start(absolute))?;
    file.read_exact(&mut header)?;
    let kind = header[0];
    let key_len = u16::from_le_bytes(header[1..3].try_into().unwrap()) as usize;
    let value_len = u32::from_le_bytes(header[3..7].try_into().unwrap()) as usize;
    let op_index = u32::from_le_bytes(header[7..11].try_into().unwrap());
    let stored = u32::from_le_bytes(header[11..15].try_into().unwrap());
    if op_index != locator.op_index || key_len > MAX_V3_KEY_SIZE || value_len > MAX_V3_VALUE_SIZE {
        return Err(Error::Corrupt(
            "v3 leaf locator does not match its operation header",
        ));
    }
    let data_len = key_len
        .checked_add(value_len)
        .ok_or(Error::Corrupt("v3 operation length overflow"))?;
    let payload_end = op_end
        .checked_add(data_len)
        .ok_or(Error::Corrupt("v3 operation end overflow"))?;
    if payload_end > tx.payload_len || kind == 2 && value_len != 0 || !matches!(kind, 1 | 2) {
        return Err(Error::Corrupt("v3 operation lengths or kind are invalid"));
    }
    let mut data = Vec::new();
    data.try_reserve_exact(data_len)
        .map_err(|_| Error::KeyIndexAllocationFailed)?;
    data.resize(data_len, 0);
    file.read_exact(&mut data)?;
    let mut checksum_header = header;
    checksum_header[11..15].fill(0);
    let mut checksum = !0;
    checksum = crc32_update(checksum, &checksum_header);
    checksum = crc32_update(checksum, &data);
    if !checksum != stored {
        return Err(Error::Corrupt("v3 operation checksum mismatch"));
    }
    if &data[..key_len] != key {
        return Err(Error::Corrupt(
            "v3 leaf locator key does not match its transaction",
        ));
    }
    if kind == 1 {
        Ok(Some(data[key_len..].to_vec()))
    } else {
        Ok(None)
    }
}

fn bulk_build(
    file: &mut File,
    operations: &[Operation],
    tx_offset: u64,
    generation: u64,
    op_offsets: &[u32],
    append_end: &mut u64,
) -> Result<Option<Child>> {
    let mut order: Vec<usize> = (0..operations.len()).collect();
    order.sort_unstable_by(|left, right| {
        operation_key(&operations[*left])
            .cmp(operation_key(&operations[*right]))
            .then_with(|| left.cmp(right))
    });
    let mut leaves = Vec::new();
    let mut current = Vec::new();
    let mut current_bytes = PAGE_HEADER_SIZE;
    let mut pos = 0;
    while pos < order.len() {
        let key = operation_key(&operations[order[pos]]);
        let mut last = order[pos];
        pos += 1;
        while pos < order.len() && operation_key(&operations[order[pos]]) == key {
            last = order[pos];
            pos += 1;
        }
        let Operation::Put { .. } = &operations[last] else {
            continue;
        };
        let entry = LeafEntry {
            key: key.to_vec(),
            locator: Locator {
                tx_offset,
                op_index: last as u32,
                op_offset: op_offsets[last],
                generation,
            },
        };
        let entry_bytes = entry.key.len() + LEAF_ENTRY_OVERHEAD;
        if current_bytes + entry_bytes > PAGE_SIZE && !current.is_empty() {
            leaves.push(write_node(
                file,
                &Node::Leaf(std::mem::take(&mut current)),
                generation,
                append_end,
            )?);
            current_bytes = PAGE_HEADER_SIZE;
        }
        current_bytes += entry_bytes;
        current.push(entry);
    }
    if !current.is_empty() {
        leaves.push(write_node(
            file,
            &Node::Leaf(current),
            generation,
            append_end,
        )?);
    }
    if leaves.is_empty() {
        return Ok(None);
    }
    let mut level = leaves;
    while level.len() > 1 {
        level = pack_internal(file, level, generation, append_end)?;
    }
    Ok(level.pop())
}

fn mutate_tree(
    file: &mut File,
    root: u64,
    key: &[u8],
    locator: Option<Locator>,
    read_end: u64,
    generation: u64,
    append_end: &mut u64,
) -> Result<u64> {
    if root == 0 {
        let Some(locator) = locator else { return Ok(0) };
        let leaf = Node::Leaf(vec![LeafEntry {
            key: key.to_vec(),
            locator,
        }]);
        return Ok(write_node(file, &leaf, generation, append_end)?.offset);
    }
    let replacements = mutate_node(
        file, root, key, locator, read_end, generation, append_end, 0,
    )?;
    if replacements.is_empty() {
        return Ok(0);
    }
    let mut level = replacements;
    while level.len() > 1 {
        level = pack_internal(file, level, generation, append_end)?;
    }
    Ok(level[0].offset)
}

#[allow(clippy::too_many_arguments)]
fn mutate_node(
    file: &mut File,
    offset: u64,
    key: &[u8],
    locator: Option<Locator>,
    read_end: u64,
    generation: u64,
    append_end: &mut u64,
    depth: usize,
) -> Result<Vec<Child>> {
    if depth > 32 {
        return Err(Error::Corrupt("v3 tree exceeds the maximum depth"));
    }
    let (node, _) = decode_node(file, offset, read_end.max(*append_end), generation)?;
    match node {
        Node::Leaf(mut entries) => {
            match entries.binary_search_by(|entry| entry.key.as_slice().cmp(key)) {
                Ok(index) => match locator {
                    Some(next) => entries[index].locator = next,
                    None => {
                        entries.remove(index);
                    }
                },
                Err(index) => {
                    if let Some(next) = locator {
                        entries.insert(
                            index,
                            LeafEntry {
                                key: key.to_vec(),
                                locator: next,
                            },
                        );
                    }
                }
            }
            pack_leaf(file, entries, generation, append_end)
        }
        Node::Internal(mut children) => {
            let index = children
                .iter()
                .position(|child| key <= child.max_key.as_slice())
                .unwrap_or(children.len() - 1);
            let child_offset = children[index].offset;
            let changed = mutate_node(
                file,
                child_offset,
                key,
                locator,
                read_end.max(*append_end),
                generation,
                append_end,
                depth + 1,
            )?;
            children.splice(index..=index, changed);
            pack_internal(file, children, generation, append_end)
        }
    }
}

fn pack_leaf(
    file: &mut File,
    entries: Vec<LeafEntry>,
    generation: u64,
    append_end: &mut u64,
) -> Result<Vec<Child>> {
    if entries.is_empty() {
        return Ok(Vec::new());
    }
    let mut output = Vec::new();
    let mut page_entries = Vec::new();
    let mut used = PAGE_HEADER_SIZE;
    for entry in entries {
        let bytes = entry.key.len() + LEAF_ENTRY_OVERHEAD;
        if bytes + PAGE_HEADER_SIZE > PAGE_SIZE {
            return Err(Error::Corrupt("v3 key cannot fit in a leaf page"));
        }
        if used + bytes > PAGE_SIZE && !page_entries.is_empty() {
            output.push(write_node(
                file,
                &Node::Leaf(std::mem::take(&mut page_entries)),
                generation,
                append_end,
            )?);
            used = PAGE_HEADER_SIZE;
        }
        used += bytes;
        page_entries.push(entry);
    }
    if !page_entries.is_empty() {
        output.push(write_node(
            file,
            &Node::Leaf(page_entries),
            generation,
            append_end,
        )?);
    }
    Ok(output)
}

fn pack_internal(
    file: &mut File,
    children: Vec<Child>,
    generation: u64,
    append_end: &mut u64,
) -> Result<Vec<Child>> {
    if children.is_empty() {
        return Ok(Vec::new());
    }
    let mut output = Vec::new();
    let mut page_children = Vec::new();
    let mut used = PAGE_HEADER_SIZE;
    for child in children {
        let bytes = 10 + child.max_key.len();
        if used + bytes > PAGE_SIZE && !page_children.is_empty() {
            output.push(write_node(
                file,
                &Node::Internal(std::mem::take(&mut page_children)),
                generation,
                append_end,
            )?);
            used = PAGE_HEADER_SIZE;
        }
        if used + bytes > PAGE_SIZE {
            return Err(Error::Corrupt(
                "v3 child fence cannot fit in an internal page",
            ));
        }
        used += bytes;
        page_children.push(child);
    }
    if !page_children.is_empty() {
        output.push(write_node(
            file,
            &Node::Internal(page_children),
            generation,
            append_end,
        )?);
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(target_os = "linux")]
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(target_os = "linux")]
    unsafe extern "C" {
        fn umask(mask: u32) -> u32;
    }

    static NEXT_PATH: AtomicU64 = AtomicU64::new(0);

    struct TempFile(PathBuf);

    impl TempFile {
        fn new() -> Self {
            let id = NEXT_PATH.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("nx4-v3-{}-{id}.db", std::process::id()));
            let _ = std::fs::remove_file(&path);
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempFile {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
            let _ = std::fs::remove_file(self.0.with_extension("alias"));
            let _ = std::fs::remove_file(self.0.with_extension("sym"));
        }
    }

    #[test]
    fn unsorted_binary_keys_duplicates_and_variable_values_survive_reopen() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"z", b"last").unwrap();
        batch.put(b"\0x\xff", b"\0binary\xff").unwrap();
        batch.put(b"z", b"first").unwrap();
        batch.delete(b"missing").unwrap();
        batch
            .put(&vec![b'q'; MAX_V3_KEY_SIZE], b"long-key")
            .unwrap();
        db.write_batch(batch).unwrap();
        assert_eq!(db.live_key_count(), 3);
        assert_eq!(db.get(b"z").unwrap(), Some(b"first".to_vec()));
        assert_eq!(db.get(b"\0x\xff").unwrap(), Some(b"\0binary\xff".to_vec()));
        assert_eq!(
            db.get(&vec![b'q'; MAX_V3_KEY_SIZE]).unwrap(),
            Some(b"long-key".to_vec())
        );
        drop(db);
        let mut db = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(db.get(b"z").unwrap(), Some(b"first".to_vec()));
        assert_eq!(db.get(b"missing").unwrap(), None);
        let (page, next) = db.scan_page(None, 10).unwrap();
        assert_eq!(
            page.iter().map(|(key, _)| key.clone()).collect::<Vec<_>>(),
            vec![
                b"\0x\xff".to_vec(),
                vec![b'q'; MAX_V3_KEY_SIZE],
                b"z".to_vec()
            ]
        );
        assert!(next.is_some());
    }

    #[test]
    fn incremental_cow_splits_updates_deletes_and_cursor_staleness() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut initial = V3Batch::new();
        for value in (0..400).rev() {
            initial
                .put(
                    format!("key-{value:04}-{}", "v".repeat(12)).as_bytes(),
                    b"old",
                )
                .unwrap();
        }
        db.write_batch(initial).unwrap();
        let (_, cursor) = db.scan_page(None, 20).unwrap();
        let mut update = V3Batch::new();
        for value in 50..150 {
            update
                .put(
                    format!("key-{value:04}-{}", "v".repeat(12)).as_bytes(),
                    b"new-value",
                )
                .unwrap();
        }
        for value in 300..350 {
            update
                .delete(format!("key-{value:04}-{}", "v".repeat(12)).as_bytes())
                .unwrap();
        }
        update.put(b"new-key", b"inserted").unwrap();
        db.write_batch(update).unwrap();
        assert_eq!(db.live_key_count(), 351);
        assert!(matches!(
            db.scan_page(cursor.as_ref(), 10),
            Err(Error::StaleCursor)
        ));
        drop(db);
        let mut db = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(db.get(b"new-key").unwrap(), Some(b"inserted".to_vec()));
        assert_eq!(
            db.get(format!("key-0050-{}", "v".repeat(12)).as_bytes())
                .unwrap(),
            Some(b"new-value".to_vec())
        );
        assert_eq!(
            db.get(format!("key-0300-{}", "v".repeat(12)).as_bytes())
                .unwrap(),
            None
        );
        let (first, cursor) = db.scan_page(None, 51).unwrap();
        let (second, _) = db.scan_page(cursor.as_ref(), 51).unwrap();
        assert!(first.last().unwrap().0 < second.first().unwrap().0);
    }

    #[test]
    fn copy_on_write_splits_a_full_internal_page_and_reopens() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut initial = V3Batch::new();
        for value in (0..49u32).rev() {
            let mut key = vec![b'x'; MAX_V3_KEY_SIZE];
            key[..4].copy_from_slice(&value.to_be_bytes());
            initial.put(&key, &value.to_le_bytes()).unwrap();
        }
        db.write_batch(initial).unwrap();
        let mut split = V3Batch::new();
        let mut new_key = vec![b'x'; MAX_V3_KEY_SIZE];
        new_key[..4].copy_from_slice(&50u32.to_be_bytes());
        split.put(&new_key, b"split").unwrap();
        db.write_batch(split).unwrap();
        assert_eq!(db.live_key_count(), 50);
        drop(db);
        let mut db = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(db.get(&new_key).unwrap(), Some(b"split".to_vec()));
        let mut first_key = vec![b'x'; MAX_V3_KEY_SIZE];
        first_key[..4].copy_from_slice(&0u32.to_be_bytes());
        assert_eq!(
            db.get(&first_key).unwrap(),
            Some(0u32.to_le_bytes().to_vec())
        );
        let (page, _) = db.scan_page(None, 100).unwrap();
        assert_eq!(page.len(), 50);
    }

    #[test]
    fn limits_reject_without_truncating_or_creating_a_file() {
        let mut batch = V3Batch::new();
        assert!(matches!(
            batch.put(&vec![b'x'; MAX_V3_KEY_SIZE + 1], b"v"),
            Err(Error::LengthLimit { .. })
        ));
        let large_value = vec![0; MAX_V3_VALUE_SIZE + 1];
        assert!(matches!(
            batch.put(b"k", &large_value),
            Err(Error::LengthLimit { .. })
        ));
        let path = TempFile::new();
        std::fs::write(path.path(), b"leave this intact").unwrap();
        let before = std::fs::read(path.path()).unwrap();
        assert!(
            matches!(ExperimentalV3::create(path.path()), Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(path.path()).unwrap(), before);
    }

    #[test]
    fn committed_transaction_and_root_corruption_fail_closed() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"one", b"value").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);
        let mut bytes = std::fs::read(path.path()).unwrap();
        let root = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        bytes[root + PAGE_HEADER_SIZE] ^= 0x80;
        std::fs::write(path.path(), &bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::Corrupt("v3 page checksum mismatch"))
        ));

        let path2 = TempFile(path.path().with_extension("tx-corrupt"));
        let mut db = ExperimentalV3::create(path2.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"one", b"value").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);
        let mut bytes = std::fs::read(path2.path()).unwrap();
        let tx = u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize;
        bytes[tx + TX_HEADER_SIZE] ^= 1;
        std::fs::write(path2.path(), bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path2.path()),
            Err(Error::Corrupt("v3 transaction checksum mismatch"))
        ));
    }

    #[test]
    fn checks_leaf_locator_against_the_exact_log_operation() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"a", b"one").unwrap();
        batch.put(b"b", b"two").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);
        let mut bytes = std::fs::read(path.path()).unwrap();
        let root = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let body = root + PAGE_HEADER_SIZE;
        let key_len = u16::from_le_bytes(bytes[body..body + 2].try_into().unwrap()) as usize;
        let index_offset = body + 2 + key_len + 8;
        bytes[index_offset..index_offset + 4].copy_from_slice(&1u32.to_le_bytes());
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].fill(0);
        let checksum = crc32(&bytes[root..root + PAGE_SIZE]);
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].copy_from_slice(&checksum.to_le_bytes());
        std::fs::write(path.path(), &bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::Corrupt(
                "v3 root does not match replayed committed operations"
            ))
        ));
    }

    #[test]
    fn replay_rejects_a_stale_locator_for_a_deleted_key() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut first = V3Batch::new();
        first.put(b"a", b"old").unwrap();
        db.write_batch(first).unwrap();
        drop(db);
        let first_bytes = std::fs::read(path.path()).unwrap();
        let first_root = u64::from_le_bytes(first_bytes[32..40].try_into().unwrap()) as usize;
        let first_body = first_root + PAGE_HEADER_SIZE;
        let first_entry_size = 1 + LEAF_ENTRY_OVERHEAD;
        let stale_entry = first_bytes[first_body..first_body + first_entry_size].to_vec();

        let mut db = ExperimentalV3::open(path.path()).unwrap();
        let mut second = V3Batch::new();
        second.delete(b"a").unwrap();
        second.put(b"b", b"new").unwrap();
        db.write_batch(second).unwrap();
        drop(db);

        let mut bytes = std::fs::read(path.path()).unwrap();
        let root = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        assert_eq!(
            u16::from_le_bytes(bytes[root + 16..root + 18].try_into().unwrap()),
            1
        );
        let body = root + PAGE_HEADER_SIZE;
        bytes[body..body + first_entry_size].copy_from_slice(&stale_entry);
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].fill(0);
        let page_checksum = crc32(&bytes[root..root + PAGE_SIZE]);
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].copy_from_slice(&page_checksum.to_le_bytes());
        std::fs::write(path.path(), bytes).unwrap();

        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::Corrupt(
                "v3 root does not match replayed committed operations"
            ))
        ));
    }

    #[test]
    fn duplicate_operations_replay_to_the_last_operation_locator() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"same", b"first").unwrap();
        batch.delete(b"same").unwrap();
        batch.put(b"same", b"last").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);

        let mut reopened = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(reopened.get(b"same").unwrap(), Some(b"last".to_vec()));
        assert_eq!(reopened.live_key_count(), 1);
    }

    #[test]
    fn rechecksummed_root_cannot_omit_a_committed_put() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"a", b"one").unwrap();
        batch.put(b"b", b"two").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);

        let mut bytes = std::fs::read(path.path()).unwrap();
        let root = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
        let body = root + PAGE_HEADER_SIZE;
        let entry_size = 2 + 1 + LEAF_ENTRY_OVERHEAD - 2;
        bytes.copy_within(body + entry_size..body + entry_size * 2, body);
        bytes[body + entry_size..root + PAGE_SIZE].fill(0);
        bytes[root + 16..root + 18].copy_from_slice(&1u16.to_le_bytes());
        bytes[root + 18..root + 20]
            .copy_from_slice(&((PAGE_HEADER_SIZE + entry_size) as u16).to_le_bytes());
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].fill(0);
        let page_checksum = crc32(&bytes[root..root + PAGE_SIZE]);
        bytes[root + PAGE_CRC..root + PAGE_CRC + 4].copy_from_slice(&page_checksum.to_le_bytes());

        let generation = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
        let committed_end = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
        let latest_tx = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
        let header = encode_header(generation, committed_end, root as u64, 1, latest_tx);
        bytes[0..PAGE_SIZE].copy_from_slice(&header);
        bytes[PAGE_SIZE..PAGE_SIZE * 2].copy_from_slice(&header);
        std::fs::write(path.path(), bytes).unwrap();
        let result = ExperimentalV3::open(path.path());
        let summary = match &result {
            Err(error) => format!("{error:?}"),
            Ok(_) => "opened successfully".to_owned(),
        };
        assert!(
            matches!(
                &result,
                Err(Error::Corrupt(
                    "v3 root does not match replayed live-key count"
                ))
            ),
            "unexpected outcome: {summary}"
        );
    }

    #[test]
    fn deterministic_randomized_sequences_match_replayed_model_after_reopen() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut model = std::collections::BTreeMap::<Vec<u8>, Vec<u8>>::new();
        let mut random = 0x9e37_79b9_7f4a_7c15u64;
        for generation in 0..80u32 {
            let mut batch = V3Batch::new();
            let operation_count = (next_random(&mut random) % 18 + 1) as usize;
            for _ in 0..operation_count {
                let id = (next_random(&mut random) % 96) as u16;
                let key = [b'r', (id >> 8) as u8, id as u8];
                if next_random(&mut random).is_multiple_of(3) {
                    batch.delete(&key).unwrap();
                    model.remove(key.as_slice());
                } else {
                    let value_len = (next_random(&mut random) % 40) as usize;
                    let value = (0..value_len)
                        .map(|_| next_random(&mut random) as u8)
                        .collect::<Vec<_>>();
                    batch.put(&key, &value).unwrap();
                    model.insert(key.to_vec(), value);
                }
            }
            db.write_batch(batch).unwrap();
            assert_eq!(db.generation(), u64::from(generation + 1));
            drop(db);
            db = ExperimentalV3::open(path.path()).unwrap();
            assert_eq!(db.live_key_count() as usize, model.len());
            for id in 0..96u16 {
                let key = [b'r', (id >> 8) as u8, id as u8];
                assert_eq!(db.get(&key).unwrap(), model.get(key.as_slice()).cloned());
            }
            let mut collected = Vec::new();
            let mut cursor = None;
            loop {
                let (page, next) = db.scan_page(cursor.as_ref(), 7).unwrap();
                if page.is_empty() {
                    break;
                }
                collected.extend(page);
                cursor = next;
            }
            assert_eq!(
                collected,
                model
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect::<Vec<_>>()
            );
        }
    }

    #[test]
    fn verification_capacity_is_preflighted_before_file_mutation() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut first = V3Batch::new();
        first.put(b"first", b"value").unwrap();
        db.write_batch(first).unwrap();
        let before_size = db.committed_size();
        let actual_estimate = db.verification_memory_estimate;
        db.verification_memory_estimate = MAX_V3_VERIFICATION_MEMORY_BYTES;
        let mut second = V3Batch::new();
        second.put(b"second", b"value").unwrap();
        assert!(matches!(
            db.write_batch(second),
            Err(Error::LengthLimit {
                kind: "v3 verification memory estimate",
                ..
            })
        ));
        assert_eq!(db.committed_size(), before_size);
        db.verification_memory_estimate = actual_estimate;
        drop(db);
        let reopened = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(reopened.live_key_count(), 1);
    }

    #[test]
    fn initial_bulk_preflight_uses_original_operation_order() {
        let path = TempFile::new();
        let budget = VerificationBudget {
            max_live_keys: 1,
            max_memory_bytes: usize::MAX,
        };
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let before = std::fs::read(path.path()).unwrap();
        let mut over_cap = V3Batch::new();
        over_cap.put(b"b", b"one").unwrap();
        over_cap.put(b"a", b"transient").unwrap();
        over_cap.delete(b"a").unwrap();

        assert!(matches!(
            db.write_batch_with_budget(over_cap, budget),
            Err(Error::LengthLimit {
                kind: "v3 verification keys",
                actual: 2,
                max: 1,
            })
        ));
        assert_eq!(db.generation(), 0);
        assert_eq!(db.committed_size(), DATA_START);
        assert_eq!(std::fs::read(path.path()).unwrap(), before);

        let mut valid_duplicates = V3Batch::new();
        valid_duplicates.put(b"a", b"transient").unwrap();
        valid_duplicates.delete(b"a").unwrap();
        db.write_batch_with_budget(valid_duplicates, budget)
            .unwrap();
        assert_eq!(db.generation(), 1);
        assert_eq!(db.live_key_count(), 0);
        drop(db);
        let reopened = ExperimentalV3::open_with_budget(path.path(), budget).unwrap();
        assert_eq!(reopened.generation(), 1);
        assert_eq!(reopened.live_key_count(), 0);
    }

    #[test]
    fn incremental_budget_follows_log_order_for_keys_and_memory() {
        let budgets = [
            VerificationBudget {
                max_live_keys: 2,
                max_memory_bytes: usize::MAX,
            },
            VerificationBudget {
                max_live_keys: usize::MAX,
                max_memory_bytes: 388,
            },
        ];
        for budget in budgets {
            let path = TempFile::new();
            let mut db = ExperimentalV3::create(path.path()).unwrap();
            let mut initial = V3Batch::new();
            initial.put(b"b", b"old-b").unwrap();
            initial.put(b"z", b"old-z").unwrap();
            db.write_batch_with_budget(initial, budget).unwrap();
            let before = std::fs::read(path.path()).unwrap();
            let generation = db.generation();
            let committed_size = db.committed_size();

            let mut transient_over_cap = V3Batch::new();
            transient_over_cap.put(b"a", b"temporary").unwrap();
            transient_over_cap.delete(b"a").unwrap();
            let error = db
                .write_batch_with_budget(transient_over_cap, budget)
                .unwrap_err();
            match (budget.max_live_keys, error) {
                (
                    2,
                    Error::LengthLimit {
                        kind: "v3 verification keys",
                        actual: 3,
                        max: 2,
                    },
                ) => {}
                (
                    usize::MAX,
                    Error::LengthLimit {
                        kind: "v3 verification memory estimate",
                        actual: 582,
                        max: 388,
                    },
                ) => {}
                (max_live_keys, error) => {
                    panic!("unexpected budget rejection for {max_live_keys}: {error:?}")
                }
            }
            assert_eq!(db.generation(), generation);
            assert_eq!(db.committed_size(), committed_size);
            assert_eq!(std::fs::read(path.path()).unwrap(), before);

            // The old sorted-key preflight tried this put before the delete
            // and rejected a valid log-order transition at the cap.
            let mut delete_before_put = V3Batch::new();
            delete_before_put.delete(b"z").unwrap();
            delete_before_put.put(b"a", b"new-a").unwrap();
            db.write_batch_with_budget(delete_before_put, budget)
                .unwrap();
            assert_eq!(db.generation(), generation + 1);
            assert_eq!(db.live_key_count(), 2);

            let mut duplicates = V3Batch::new();
            duplicates.put(b"a", b"first-a").unwrap();
            duplicates.delete(b"a").unwrap();
            duplicates.put(b"a", b"last-a").unwrap();
            db.write_batch_with_budget(duplicates, budget).unwrap();
            drop(db);

            let mut reopened = ExperimentalV3::open_with_budget(path.path(), budget).unwrap();
            assert_eq!(reopened.live_key_count(), 2);
            assert_eq!(reopened.get(b"a").unwrap(), Some(b"last-a".to_vec()));
            assert_eq!(reopened.get(b"b").unwrap(), Some(b"old-b".to_vec()));
            assert_eq!(reopened.get(b"z").unwrap(), None);
        }
    }

    fn next_random(state: &mut u64) -> u64 {
        *state ^= *state << 13;
        *state ^= *state >> 7;
        *state ^= *state << 17;
        *state
    }

    #[test]
    fn selected_header_commit_point_survives_second_header_failure() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"key", b"old").unwrap();
        db.write_batch(batch).unwrap();
        let mut update = V3Batch::new();
        update.put(b"key", b"new").unwrap();
        db.fail_header_before = Some(1);
        assert!(matches!(
            db.write_batch(update),
            Err(Error::CommitUncertain(_))
        ));
        drop(db);
        let mut db = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(db.generation(), 2);
        assert_eq!(db.get(b"key").unwrap(), Some(b"new".to_vec()));
    }

    #[test]
    fn selected_operation_checksum_is_rechecked_after_open() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"key", b"value").unwrap();
        db.write_batch(batch).unwrap();
        let bytes = std::fs::read(path.path()).unwrap();
        let tx = u64::from_le_bytes(bytes[48..56].try_into().unwrap());
        let value_offset = tx as usize + TX_HEADER_SIZE + OP_HEADER_SIZE + b"key".len();
        let mut external = OpenOptions::new().write(true).open(path.path()).unwrap();
        external.seek(SeekFrom::Start(value_offset as u64)).unwrap();
        external.write_all(b"V").unwrap();
        external.sync_all().unwrap();
        assert!(matches!(
            db.get(b"key"),
            Err(Error::Corrupt("v3 operation checksum mismatch"))
        ));
    }

    #[test]
    fn uncommitted_torn_tail_is_discarded_but_committed_truncation_fails() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"old", b"visible").unwrap();
        db.write_batch(batch).unwrap();
        let committed_end = db.committed_size();
        let mut next = V3Batch::new();
        next.put(b"new", b"uncertain").unwrap();
        db.fail_after_data_sync = true;
        assert!(matches!(
            db.write_batch(next),
            Err(Error::CommitUncertain(_))
        ));
        drop(db);
        let mut db = ExperimentalV3::open(path.path()).unwrap();
        assert_eq!(db.committed_size(), committed_end);
        assert_eq!(db.get(b"old").unwrap(), Some(b"visible".to_vec()));
        assert_eq!(db.get(b"new").unwrap(), None);
        drop(db);
        std::fs::OpenOptions::new()
            .write(true)
            .open(path.path())
            .unwrap()
            .set_len(committed_end - 1)
            .unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::Corrupt(_))
        ));
    }

    #[test]
    fn rejects_v2_without_modifying_it() {
        let path = TempFile::new();
        drop(crate::Database::open(path.path()).unwrap());
        let before = std::fs::read(path.path()).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::IncompatibleFormat(2))
        ));
        assert_eq!(std::fs::read(path.path()).unwrap(), before);
    }

    #[test]
    fn incompatible_v3_versions_and_page_sizes_are_rejected_exactly() {
        let path = TempFile::new();
        drop(ExperimentalV3::create(path.path()).unwrap());
        let mut bytes = std::fs::read(path.path()).unwrap();
        for slot in [0usize, PAGE_SIZE] {
            bytes[slot + 8..slot + 12].copy_from_slice(&4u32.to_le_bytes());
        }
        std::fs::write(path.path(), bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::IncompatibleFormat(4))
        ));

        let path = TempFile(path.path().with_extension("layout"));
        drop(ExperimentalV3::create(path.path()).unwrap());
        let mut bytes = std::fs::read(path.path()).unwrap();
        for slot in [0usize, PAGE_SIZE] {
            bytes[slot + 12..slot + 16].copy_from_slice(&2048u32.to_le_bytes());
        }
        std::fs::write(path.path(), bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::IncompatibleLayout {
                version: 3,
                page_size: 2048
            })
        ));
    }

    #[test]
    fn recovery_enforces_generation_specific_operation_limits() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut initial = V3Batch::new();
        initial.put(b"key", b"initial").unwrap();
        db.write_batch(initial).unwrap();
        let mut incremental = V3Batch::new();
        incremental.put(b"key", b"updated").unwrap();
        db.write_batch(incremental).unwrap();
        drop(db);

        let mut bytes = std::fs::read(path.path()).unwrap();
        let tx_offset = u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize;
        let payload_len =
            u32::from_le_bytes(bytes[tx_offset + 28..tx_offset + 32].try_into().unwrap()) as usize;
        bytes[tx_offset + 24..tx_offset + 28]
            .copy_from_slice(&((MAX_V3_INCREMENTAL_OPERATIONS + 1) as u32).to_le_bytes());
        bytes[tx_offset + 32..tx_offset + 40].fill(0);
        let header_checksum = checksum_v3_tx_header(&bytes[tx_offset..tx_offset + TX_HEADER_SIZE]);
        bytes[tx_offset + 36..tx_offset + 40].copy_from_slice(&header_checksum.to_le_bytes());
        let frame_end = tx_offset + TX_HEADER_SIZE + payload_len;
        let frame_checksum = crc32(&bytes[tx_offset..frame_end]);
        bytes[tx_offset + 32..tx_offset + 36].copy_from_slice(&frame_checksum.to_le_bytes());
        std::fs::write(path.path(), bytes).unwrap();

        let error = match ExperimentalV3::open(path.path()) {
            Err(error) => error,
            Ok(_) => panic!("recovery accepted an oversized incremental transaction"),
        };
        assert!(matches!(
            error,
            Error::Corrupt("v3 transaction length or operation count is invalid")
        ));
    }

    #[test]
    fn malformed_committed_value_length_fails_before_value_allocation() {
        let path = TempFile::new();
        let mut db = ExperimentalV3::create(path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"k", b"v").unwrap();
        db.write_batch(batch).unwrap();
        drop(db);
        let mut bytes = std::fs::read(path.path()).unwrap();
        let tx = u64::from_le_bytes(bytes[48..56].try_into().unwrap()) as usize;
        let op = tx + TX_HEADER_SIZE;
        bytes[op + 3..op + 7].copy_from_slice(&((MAX_V3_VALUE_SIZE + 1) as u32).to_le_bytes());
        let payload_len = u32::from_le_bytes(bytes[tx + 28..tx + 32].try_into().unwrap()) as usize;
        bytes[tx + 32..tx + 36].fill(0);
        let checksum = crc32(&bytes[tx..tx + TX_HEADER_SIZE + payload_len]);
        bytes[tx + 32..tx + 36].copy_from_slice(&checksum.to_le_bytes());
        std::fs::write(path.path(), bytes).unwrap();
        assert!(matches!(
            ExperimentalV3::open(path.path()),
            Err(Error::Corrupt(
                "v3 operation length exceeds the format limit"
            ))
        ));
    }

    #[test]
    fn exclusive_lock_covers_hardlink_and_subprocess_alias() {
        let path = TempFile::new();
        drop(ExperimentalV3::create(path.path()).unwrap());
        let alias = path.path().with_extension("alias");
        std::fs::hard_link(path.path(), &alias).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            symlink(path.path(), path.path().with_extension("sym")).unwrap();
        }
        let db = ExperimentalV3::open(path.path()).unwrap();
        assert!(matches!(
            ExperimentalV3::open(&alias),
            Err(Error::DatabaseBusy)
        ));
        #[cfg(unix)]
        assert!(matches!(
            ExperimentalV3::open(path.path().with_extension("sym")),
            Err(Error::DatabaseBusy)
        ));
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("experimental_v3::tests::subprocess_lock_probe")
            .arg("--nocapture")
            .env("NX4_V3_LOCK_PROBE", &alias)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        drop(db);
        assert!(ExperimentalV3::open(&alias).is_ok());
    }

    #[test]
    fn subprocess_lock_probe() {
        if let Some(path) = std::env::var_os("NX4_V3_LOCK_PROBE") {
            assert!(matches!(
                ExperimentalV3::open(path),
                Err(Error::DatabaseBusy)
            ));
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_preserves_model_rebases_generation_and_reduces_history() {
        let source_path = TempFile::new();
        let destination_path = TempFile(source_path.path().with_extension("compact"));
        let mut source = ExperimentalV3::create(source_path.path()).unwrap();
        let mut initial = V3Batch::new();
        for index in (0..700u32).rev() {
            initial
                .put(
                    format!("key-{index:04}").as_bytes(),
                    format!("initial-value-{index:04}").as_bytes(),
                )
                .unwrap();
        }
        source.write_batch(initial).unwrap();
        for generation in 0..8u32 {
            let mut updates = V3Batch::new();
            for index in 0..96u32 {
                updates
                    .put(
                        format!("key-{index:04}").as_bytes(),
                        format!("generation-{generation}-value-{index}").as_bytes(),
                    )
                    .unwrap();
            }
            source.write_batch(updates).unwrap();
        }
        let mut deletes = V3Batch::new();
        for index in 600..650u32 {
            deletes
                .delete(format!("key-{index:04}").as_bytes())
                .unwrap();
        }
        for index in 700..750u32 {
            deletes
                .put(
                    format!("key-{index:04}").as_bytes(),
                    format!("new-value-{index}").as_bytes(),
                )
                .unwrap();
        }
        source.write_batch(deletes).unwrap();
        let source_generation = source.generation();
        let source_size = source.committed_size();
        let source_bytes_before = std::fs::read(source_path.path()).unwrap();
        let (_, source_cursor) = source.scan_page(None, 10).unwrap();

        let report = source.compact_copy_to(destination_path.path()).unwrap();
        assert_eq!(report.source_generation, source_generation);
        assert_eq!(report.destination_generation, 1);
        assert_eq!(report.live_keys, 700);
        assert_eq!(report.source_bytes, source_size);
        assert!(report.destination_bytes < report.source_bytes);
        assert!(report.temporary_path.is_none());
        assert_eq!(
            std::fs::read(source_path.path()).unwrap(),
            source_bytes_before
        );

        let mut destination = ExperimentalV3::open(destination_path.path()).unwrap();
        assert_eq!(destination.live_key_count(), source.live_key_count());
        assert!(matches!(
            destination.scan_page(source_cursor.as_ref(), 10),
            Err(Error::StaleCursor)
        ));
        compare_logical_contents(&mut source, &mut destination).unwrap();
        for key in [
            &b"key-0000"[..],
            &b"key-0095"[..],
            &b"key-0600"[..],
            &b"key-0749"[..],
        ] {
            assert_eq!(source.get(key).unwrap(), destination.get(key).unwrap());
        }
        drop(destination);
        drop(source);
        let mut reopened = ExperimentalV3::open(destination_path.path()).unwrap();
        assert_eq!(reopened.live_key_count(), 700);
        assert_eq!(
            reopened.get(b"key-0749").unwrap(),
            Some(b"new-value-749".to_vec())
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_refuses_existing_paths_and_aliases_without_changes() {
        let source_path = TempFile::new();
        let mut source = ExperimentalV3::create(source_path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"key", b"value").unwrap();
        source.write_batch(batch).unwrap();

        let existing = TempFile(source_path.path().with_extension("existing"));
        std::fs::write(existing.path(), b"leave me alone").unwrap();
        let error = source.compact_copy_to(existing.path()).unwrap_err();
        assert!(
            matches!(error, Error::Io(ref error) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(std::fs::read(existing.path()).unwrap(), b"leave me alone");

        let alias = source_path.path().with_extension("copy-alias");
        std::fs::hard_link(source_path.path(), &alias).unwrap();
        let error = source.compact_copy_to(&alias).unwrap_err();
        assert!(
            matches!(error, Error::Io(ref error) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            std::fs::read(source_path.path()).unwrap(),
            std::fs::read(&alias).unwrap()
        );
        std::fs::remove_file(alias).unwrap();

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;
            let dangling = source_path.path().with_extension("dangling");
            symlink("missing-target", &dangling).unwrap();
            let error = source.compact_copy_to(&dangling).unwrap_err();
            assert!(
                matches!(error, Error::Io(ref error) if error.kind() == io::ErrorKind::AlreadyExists)
            );
            assert!(std::fs::symlink_metadata(&dangling).is_ok());
            std::fs::remove_file(dangling).unwrap();
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_rejects_source_damage_after_open_and_truncation() {
        for truncate in [false, true] {
            let source_path = TempFile::new();
            let destination_path = TempFile(source_path.path().with_extension("bad-copy"));
            let mut source = ExperimentalV3::create(source_path.path()).unwrap();
            let mut batch = V3Batch::new();
            batch.put(b"key", b"value-to-protect").unwrap();
            source.write_batch(batch).unwrap();

            let mut raw = OpenOptions::new()
                .write(true)
                .open(source_path.path())
                .unwrap();
            if truncate {
                raw.set_len(source.committed_size() - 1).unwrap();
            } else {
                raw.seek(SeekFrom::Start(
                    DATA_START + TX_HEADER_SIZE as u64 + OP_HEADER_SIZE as u64 + 3,
                ))
                .unwrap();
                raw.write_all(b"X").unwrap();
                raw.sync_all().unwrap();
            }
            drop(raw);
            assert!(matches!(
                source.compact_copy_to(destination_path.path()),
                Err(Error::Corrupt(_))
            ));
            assert!(!destination_path.path().exists());
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_faults_keep_source_and_publication_boundaries_explicit() {
        for fault in [CompactFault::AfterFirstBatch, CompactFault::BeforePublish] {
            let source_path = TempFile::new();
            let destination_path = TempFile(source_path.path().with_extension("pre-publish"));
            let mut source = ExperimentalV3::create(source_path.path()).unwrap();
            let mut batch = V3Batch::new();
            batch.put(b"key", b"durable-value").unwrap();
            source.write_batch(batch).unwrap();
            let before = std::fs::read(source_path.path()).unwrap();
            source.compact_fault = Some(fault);
            assert!(source.compact_copy_to(destination_path.path()).is_err());
            assert!(!destination_path.path().exists());
            assert_eq!(std::fs::read(source_path.path()).unwrap(), before);
        }

        for fault in [CompactFault::AfterLink, CompactFault::AfterDirectorySync] {
            let source_path = TempFile::new();
            let destination_path = TempFile(source_path.path().with_extension("post-link"));
            let mut source = ExperimentalV3::create(source_path.path()).unwrap();
            let mut batch = V3Batch::new();
            batch.put(b"key", b"durable-value").unwrap();
            source.write_batch(batch).unwrap();
            let before = std::fs::read(source_path.path()).unwrap();
            source.compact_fault = Some(fault);
            assert!(source.compact_copy_to(destination_path.path()).is_err());
            assert_eq!(std::fs::read(source_path.path()).unwrap(), before);
            let mut destination = ExperimentalV3::open(destination_path.path()).unwrap();
            assert_eq!(
                destination.get(b"key").unwrap(),
                Some(b"durable-value".to_vec())
            );
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_does_not_overwrite_destination_created_after_preflight() {
        let source_path = TempFile::new();
        let destination_path = TempFile(source_path.path().with_extension("raced-destination"));
        let mut source = ExperimentalV3::create(source_path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"key", b"source-value").unwrap();
        source.write_batch(batch).unwrap();
        let source_before = std::fs::read(source_path.path()).unwrap();
        source.compact_fault = Some(CompactFault::DestinationAppearsBeforeLink);

        let error = source.compact_copy_to(destination_path.path()).unwrap_err();
        assert!(
            matches!(error, Error::Io(ref error) if error.kind() == io::ErrorKind::AlreadyExists)
        );
        assert_eq!(
            std::fs::read(destination_path.path()).unwrap(),
            b"late destination"
        );
        assert_eq!(std::fs::read(source_path.path()).unwrap(), source_before);
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_permission_probe() {
        if std::env::var_os("NX4_V3_COMPACT_PERMISSION_PROBE").is_none() {
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .arg("--exact")
                .arg("experimental_v3::tests::compact_copy_permission_probe")
                .arg("--nocapture")
                .env("NX4_V3_COMPACT_PERMISSION_PROBE", "1")
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }

        // Keep umask changes in this child test process so parallel unit tests
        // in the parent never observe process-global permission state.
        unsafe {
            umask(0);
        }

        let source_path = TempFile::new();
        let destination_path = TempFile(source_path.path().with_extension("private-copy"));
        let (staged, mut stage_guard) = create_compaction_temp(destination_path.path()).unwrap();
        assert_eq!(stage_guard.stage.metadata().unwrap().mode() & 0o777, 0o700);
        assert_eq!(staged.file.metadata().unwrap().mode() & 0o777, 0o600);
        drop(staged);
        assert!(stage_guard.cleanup_owned_file());
        drop(stage_guard);

        let mut source = ExperimentalV3::create(source_path.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"private-key", b"private-value").unwrap();
        source.write_batch(batch).unwrap();
        source
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        source.file.sync_all().unwrap();
        let report = source.compact_copy_to(destination_path.path()).unwrap();
        assert!(report.temporary_path.is_none());
        assert_eq!(
            std::fs::symlink_metadata(destination_path.path())
                .unwrap()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            ExperimentalV3::open(destination_path.path())
                .unwrap()
                .get(b"private-key")
                .unwrap(),
            Some(b"private-value".to_vec())
        );
        drop(source);
        std::fs::remove_file(destination_path.path()).unwrap();

        let read_only_source_path = TempFile(source_path.path().with_extension("read-only-source"));
        let read_only_destination_path =
            TempFile(source_path.path().with_extension("read-only-copy"));
        let mut read_only_source = ExperimentalV3::create(read_only_source_path.path()).unwrap();
        let mut read_only_batch = V3Batch::new();
        read_only_batch.put(b"read-only", b"value").unwrap();
        read_only_source.write_batch(read_only_batch).unwrap();
        read_only_source
            .file
            .set_permissions(std::fs::Permissions::from_mode(0o400))
            .unwrap();
        read_only_source.file.sync_all().unwrap();
        read_only_source
            .compact_copy_to(read_only_destination_path.path())
            .unwrap();
        assert_eq!(
            std::fs::symlink_metadata(read_only_destination_path.path())
                .unwrap()
                .mode()
                & 0o777,
            0o400
        );
        drop(read_only_source);
        std::fs::remove_file(read_only_destination_path.path()).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_cleanup_never_removes_replaced_temp_or_stage_paths() {
        let destination_path = TempFile::new();

        let (staged, mut guard) = create_compaction_temp(destination_path.path()).unwrap();
        let temp_path = guard.secure_file_path();
        let moved_file = temp_path.with_file_name("owned-file-moved");
        std::fs::rename(&temp_path, &moved_file).unwrap();
        let mut replacement = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temp_path)
            .unwrap();
        replacement.write_all(b"unowned replacement").unwrap();
        drop(replacement);
        drop(staged);
        assert!(!guard.cleanup_owned_file());
        assert_eq!(std::fs::read(&temp_path).unwrap(), b"unowned replacement");
        std::fs::remove_file(&temp_path).unwrap();
        std::fs::remove_file(&moved_file).unwrap();
        std::fs::remove_dir(guard.secure_stage_path()).unwrap();
        guard.parent.sync_all().unwrap();

        let (staged, mut guard) = create_compaction_temp(destination_path.path()).unwrap();
        let stage_path = guard.stage_path.clone();
        let moved_stage = stage_path.with_extension("moved-stage");
        std::fs::rename(&stage_path, &moved_stage).unwrap();
        std::fs::create_dir(&stage_path).unwrap();
        std::fs::set_permissions(&stage_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::write(stage_path.join("replacement"), b"keep this directory").unwrap();
        drop(staged);
        assert!(!guard.cleanup_owned_file());
        assert_eq!(
            std::fs::read(stage_path.join("replacement")).unwrap(),
            b"keep this directory"
        );
        std::fs::remove_file(stage_path.join("replacement")).unwrap();
        std::fs::remove_dir(&stage_path).unwrap();
        std::fs::remove_dir(moved_stage).unwrap();
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn compact_copy_multibatch_large_values_and_same_generation_cursor_caveat() {
        let source_path = TempFile::new();
        let destination_path = TempFile(source_path.path().with_extension("multi-copy"));
        let mut source = ExperimentalV3::create(source_path.path()).unwrap();
        let first_value = vec![0x5a; MAX_V3_VALUE_SIZE];
        let second_value = vec![0xa5; MAX_V3_VALUE_SIZE];
        let mut first = V3Batch::new();
        first.put(b"large-a", &first_value).unwrap();
        source.write_batch(first).unwrap();
        let mut second = V3Batch::new();
        second.put(b"large-b", &second_value).unwrap();
        source.write_batch(second).unwrap();

        let report = source.compact_copy_to(destination_path.path()).unwrap();
        assert_eq!(report.source_generation, 2);
        assert_eq!(report.destination_generation, 2);
        assert_eq!(report.live_keys, 2);
        let mut destination = ExperimentalV3::open(destination_path.path()).unwrap();
        assert_eq!(destination.get(b"large-a").unwrap(), Some(first_value));
        assert_eq!(destination.get(b"large-b").unwrap(), Some(second_value));

        let simple_source = TempFile::new();
        let simple_destination = TempFile(simple_source.path().with_extension("same-gen"));
        let mut simple = ExperimentalV3::create(simple_source.path()).unwrap();
        let mut batch = V3Batch::new();
        batch.put(b"a", b"one").unwrap();
        batch.put(b"b", b"two").unwrap();
        simple.write_batch(batch).unwrap();
        let (_, cursor) = simple.scan_page(None, 1).unwrap();
        assert_eq!(
            simple
                .compact_copy_to(simple_destination.path())
                .unwrap()
                .destination_generation,
            1
        );
        let mut copied = ExperimentalV3::open(simple_destination.path()).unwrap();
        // The encoded cursor has only generation+last-key. This happens to
        // work on this logically identical copy but is unsupported cross-file.
        assert_eq!(
            copied.scan_page(cursor.as_ref(), 1).unwrap().0,
            vec![(b"b".to_vec(), b"two".to_vec())]
        );
    }
}
