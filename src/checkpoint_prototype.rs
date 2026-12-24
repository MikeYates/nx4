//! Test-only prototype for a bounded immutable checkpoint page tree.
//!
//! This is intentionally not connected to `Database::open` or the v2 log.
//! It demonstrates page encoding, streaming construction, bounded point/range
//! reads, redundant-root publication, and injected damaged states on disposable
//! files. See `docs/durable-index-protocol.md` before any live integration.

use super::crc32;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

const HEADER_SIZE: u64 = 4096;
const HEADER_AREA: u64 = 2 * HEADER_SIZE;
const PAGE_SIZE: usize = 4096;
const PAGE_START: u64 = HEADER_AREA;
const HEADER_MAGIC: &[u8; 8] = b"NX4CPROT";
const PAGE_MAGIC: &[u8; 4] = b"NXIP";
const VERSION: u32 = 1;
const KEY_SIZE: usize = 16;
const PAGE_HEADER_SIZE: usize = 64;
const PAGE_CRC_OFFSET: usize = 50;
const LEAF_CAPACITY: usize = 120;
const INTERNAL_CAPACITY: usize = 160;

#[derive(Debug)]
enum PrototypeError {
    Io(io::Error),
    Corrupt(&'static str),
    IncompatibleVersion(u32),
    Injected,
}

impl fmt::Display for PrototypeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "prototype I/O error: {error}"),
            Self::Corrupt(reason) => write!(formatter, "corrupt prototype: {reason}"),
            Self::IncompatibleVersion(version) => {
                write!(formatter, "unsupported prototype version {version}")
            }
            Self::Injected => formatter.write_str("injected checkpoint publication failure"),
        }
    }
}

impl std::error::Error for PrototypeError {}

impl From<io::Error> for PrototypeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Locator {
    frame_offset: u64,
    generation: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Entry {
    key: [u8; KEY_SIZE],
    locator: Locator,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Header {
    generation: u64,
    root_page: u64,
    entry_count: u64,
    log_end: u64,
    committed_end: u64,
}

#[derive(Clone, Copy, Debug)]
struct Descriptor {
    min: [u8; KEY_SIZE],
    max: [u8; KEY_SIZE],
    page: u64,
}

#[derive(Debug)]
enum Page {
    Leaf {
        min: [u8; KEY_SIZE],
        max: [u8; KEY_SIZE],
        entries: Vec<Entry>,
    },
    Internal {
        min: [u8; KEY_SIZE],
        max: [u8; KEY_SIZE],
        children: Vec<([u8; KEY_SIZE], u64)>,
    },
}

#[derive(Default)]
struct ReadStats {
    pages: usize,
}

struct Checkpoint {
    file: File,
    header: Header,
}

struct PageScanner<'a> {
    file: &'a mut File,
    header: Header,
    after: Option<[u8; KEY_SIZE]>,
    limit: usize,
    items: Vec<Entry>,
    stats: ReadStats,
}

#[derive(Clone, Copy)]
enum FaultPoint {
    None,
    BeforeHeader,
    TornFirstHeader,
    AfterFirstHeaderSync,
    TornSecondHeader,
}

impl Checkpoint {
    fn open(path: &Path) -> Result<Self, PrototypeError> {
        let mut file = File::open(path)?;
        let physical_len = file.metadata()?.len();
        if physical_len < HEADER_AREA {
            return Err(PrototypeError::Corrupt("truncated checkpoint headers"));
        }
        let first = read_header(&mut file, 0)?;
        let second = read_header(&mut file, HEADER_SIZE)?;
        let header = match (first, second) {
            (None, None) => return Err(PrototypeError::Corrupt("no valid checkpoint header")),
            (Some(header), None) | (None, Some(header)) => header,
            (Some(a), Some(b)) if a.generation > b.generation => a,
            (Some(a), Some(b)) if b.generation > a.generation => b,
            (Some(a), Some(b)) if a == b => a,
            (Some(_), Some(_)) => {
                return Err(PrototypeError::Corrupt("conflicting checkpoint headers"));
            }
        };
        validate_header_bounds(header, physical_len)?;
        let mut stats = ReadStats::default();
        let mut path_pages = Vec::with_capacity(8);
        let summary = validate_node(
            &mut file,
            header,
            header.root_page,
            &mut path_pages,
            &mut stats,
        )?;
        if summary.count != header.entry_count {
            return Err(PrototypeError::Corrupt("checkpoint entry count mismatch"));
        }
        Ok(Self { file, header })
    }

    fn generation(&self) -> u64 {
        self.header.generation
    }

    fn get(&mut self, key: &[u8; KEY_SIZE]) -> Result<Option<Locator>, PrototypeError> {
        let mut page = read_page(
            &mut self.file,
            self.header,
            self.header.root_page,
            &mut ReadStats::default(),
        )?;
        let mut depth = 0usize;
        loop {
            depth += 1;
            if depth > 32 {
                return Err(PrototypeError::Corrupt("checkpoint tree is too deep"));
            }
            match page {
                Page::Leaf { entries, .. } => {
                    return Ok(entries
                        .binary_search_by_key(key, |entry| entry.key)
                        .ok()
                        .map(|index| entries[index].locator));
                }
                Page::Internal { max, children, .. } => {
                    if *key > max {
                        return Ok(None);
                    }
                    let child_index = children
                        .partition_point(|(fence, _)| fence < key)
                        .min(children.len().saturating_sub(1));
                    let Some((fence, child)) = children.get(child_index) else {
                        return Err(PrototypeError::Corrupt("empty internal page"));
                    };
                    page = read_page(
                        &mut self.file,
                        self.header,
                        *child,
                        &mut ReadStats::default(),
                    )?;
                    if page_max(&page) != *fence {
                        return Err(PrototypeError::Corrupt("checkpoint child fence mismatch"));
                    }
                    if *key < page_min(&page) {
                        return Ok(None);
                    }
                }
            }
        }
    }

    fn page_after(
        &mut self,
        after: Option<[u8; KEY_SIZE]>,
        limit: usize,
    ) -> Result<(Vec<Entry>, usize), PrototypeError> {
        if limit == 0 || limit > 512 {
            return Err(PrototypeError::Corrupt("invalid prototype page size"));
        }
        let mut scanner = PageScanner {
            file: &mut self.file,
            header: self.header,
            after,
            limit,
            items: Vec::with_capacity(limit),
            stats: ReadStats::default(),
        };
        scanner.walk(self.header.root_page, 0)?;
        Ok((scanner.items, scanner.stats.pages))
    }
}

#[derive(Clone, Copy)]
struct Summary {
    min: Option<[u8; KEY_SIZE]>,
    max: Option<[u8; KEY_SIZE]>,
    count: u64,
}

fn validate_node(
    file: &mut File,
    header: Header,
    page_no: u64,
    path: &mut Vec<u64>,
    stats: &mut ReadStats,
) -> Result<Summary, PrototypeError> {
    if path.len() >= 32 || path.contains(&page_no) {
        return Err(PrototypeError::Corrupt(
            "checkpoint tree cycle or excessive depth",
        ));
    }
    path.push(page_no);
    let page = read_page(file, header, page_no, stats)?;
    let summary = match page {
        Page::Leaf {
            min, max, entries, ..
        } => {
            if entries.is_empty() {
                Summary {
                    min: None,
                    max: None,
                    count: 0,
                }
            } else {
                Summary {
                    min: Some(min),
                    max: Some(max),
                    count: entries.len() as u64,
                }
            }
        }
        Page::Internal {
            min, max, children, ..
        } => {
            if children.is_empty() {
                return Err(PrototypeError::Corrupt("empty checkpoint internal page"));
            }
            let mut count = 0u64;
            let mut first = None;
            let mut previous_max = None;
            for (fence, child_no) in children {
                let child = validate_node(file, header, child_no, path, stats)?;
                let (Some(child_min), Some(child_max)) = (child.min, child.max) else {
                    return Err(PrototypeError::Corrupt("empty child in internal page"));
                };
                if child_max != fence || previous_max.is_some_and(|last| last >= child_min) {
                    return Err(PrototypeError::Corrupt("checkpoint child ranges overlap"));
                }
                first.get_or_insert(child_min);
                previous_max = Some(child_max);
                count = count
                    .checked_add(child.count)
                    .ok_or(PrototypeError::Corrupt("entry count overflow"))?;
            }
            if first != Some(min) || previous_max != Some(max) {
                return Err(PrototypeError::Corrupt(
                    "checkpoint internal fences mismatch",
                ));
            }
            Summary {
                min: Some(min),
                max: Some(max),
                count,
            }
        }
    };
    path.pop();
    Ok(summary)
}

impl PageScanner<'_> {
    fn walk(&mut self, page_no: u64, depth: usize) -> Result<(), PrototypeError> {
        if self.items.len() >= self.limit {
            return Ok(());
        }
        if depth >= 32 {
            return Err(PrototypeError::Corrupt("checkpoint tree is too deep"));
        }
        match read_page(self.file, self.header, page_no, &mut self.stats)? {
            Page::Leaf { entries, .. } => {
                for entry in entries {
                    if self.after.is_none_or(|key| entry.key > key) {
                        self.items.push(entry);
                        if self.items.len() == self.limit {
                            break;
                        }
                    }
                }
            }
            Page::Internal { children, .. } => {
                for (fence, child_no) in children {
                    if self.after.is_some_and(|key| fence <= key) {
                        continue;
                    }
                    self.walk(child_no, depth + 1)?;
                    if self.items.len() >= self.limit {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

fn page_min(page: &Page) -> [u8; KEY_SIZE] {
    match page {
        Page::Leaf { min, .. } | Page::Internal { min, .. } => *min,
    }
}

fn page_max(page: &Page) -> [u8; KEY_SIZE] {
    match page {
        Page::Leaf { max, .. } | Page::Internal { max, .. } => *max,
    }
}

fn read_page(
    file: &mut File,
    header: Header,
    page_no: u64,
    stats: &mut ReadStats,
) -> Result<Page, PrototypeError> {
    let offset = page_offset(page_no)?;
    let end = offset
        .checked_add(PAGE_SIZE as u64)
        .ok_or(PrototypeError::Corrupt("checkpoint page offset overflow"))?;
    if offset < aligned_page_start(header.log_end)? || end > header.committed_end {
        return Err(PrototypeError::Corrupt(
            "checkpoint page is outside committed bounds",
        ));
    }
    let mut bytes = [0u8; PAGE_SIZE];
    file.seek(SeekFrom::Start(offset))?;
    file.read_exact(&mut bytes)?;
    stats.pages += 1;
    if &bytes[..4] != PAGE_MAGIC {
        return Err(PrototypeError::Corrupt("bad checkpoint page magic"));
    }
    let version = u16::from_le_bytes(bytes[4..6].try_into().unwrap());
    if version != VERSION as u16 {
        return Err(PrototypeError::IncompatibleVersion(version as u32));
    }
    let expected_crc = u32::from_le_bytes(
        bytes[PAGE_CRC_OFFSET..PAGE_CRC_OFFSET + 4]
            .try_into()
            .unwrap(),
    );
    let mut checked = bytes;
    checked[PAGE_CRC_OFFSET..PAGE_CRC_OFFSET + 4].fill(0);
    if crc32(&checked) != expected_crc {
        return Err(PrototypeError::Corrupt("checkpoint page checksum mismatch"));
    }
    let kind = bytes[6];
    let count = u16::from_le_bytes(bytes[8..10].try_into().unwrap()) as usize;
    let generation = u64::from_le_bytes(bytes[10..18].try_into().unwrap());
    let min: [u8; KEY_SIZE] = bytes[18..34].try_into().unwrap();
    let max: [u8; KEY_SIZE] = bytes[34..50].try_into().unwrap();
    if generation > header.generation
        || bytes[7] != 0
        || bytes[54..PAGE_HEADER_SIZE].iter().any(|b| *b != 0)
    {
        return Err(PrototypeError::Corrupt("invalid checkpoint page metadata"));
    }
    match kind {
        1 if count <= LEAF_CAPACITY => {
            let mut entries = Vec::with_capacity(count);
            let mut previous = None;
            for index in 0..count {
                let start = PAGE_HEADER_SIZE + index * 32;
                let key: [u8; KEY_SIZE] = bytes[start..start + KEY_SIZE].try_into().unwrap();
                if previous.is_some_and(|prior| prior >= key) {
                    return Err(PrototypeError::Corrupt("leaf keys are not ordered"));
                }
                previous = Some(key);
                entries.push(Entry {
                    key,
                    locator: Locator {
                        frame_offset: u64::from_le_bytes(
                            bytes[start + 16..start + 24].try_into().unwrap(),
                        ),
                        generation: u64::from_le_bytes(
                            bytes[start + 24..start + 32].try_into().unwrap(),
                        ),
                    },
                });
                let locator = entries.last().unwrap().locator;
                if locator.frame_offset < HEADER_AREA
                    || locator.frame_offset >= header.log_end
                    || locator.generation > header.generation
                {
                    return Err(PrototypeError::Corrupt("invalid checkpoint frame locator"));
                }
            }
            if (count == 0 && (min != [0; KEY_SIZE] || max != [0; KEY_SIZE]))
                || (count > 0 && (entries[0].key != min || entries[count - 1].key != max))
            {
                return Err(PrototypeError::Corrupt("leaf key fences mismatch"));
            }
            Ok(Page::Leaf { min, max, entries })
        }
        2 if (1..=INTERNAL_CAPACITY).contains(&count) => {
            let mut children = Vec::with_capacity(count);
            let mut previous = None;
            for index in 0..count {
                let start = PAGE_HEADER_SIZE + index * 24;
                let fence: [u8; KEY_SIZE] = bytes[start..start + KEY_SIZE].try_into().unwrap();
                if previous.is_some_and(|prior| prior >= fence) {
                    return Err(PrototypeError::Corrupt("internal fences are not ordered"));
                }
                previous = Some(fence);
                children.push((
                    fence,
                    u64::from_le_bytes(bytes[start + KEY_SIZE..start + 24].try_into().unwrap()),
                ));
            }
            if children.first().is_none_or(|(first, _)| *first < min)
                || children.last().is_none_or(|(last, _)| *last != max)
            {
                return Err(PrototypeError::Corrupt("internal key fences mismatch"));
            }
            Ok(Page::Internal { min, max, children })
        }
        _ => Err(PrototypeError::Corrupt(
            "unknown checkpoint page kind or size",
        )),
    }
}

fn build_snapshot(
    file: &mut File,
    generation: u64,
    log_end: u64,
    entries: impl IntoIterator<Item = Entry>,
) -> Result<Header, PrototypeError> {
    let len = file.metadata()?.len();
    if len < HEADER_AREA || !(len - HEADER_AREA).is_multiple_of(PAGE_SIZE as u64) {
        return Err(PrototypeError::Corrupt(
            "checkpoint append point is unaligned",
        ));
    }
    file.seek(SeekFrom::End(0))?;
    let mut levels = vec![Vec::with_capacity(INTERNAL_CAPACITY)];
    let mut pending = Vec::with_capacity(LEAF_CAPACITY);
    let mut previous = None;
    let mut entry_count = 0u64;
    for entry in entries {
        if previous.is_some_and(|key| key >= entry.key) {
            return Err(PrototypeError::Corrupt(
                "builder input is not strictly ordered",
            ));
        }
        previous = Some(entry.key);
        pending.push(entry);
        entry_count += 1;
        if pending.len() == LEAF_CAPACITY {
            let leaf = write_leaf(file, generation, &pending)?;
            push_descriptor(file, generation, &mut levels, 0, leaf)?;
            pending.clear();
        }
    }
    if !pending.is_empty() || entry_count == 0 {
        let leaf = write_leaf(file, generation, &pending)?;
        push_descriptor(file, generation, &mut levels, 0, leaf)?;
    }
    let root = loop {
        let pending_descriptors: usize = levels.iter().map(Vec::len).sum();
        if pending_descriptors == 1 {
            break levels
                .iter_mut()
                .find_map(|level| level.pop())
                .ok_or(PrototypeError::Corrupt("checkpoint builder lost its root"))?;
        }
        if pending_descriptors == 0 {
            return Err(PrototypeError::Corrupt("checkpoint builder has no root"));
        }
        let level = levels
            .iter_mut()
            .position(|children| !children.is_empty())
            .ok_or(PrototypeError::Corrupt(
                "checkpoint builder has no pending level",
            ))?;
        let children = std::mem::take(&mut levels[level]);
        let parent = write_internal(file, generation, &children)?;
        push_descriptor(file, generation, &mut levels, level + 1, parent)?;
    };
    let committed_end = file.metadata()?.len();
    Ok(Header {
        generation,
        root_page: root.page,
        entry_count,
        log_end,
        committed_end,
    })
}

fn write_leaf(
    file: &mut File,
    generation: u64,
    entries: &[Entry],
) -> Result<Descriptor, PrototypeError> {
    if entries.len() > LEAF_CAPACITY {
        return Err(PrototypeError::Corrupt("leaf builder overflow"));
    }
    let min = entries.first().map_or([0; KEY_SIZE], |entry| entry.key);
    let max = entries.last().map_or([0; KEY_SIZE], |entry| entry.key);
    let mut bytes = new_page(1, entries.len(), generation, min, max)?;
    for (index, entry) in entries.iter().enumerate() {
        let start = PAGE_HEADER_SIZE + index * 32;
        bytes[start..start + KEY_SIZE].copy_from_slice(&entry.key);
        bytes[start + 16..start + 24].copy_from_slice(&entry.locator.frame_offset.to_le_bytes());
        bytes[start + 24..start + 32].copy_from_slice(&entry.locator.generation.to_le_bytes());
    }
    append_page(file, &mut bytes, min, max)
}

fn write_internal(
    file: &mut File,
    generation: u64,
    children: &[Descriptor],
) -> Result<Descriptor, PrototypeError> {
    if !(1..=INTERNAL_CAPACITY).contains(&children.len()) {
        return Err(PrototypeError::Corrupt("internal builder size is invalid"));
    }
    let min = children[0].min;
    let max = children.last().unwrap().max;
    let mut bytes = new_page(2, children.len(), generation, min, max)?;
    for (index, child) in children.iter().enumerate() {
        let start = PAGE_HEADER_SIZE + index * 24;
        bytes[start..start + KEY_SIZE].copy_from_slice(&child.max);
        bytes[start + KEY_SIZE..start + 24].copy_from_slice(&child.page.to_le_bytes());
    }
    append_page(file, &mut bytes, min, max)
}

fn push_descriptor(
    file: &mut File,
    generation: u64,
    levels: &mut Vec<Vec<Descriptor>>,
    level: usize,
    descriptor: Descriptor,
) -> Result<(), PrototypeError> {
    if level >= 32 {
        return Err(PrototypeError::Corrupt("checkpoint tree is too deep"));
    }
    while levels.len() <= level {
        levels.push(Vec::with_capacity(INTERNAL_CAPACITY));
    }
    levels[level].push(descriptor);
    if levels[level].len() == INTERNAL_CAPACITY {
        let children = std::mem::take(&mut levels[level]);
        let parent = write_internal(file, generation, &children)?;
        push_descriptor(file, generation, levels, level + 1, parent)?;
    }
    Ok(())
}

fn new_page(
    kind: u8,
    count: usize,
    generation: u64,
    min: [u8; KEY_SIZE],
    max: [u8; KEY_SIZE],
) -> Result<[u8; PAGE_SIZE], PrototypeError> {
    let count = u16::try_from(count).map_err(|_| PrototypeError::Corrupt("page count overflow"))?;
    let mut bytes = [0u8; PAGE_SIZE];
    bytes[..4].copy_from_slice(PAGE_MAGIC);
    bytes[4..6].copy_from_slice(&(VERSION as u16).to_le_bytes());
    bytes[6] = kind;
    bytes[8..10].copy_from_slice(&count.to_le_bytes());
    bytes[10..18].copy_from_slice(&generation.to_le_bytes());
    bytes[18..34].copy_from_slice(&min);
    bytes[34..50].copy_from_slice(&max);
    Ok(bytes)
}

fn append_page(
    file: &mut File,
    bytes: &mut [u8; PAGE_SIZE],
    min: [u8; KEY_SIZE],
    max: [u8; KEY_SIZE],
) -> Result<Descriptor, PrototypeError> {
    let offset = file.seek(SeekFrom::End(0))?;
    if offset < PAGE_START || !(offset - PAGE_START).is_multiple_of(PAGE_SIZE as u64) {
        return Err(PrototypeError::Corrupt(
            "checkpoint page offset is unaligned",
        ));
    }
    let page = (offset - PAGE_START) / PAGE_SIZE as u64;
    let checksum = crc32(bytes);
    bytes[PAGE_CRC_OFFSET..PAGE_CRC_OFFSET + 4].copy_from_slice(&checksum.to_le_bytes());
    file.write_all(bytes)?;
    Ok(Descriptor { min, max, page })
}

fn initialize(path: &Path) -> Result<(), PrototypeError> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .read(true)
        .write(true)
        .open(path)?;
    file.set_len(HEADER_AREA)?;
    let header = build_snapshot(&mut file, 0, HEADER_AREA, std::iter::empty())?;
    file.sync_data()?;
    write_header(&mut file, 0, header)?;
    write_header(&mut file, HEADER_SIZE, header)?;
    Ok(())
}

fn update(
    path: &Path,
    generation: u64,
    log_end: u64,
    entries: impl IntoIterator<Item = Entry>,
    fault: FaultPoint,
) -> Result<(), PrototypeError> {
    let previous = Checkpoint::open(path)?;
    if previous.header.generation.checked_add(1) != Some(generation) {
        return Err(PrototypeError::Corrupt(
            "non-contiguous checkpoint generation",
        ));
    }
    let previous_end = previous.header.committed_end;
    drop(previous);
    let mut file = OpenOptions::new().read(true).write(true).open(path)?;
    // Discard only bytes beyond the selected, verified root before appending.
    file.set_len(previous_end)?;
    let page_start = aligned_page_start(log_end)?;
    if file.metadata()?.len() < page_start {
        file.set_len(page_start)?;
    }
    let header = build_snapshot(&mut file, generation, log_end, entries)?;
    file.sync_data()?;
    if matches!(fault, FaultPoint::BeforeHeader) {
        return Err(PrototypeError::Injected);
    }
    let first_slot = generation % 2 * HEADER_SIZE;
    let second_slot = if first_slot == 0 { HEADER_SIZE } else { 0 };
    let encoded = encode_header(header);
    match fault {
        FaultPoint::TornFirstHeader => {
            file.seek(SeekFrom::Start(first_slot))?;
            file.write_all(&encoded[..56])?;
            file.sync_all()?;
            return Err(PrototypeError::Injected);
        }
        _ => write_header(&mut file, first_slot, header)?,
    }
    if matches!(fault, FaultPoint::AfterFirstHeaderSync) {
        return Err(PrototypeError::Injected);
    }
    if matches!(fault, FaultPoint::TornSecondHeader) {
        file.seek(SeekFrom::Start(second_slot))?;
        file.write_all(&encoded[..56])?;
        file.sync_all()?;
        return Err(PrototypeError::Injected);
    }
    write_header(&mut file, second_slot, header)
}

fn encode_header(header: Header) -> [u8; PAGE_SIZE] {
    let mut bytes = [0u8; PAGE_SIZE];
    bytes[..8].copy_from_slice(HEADER_MAGIC);
    bytes[8..12].copy_from_slice(&VERSION.to_le_bytes());
    bytes[12..16].copy_from_slice(&(PAGE_SIZE as u32).to_le_bytes());
    bytes[16..24].copy_from_slice(&header.generation.to_le_bytes());
    bytes[24..32].copy_from_slice(&header.root_page.to_le_bytes());
    bytes[32..40].copy_from_slice(&header.entry_count.to_le_bytes());
    bytes[40..48].copy_from_slice(&header.log_end.to_le_bytes());
    bytes[48..56].copy_from_slice(&header.committed_end.to_le_bytes());
    let checksum = crc32(&bytes);
    bytes[56..60].copy_from_slice(&checksum.to_le_bytes());
    bytes
}

fn write_header(file: &mut File, slot: u64, header: Header) -> Result<(), PrototypeError> {
    file.seek(SeekFrom::Start(slot))?;
    file.write_all(&encode_header(header))?;
    file.sync_all()?;
    Ok(())
}

fn read_header(file: &mut File, slot: u64) -> Result<Option<Header>, PrototypeError> {
    let mut bytes = [0u8; PAGE_SIZE];
    file.seek(SeekFrom::Start(slot))?;
    file.read_exact(&mut bytes)?;
    if &bytes[..8] != HEADER_MAGIC {
        return Ok(None);
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != VERSION {
        return Err(PrototypeError::IncompatibleVersion(version));
    }
    if u32::from_le_bytes(bytes[12..16].try_into().unwrap()) != PAGE_SIZE as u32 {
        return Err(PrototypeError::Corrupt("unsupported prototype page size"));
    }
    let expected = u32::from_le_bytes(bytes[56..60].try_into().unwrap());
    bytes[56..60].fill(0);
    if crc32(&bytes) != expected {
        return Ok(None);
    }
    if bytes[60..].iter().any(|byte| *byte != 0) {
        return Err(PrototypeError::Corrupt(
            "unsupported prototype header flags",
        ));
    }
    Ok(Some(Header {
        generation: u64::from_le_bytes(bytes[16..24].try_into().unwrap()),
        root_page: u64::from_le_bytes(bytes[24..32].try_into().unwrap()),
        entry_count: u64::from_le_bytes(bytes[32..40].try_into().unwrap()),
        log_end: u64::from_le_bytes(bytes[40..48].try_into().unwrap()),
        committed_end: u64::from_le_bytes(bytes[48..56].try_into().unwrap()),
    }))
}

fn validate_header_bounds(header: Header, physical_len: u64) -> Result<(), PrototypeError> {
    if header.committed_end < HEADER_AREA
        || header.committed_end > physical_len
        || !(header.committed_end - HEADER_AREA).is_multiple_of(PAGE_SIZE as u64)
        || header.log_end < HEADER_AREA
        || header.log_end > header.committed_end
    {
        return Err(PrototypeError::Corrupt(
            "invalid checkpoint committed bounds",
        ));
    }
    let page_count = (header.committed_end - HEADER_AREA) / PAGE_SIZE as u64;
    if header.root_page >= page_count
        || page_offset(header.root_page)? < aligned_page_start(header.log_end)?
    {
        return Err(PrototypeError::Corrupt("checkpoint root is out of bounds"));
    }
    Ok(())
}

fn page_offset(page: u64) -> Result<u64, PrototypeError> {
    PAGE_START
        .checked_add(
            page.checked_mul(PAGE_SIZE as u64)
                .ok_or(PrototypeError::Corrupt("checkpoint page number overflow"))?,
        )
        .ok_or(PrototypeError::Corrupt("checkpoint page offset overflow"))
}

fn aligned_page_start(log_end: u64) -> Result<u64, PrototypeError> {
    if log_end < PAGE_START {
        return Err(PrototypeError::Corrupt("log end is before the data area"));
    }
    let pages = (log_end - PAGE_START).div_ceil(PAGE_SIZE as u64);
    PAGE_START
        .checked_add(
            pages
                .checked_mul(PAGE_SIZE as u64)
                .ok_or(PrototypeError::Corrupt("checkpoint alignment overflow"))?,
        )
        .ok_or(PrototypeError::Corrupt("checkpoint alignment overflow"))
}

fn generated_entries(count: usize, generation: u64) -> impl Iterator<Item = Entry> {
    (0..count).map(move |index| Entry {
        key: key(index as u64),
        locator: Locator {
            frame_offset: HEADER_AREA + (index as u64) * 32,
            generation,
        },
    })
}

fn key(value: u64) -> [u8; KEY_SIZE] {
    let mut key = [0; KEY_SIZE];
    key[8..].copy_from_slice(&value.to_be_bytes());
    key
}

fn test_path(label: &str) -> PathBuf {
    std::env::temp_dir().join(format!(
        "nx4-checkpoint-{label}-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

struct RemoveOnDrop(PathBuf);

impl Drop for RemoveOnDrop {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_base(path: &Path) {
        initialize(path).unwrap();
        update(
            path,
            1,
            HEADER_AREA + 32_000,
            generated_entries(1000, 1),
            FaultPoint::None,
        )
        .unwrap();
    }

    #[test]
    fn checkpoint_pages_exceed_volatile_limit_and_page_deterministically() {
        let path = test_path("large");
        let _remove = RemoveOnDrop(path.clone());
        initialize(&path).unwrap();
        let count = 300_000;
        let log_end = HEADER_AREA + (count as u64) * 32;
        update(
            &path,
            1,
            log_end,
            generated_entries(count, 1),
            FaultPoint::None,
        )
        .unwrap();

        let mut checkpoint = Checkpoint::open(&path).unwrap();
        assert_eq!(checkpoint.generation(), 1);
        assert_eq!(checkpoint.header.entry_count, count as u64);
        let wanted = key(275_321);
        assert_eq!(
            checkpoint.get(&wanted).unwrap(),
            Some(Locator {
                frame_offset: HEADER_AREA + 275_321 * 32,
                generation: 1,
            })
        );
        assert_eq!(checkpoint.get(&key(count as u64)).unwrap(), None);
        let (page, reads) = checkpoint.page_after(Some(key(199_999)), 512).unwrap();
        assert_eq!(page.len(), 512);
        assert_eq!(page.first().unwrap().key, key(200_000));
        assert_eq!(page.last().unwrap().key, key(200_511));
        assert!(reads <= 10, "first page read {reads} checkpoint pages");
    }

    #[test]
    fn uncommitted_or_torn_first_header_keeps_previous_root() {
        for fault in [FaultPoint::BeforeHeader, FaultPoint::TornFirstHeader] {
            let path = test_path("old-root");
            let _remove = RemoveOnDrop(path.clone());
            make_base(&path);
            assert!(matches!(
                update(
                    &path,
                    2,
                    HEADER_AREA + 64_000,
                    generated_entries(2000, 2),
                    fault
                ),
                Err(PrototypeError::Injected)
            ));
            let mut checkpoint = Checkpoint::open(&path).unwrap();
            assert_eq!(checkpoint.generation(), 1);
            assert!(checkpoint.get(&key(1500)).unwrap().is_none());
            drop(checkpoint);
            update(
                &path,
                2,
                HEADER_AREA + 64_000,
                generated_entries(2000, 2),
                FaultPoint::None,
            )
            .unwrap();
            assert_eq!(Checkpoint::open(&path).unwrap().generation(), 2);
        }
    }

    #[test]
    fn synced_first_header_selects_complete_new_root_after_second_header_failure() {
        for fault in [
            FaultPoint::AfterFirstHeaderSync,
            FaultPoint::TornSecondHeader,
        ] {
            let path = test_path("new-root");
            let _remove = RemoveOnDrop(path.clone());
            make_base(&path);
            assert!(matches!(
                update(
                    &path,
                    2,
                    HEADER_AREA + 64_000,
                    generated_entries(2000, 2),
                    fault
                ),
                Err(PrototypeError::Injected)
            ));
            let mut checkpoint = Checkpoint::open(&path).unwrap();
            assert_eq!(checkpoint.generation(), 2);
            assert_eq!(
                checkpoint.get(&key(1500)).unwrap(),
                Some(Locator {
                    frame_offset: HEADER_AREA + 1500 * 32,
                    generation: 2,
                })
            );
        }
    }

    #[test]
    fn damaged_selected_root_fails_closed_instead_of_falling_back() {
        let path = test_path("root-corrupt");
        let _remove = RemoveOnDrop(path.clone());
        make_base(&path);
        update(
            &path,
            2,
            HEADER_AREA + 64_000,
            generated_entries(2000, 2),
            FaultPoint::None,
        )
        .unwrap();
        let checkpoint = Checkpoint::open(&path).unwrap();
        let root_offset = page_offset(checkpoint.header.root_page).unwrap();
        drop(checkpoint);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.seek(SeekFrom::Start(root_offset + PAGE_HEADER_SIZE as u64))
            .unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Checkpoint::open(&path),
            Err(PrototypeError::Corrupt("checkpoint page checksum mismatch"))
        ));
    }

    #[test]
    fn damaged_non_root_leaf_fails_full_checkpoint_validation() {
        let path = test_path("leaf-corrupt");
        let _remove = RemoveOnDrop(path.clone());
        initialize(&path).unwrap();
        let log_end = HEADER_AREA + 1000 * 32;
        update(
            &path,
            1,
            log_end,
            generated_entries(1000, 1),
            FaultPoint::None,
        )
        .unwrap();
        let leaf_offset = aligned_page_start(log_end).unwrap();
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        file.seek(SeekFrom::Start(leaf_offset + PAGE_HEADER_SIZE as u64))
            .unwrap();
        file.write_all(&[0xff]).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Checkpoint::open(&path),
            Err(PrototypeError::Corrupt("checkpoint page checksum mismatch"))
        ));
    }

    #[test]
    fn unknown_header_version_is_not_treated_as_an_older_checkpoint() {
        let path = test_path("unknown-version");
        let _remove = RemoveOnDrop(path.clone());
        make_base(&path);
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&path)
            .unwrap();
        let mut bytes = encode_header(Header {
            generation: 2,
            root_page: 0,
            entry_count: 0,
            log_end: HEADER_AREA,
            committed_end: HEADER_AREA + PAGE_SIZE as u64,
        });
        bytes[8..12].copy_from_slice(&99u32.to_le_bytes());
        bytes[56..60].fill(0);
        let checksum = crc32(&bytes);
        bytes[56..60].copy_from_slice(&checksum.to_le_bytes());
        file.seek(SeekFrom::Start(0)).unwrap();
        file.write_all(&bytes).unwrap();
        file.sync_all().unwrap();
        assert!(matches!(
            Checkpoint::open(&path),
            Err(PrototypeError::IncompatibleVersion(99))
        ));
    }

    #[test]
    fn committed_page_truncation_fails_closed() {
        let path = test_path("truncated");
        let _remove = RemoveOnDrop(path.clone());
        make_base(&path);
        let checkpoint = Checkpoint::open(&path).unwrap();
        let root_offset = page_offset(checkpoint.header.root_page).unwrap();
        drop(checkpoint);
        let file = OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(root_offset + 100).unwrap();
        assert!(matches!(
            Checkpoint::open(&path),
            Err(PrototypeError::Corrupt(
                "invalid checkpoint committed bounds"
            ))
        ));
    }
}
