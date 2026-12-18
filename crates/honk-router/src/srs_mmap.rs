//! `SRSM` read-only memory-mapped binary rule-set cache format
//! (mirroring `sing-box` `common/srs/mmap.go`).
//!
//! Layout (all multi-byte integers little-endian, 8-byte aligned sections):
//! - Header (40 bytes):
//!   - `[0..4]`: magic `b"SRSM"`
//!   - `[4..8]`: format version (`u32 = 1`)
//!   - `[8..16]`: `.srs` schema version (`u64`, `1..=4`)
//!   - `[16..24]`: `rules_length` (`u64`)
//!   - `[24..32]`: `blob_table_offset` (`u64`, 8-byte aligned)
//!   - `[32..40]`: `blob_count` (`u64`)
//! - Rules payload `[40 .. 40 + rules_length]`: headless rules with succinct
//!   domain tries and IP sets replaced by `uvarint` blob indices
//! - Zero padding up to `blob_table_offset`
//! - Blob table `[blob_table_offset .. blob_table_offset + blob_count * 24]`:
//!   each entry is `(kind: u64, offset: u64, length: u64)`
//! - Aligned blobs (`BLOB_KIND_SUCCINCT = 1`, `BLOB_KIND_IPSET = 2`)

use std::io::Write as _;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use anyhow::{Context, Result, bail};

use crate::srs::{
    AdGuardDomainMatcher, BinCursor, SRS_MAX_VERSION, SrsBlobSink, SrsBlobSource, SrsIpSet,
    SrsRuleSet, SuccinctDomainMatcher, SuccinctSet, decode_rules_with_blobs,
    encode_rules_with_blobs, write_uvarint,
};

/// Magic bytes for `SRSM` mmap cache files.
pub const SRSM_MAGIC: [u8; 4] = *b"SRSM";
/// Current `SRSM` format version.
pub const SRSM_FORMAT_VERSION: u32 = 1;

const SRSM_HEADER_SIZE: usize = 40;
const SRSM_BLOB_ENTRY_SIZE: usize = 24;
const BLOB_KIND_SUCCINCT: u64 = 1;
const BLOB_KIND_IPSET: u64 = 2;
/// Upper bound on mapped `.srsm` file size (128 MiB) to reject pathological files.
const MAX_SRSM_FILE_BYTES: usize = 128 * 1024 * 1024;

static TMP_COUNTER: AtomicU64 = AtomicU64::new(1);

#[inline]
const fn align8(offset: usize) -> usize {
    (offset + 7) & !7
}

#[inline]
fn read_u32_le(slice: &[u8], offset: usize, ctx: &str) -> Result<u32> {
    let bytes = slice
        .get(offset..offset + 4)
        .ok_or_else(|| anyhow::anyhow!("truncated SRSM {ctx}"))?;
    let arr: [u8; 4] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid SRSM {ctx}"))?;
    Ok(u32::from_le_bytes(arr))
}

#[inline]
fn read_u64_le(slice: &[u8], offset: usize, ctx: &str) -> Result<u64> {
    let bytes = slice
        .get(offset..offset + 8)
        .ok_or_else(|| anyhow::anyhow!("truncated SRSM {ctx}"))?;
    let arr: [u8; 8] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid SRSM {ctx}"))?;
    Ok(u64::from_le_bytes(arr))
}

#[inline]
fn read_u128_le(slice: &[u8], offset: usize, ctx: &str) -> Result<u128> {
    let bytes = slice
        .get(offset..offset + 16)
        .ok_or_else(|| anyhow::anyhow!("truncated SRSM {ctx}"))?;
    let arr: [u8; 16] = bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("invalid SRSM {ctx}"))?;
    Ok(u128::from_le_bytes(arr))
}

fn checked_section<'a>(
    data: &'a [u8],
    offset: usize,
    length: usize,
    ctx: &str,
) -> Result<&'a [u8]> {
    if !offset.is_multiple_of(8) {
        bail!("unaligned SRSM {ctx} offset {offset}");
    }
    let end = offset
        .checked_add(length)
        .ok_or_else(|| anyhow::anyhow!("SRSM {ctx} offset overflow"))?;
    data.get(offset..end)
        .ok_or_else(|| anyhow::anyhow!("SRSM {ctx} section out of bounds"))
}

// ---------------------------------------------------------------------------
// Platform read-only mapping (`libc::mmap` on Unix, safe `Vec<u8>` fallback)
// ---------------------------------------------------------------------------

#[cfg(unix)]
struct MmapMapping {
    ptr: *const u8,
    len: usize,
}

#[cfg(unix)]
// SAFETY: `MmapMapping` holds an immutable `PROT_READ | MAP_PRIVATE` mapping
// owned exclusively until `Drop` unmaps it; sharing read-only slices across
// threads is sound.
unsafe impl Send for MmapMapping {}

#[cfg(unix)]
// SAFETY: Read-only mapping is never mutated after creation.
unsafe impl Sync for MmapMapping {}

#[cfg(unix)]
impl MmapMapping {
    fn open(path: &Path) -> Result<Self> {
        use std::os::fd::AsRawFd as _;

        let file = std::fs::File::open(path)
            .with_context(|| format!("open SRSM file {}", path.display()))?;
        let meta = file
            .metadata()
            .with_context(|| format!("stat SRSM file {}", path.display()))?;
        let len = usize::try_from(meta.len())
            .map_err(|_| anyhow::anyhow!("SRSM file size exceeds address space"))?;
        if len < SRSM_HEADER_SIZE {
            bail!("truncated SRSM file ({len} bytes)");
        }
        if len > MAX_SRSM_FILE_BYTES {
            bail!("SRSM file exceeds maximum size ({len} > {MAX_SRSM_FILE_BYTES})");
        }
        // SAFETY: `file` is a valid open descriptor and `len > 0` matches its size.
        // We request a read-only private mapping and verify `ptr != MAP_FAILED`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_READ,
                libc::MAP_PRIVATE,
                file.as_raw_fd(),
                0,
            )
        };
        if std::ptr::eq(ptr, libc::MAP_FAILED) {
            return Err(std::io::Error::last_os_error())
                .with_context(|| format!("mmap SRSM file {}", path.display()));
        }
        Ok(Self {
            ptr: ptr.cast::<u8>(),
            len,
        })
    }

    fn as_bytes(&self) -> &[u8] {
        // SAFETY: `self.ptr` is a valid read-only mapping of `self.len` bytes
        // for the entire lifetime of `self`.
        unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
    }
}

#[cfg(unix)]
impl Drop for MmapMapping {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` and `self.len` come from a successful `libc::mmap`.
        unsafe {
            let _ = libc::munmap(self.ptr.cast::<libc::c_void>().cast_mut(), self.len);
        }
    }
}

#[cfg(not(unix))]
struct MmapMapping(Vec<u8>);

#[cfg(not(unix))]
impl MmapMapping {
    fn open(path: &Path) -> Result<Self> {
        let meta = std::fs::metadata(path)
            .with_context(|| format!("stat SRSM file {}", path.display()))?;
        let len = usize::try_from(meta.len())
            .map_err(|_| anyhow::anyhow!("SRSM file size exceeds address space"))?;
        if len < SRSM_HEADER_SIZE {
            bail!("truncated SRSM file ({len} bytes)");
        }
        if len > MAX_SRSM_FILE_BYTES {
            bail!("SRSM file exceeds maximum size ({len} > {MAX_SRSM_FILE_BYTES})");
        }
        let bytes =
            std::fs::read(path).with_context(|| format!("read SRSM file {}", path.display()))?;
        if bytes.len() < SRSM_HEADER_SIZE {
            bail!("truncated SRSM file ({} bytes)", bytes.len());
        }
        Ok(Self(bytes))
    }

    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

// ---------------------------------------------------------------------------
// Writer (`write_srsm`)
// ---------------------------------------------------------------------------

enum OutBlob {
    Succinct(SuccinctSet),
    IpSet(SrsIpSet),
}

impl OutBlob {
    fn kind(&self) -> u64 {
        match self {
            Self::Succinct(_) => BLOB_KIND_SUCCINCT,
            Self::IpSet(_) => BLOB_KIND_IPSET,
        }
    }

    fn encoded_len(&self) -> usize {
        match self {
            Self::Succinct(set) => {
                40 + set.leaves.len() * 8
                    + set.label_bitmap.len() * 8
                    + align8(set.labels.len())
                    + align8(set.ranks.len() * 4)
                    + align8(set.selects.len() * 4)
            }
            Self::IpSet(set) => 16 + set.ranges_v4().len() * 8 + set.ranges_v6().len() * 32,
        }
    }

    fn encode_into(&self, out: &mut Vec<u8>) {
        match self {
            Self::Succinct(set) => {
                out.extend_from_slice(&(set.leaves.len() as u64).to_le_bytes());
                out.extend_from_slice(&(set.label_bitmap.len() as u64).to_le_bytes());
                out.extend_from_slice(&(set.labels.len() as u64).to_le_bytes());
                out.extend_from_slice(&(set.ranks.len() as u64).to_le_bytes());
                out.extend_from_slice(&(set.selects.len() as u64).to_le_bytes());
                for &word in &set.leaves {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                for &word in &set.label_bitmap {
                    out.extend_from_slice(&word.to_le_bytes());
                }
                out.extend_from_slice(&set.labels);
                pad_to_8(out);
                for &rank in &set.ranks {
                    out.extend_from_slice(&rank.to_le_bytes());
                }
                pad_to_8(out);
                for &sel in &set.selects {
                    out.extend_from_slice(&sel.to_le_bytes());
                }
                pad_to_8(out);
            }
            Self::IpSet(set) => {
                out.extend_from_slice(&(set.ranges_v4().len() as u64).to_le_bytes());
                out.extend_from_slice(&(set.ranges_v6().len() as u64).to_le_bytes());
                for &(from, to) in set.ranges_v4() {
                    out.extend_from_slice(&from.to_le_bytes());
                    out.extend_from_slice(&to.to_le_bytes());
                }
                for &(from, to) in set.ranges_v6() {
                    out.extend_from_slice(&from.to_le_bytes());
                    out.extend_from_slice(&to.to_le_bytes());
                }
            }
        }
    }
}

fn pad_to_8(out: &mut Vec<u8>) {
    let rem = out.len() & 7;
    if rem != 0 {
        out.resize(out.len() + (8 - rem), 0);
    }
}

#[derive(Default)]
struct MmapBlobSink {
    blobs: Vec<OutBlob>,
}

impl SrsBlobSink for MmapBlobSink {
    fn write_domain_matcher(&mut self, out: &mut Vec<u8>, matcher: &SuccinctDomainMatcher) {
        let idx = self.blobs.len() as u64;
        self.blobs
            .push(OutBlob::Succinct(matcher.succinct_set().clone()));
        write_uvarint(out, idx);
    }

    fn write_adguard_matcher(&mut self, out: &mut Vec<u8>, matcher: &AdGuardDomainMatcher) {
        let idx = self.blobs.len() as u64;
        self.blobs
            .push(OutBlob::Succinct(matcher.succinct_set().clone()));
        write_uvarint(out, idx);
    }

    fn write_ip_set(&mut self, out: &mut Vec<u8>, set: &SrsIpSet) {
        let idx = self.blobs.len() as u64;
        self.blobs.push(OutBlob::IpSet(set.clone()));
        write_uvarint(out, idx);
    }
}

/// Encode `set` into the `SRSM` binary mmap cache format.
pub fn encode_srsm(set: &SrsRuleSet) -> Result<Vec<u8>> {
    if set.version == 0 || set.version > SRS_MAX_VERSION {
        bail!("unsupported .srs version for SRSM cache: {}", set.version);
    }
    let mut rules_buf = Vec::new();
    let mut sink = MmapBlobSink::default();
    encode_rules_with_blobs(&mut rules_buf, &set.rules, &mut sink)?;

    let rules_len = rules_buf.len();
    let blob_table_offset = align8(SRSM_HEADER_SIZE + rules_len);
    let blob_table_len = sink.blobs.len() * SRSM_BLOB_ENTRY_SIZE;
    let total_blobs_len: usize = sink.blobs.iter().map(OutBlob::encoded_len).sum();
    let total_size = blob_table_offset + blob_table_len + total_blobs_len;

    let mut out = Vec::with_capacity(total_size);
    // Header (40 bytes)
    out.extend_from_slice(&SRSM_MAGIC);
    out.extend_from_slice(&SRSM_FORMAT_VERSION.to_le_bytes());
    out.extend_from_slice(&u64::from(set.version).to_le_bytes());
    out.extend_from_slice(&(rules_len as u64).to_le_bytes());
    out.extend_from_slice(&(blob_table_offset as u64).to_le_bytes());
    out.extend_from_slice(&(sink.blobs.len() as u64).to_le_bytes());
    debug_assert_eq!(out.len(), SRSM_HEADER_SIZE);

    // Rules payload + alignment padding
    out.extend_from_slice(&rules_buf);
    out.resize(blob_table_offset, 0);

    // Blob table
    let mut blob_offset = blob_table_offset + blob_table_len;
    for blob in &sink.blobs {
        let length = blob.encoded_len();
        out.extend_from_slice(&blob.kind().to_le_bytes());
        out.extend_from_slice(&(blob_offset as u64).to_le_bytes());
        out.extend_from_slice(&(length as u64).to_le_bytes());
        blob_offset += length;
    }

    // Blobs
    for blob in &sink.blobs {
        blob.encode_into(&mut out);
    }
    debug_assert_eq!(out.len(), total_size);
    Ok(out)
}

/// Atomically serialize `set` into an `SRSM` mmap cache file at `path`
/// (writes to a sibling temporary file, syncs, and atomically renames).
pub fn write_srsm(path: &Path, set: &SrsRuleSet) -> Result<()> {
    let encoded = encode_srsm(set)?;
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    if !parent.as_os_str().is_empty() {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("create parent directory {}", parent.display()))?;
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ruleset");
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path: PathBuf = parent.join(format!(
        ".{file_name}.srsm.tmp.{}.{seq}",
        std::process::id()
    ));

    let write_res = (|| -> Result<()> {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .with_context(|| format!("create temporary SRSM file {}", tmp_path.display()))?;
        file.write_all(&encoded)
            .with_context(|| format!("write temporary SRSM file {}", tmp_path.display()))?;
        file.sync_all()
            .with_context(|| format!("sync temporary SRSM file {}", tmp_path.display()))?;
        drop(file);
        #[cfg(not(unix))]
        if path.exists() {
            let _ = std::fs::remove_file(path);
        }
        std::fs::rename(&tmp_path, path)
            .with_context(|| format!("rename SRSM file into {}", path.display()))?;
        Ok(())
    })();

    if write_res.is_err() {
        let _ = std::fs::remove_file(&tmp_path);
    }
    write_res
}

// ---------------------------------------------------------------------------
// Reader (`MmapRuleSet`)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct BlobDescriptor {
    kind: u64,
    offset: usize,
    length: usize,
}

/// Read-only memory-mapped `SRSM` rule-set cache.
pub struct MmapRuleSet {
    mapping: MmapMapping,
    srs_version: u8,
    rules_len: usize,
    blobs: Vec<BlobDescriptor>,
}

impl std::fmt::Debug for MmapRuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmapRuleSet")
            .field("len_bytes", &self.mapping.as_bytes().len())
            .field("srs_version", &self.srs_version)
            .field("blob_count", &self.blobs.len())
            .finish()
    }
}

impl MmapRuleSet {
    /// Open and validate an `SRSM` file on disk. Fails closed on any truncated,
    /// misaligned, or corrupted header/table/blob section.
    pub fn open(path: &Path) -> Result<Self> {
        let mapping = MmapMapping::open(path)?;
        let data = mapping.as_bytes();
        let magic = data
            .get(0..4)
            .ok_or_else(|| anyhow::anyhow!("truncated SRSM header"))?;
        if magic != SRSM_MAGIC {
            bail!("invalid SRSM magic header");
        }
        let format_version = read_u32_le(data, 4, "format version")?;
        if format_version != SRSM_FORMAT_VERSION {
            bail!("unsupported SRSM format version: {format_version}");
        }
        let raw_srs_version = read_u64_le(data, 8, "srs version")?;
        if raw_srs_version == 0 || raw_srs_version > u64::from(SRS_MAX_VERSION) {
            bail!("unsupported SRSM embedded .srs version: {raw_srs_version}");
        }
        let srs_version = raw_srs_version as u8;

        let rules_len = usize::try_from(read_u64_le(data, 16, "rules length")?)
            .map_err(|_| anyhow::anyhow!("SRSM rules length overflow"))?;
        let blob_table_offset = usize::try_from(read_u64_le(data, 24, "blob table offset")?)
            .map_err(|_| anyhow::anyhow!("SRSM blob table offset overflow"))?;
        let blob_count = usize::try_from(read_u64_le(data, 32, "blob count")?)
            .map_err(|_| anyhow::anyhow!("SRSM blob count overflow"))?;

        let _rules = checked_section(data, SRSM_HEADER_SIZE, rules_len, "rules")?;
        let rules_end = SRSM_HEADER_SIZE
            .checked_add(rules_len)
            .ok_or_else(|| anyhow::anyhow!("SRSM rules end overflow"))?;
        if blob_table_offset < align8(rules_end) {
            bail!("SRSM blob table overlaps rules payload");
        }
        let blob_table_len = blob_count
            .checked_mul(SRSM_BLOB_ENTRY_SIZE)
            .ok_or_else(|| anyhow::anyhow!("SRSM blob table length overflow"))?;
        let blob_table = checked_section(data, blob_table_offset, blob_table_len, "blob table")?;

        let mut blobs = Vec::with_capacity(blob_count.min(4096));
        for idx in 0..blob_count {
            let entry_off = idx * SRSM_BLOB_ENTRY_SIZE;
            let kind = read_u64_le(blob_table, entry_off, "blob kind")?;
            let offset = usize::try_from(read_u64_le(blob_table, entry_off + 8, "blob offset")?)
                .map_err(|_| anyhow::anyhow!("SRSM blob[{idx}] offset overflow"))?;
            let length = usize::try_from(read_u64_le(blob_table, entry_off + 16, "blob length")?)
                .map_err(|_| anyhow::anyhow!("SRSM blob[{idx}] length overflow"))?;
            let blob_bytes = checked_section(data, offset, length, "blob")?;
            validate_blob_layout(kind, blob_bytes)
                .with_context(|| format!("validate SRSM blob[{idx}]"))?;
            blobs.push(BlobDescriptor {
                kind,
                offset,
                length,
            });
        }

        Ok(Self {
            mapping,
            srs_version,
            rules_len,
            blobs,
        })
    }

    pub fn len_bytes(&self) -> usize {
        self.mapping.as_bytes().len()
    }

    pub fn srs_version(&self) -> u8 {
        self.srs_version
    }

    pub fn blob_count(&self) -> usize {
        self.blobs.len()
    }

    /// Decode the mapped `SRSM` file into a full [`SrsRuleSet`].
    pub fn to_rule_set(&self) -> Result<SrsRuleSet> {
        let data = self.mapping.as_bytes();
        let rules_slice = checked_section(data, SRSM_HEADER_SIZE, self.rules_len, "rules")?;
        let mut cursor = BinCursor::new(rules_slice);
        let mut source = MmapBlobSource {
            data,
            blobs: &self.blobs,
        };
        let rules = decode_rules_with_blobs(&mut cursor, &mut source)?;
        Ok(SrsRuleSet {
            version: self.srs_version,
            rules,
        })
    }

    /// Zero-copy binary search against a mapped `BLOB_KIND_IPSET` blob.
    pub fn matches_ip_blob(&self, blob_index: usize, ip: IpAddr) -> Result<bool> {
        let desc = self
            .blobs
            .get(blob_index)
            .ok_or_else(|| anyhow::anyhow!("SRSM blob index {blob_index} out of range"))?;
        if desc.kind != BLOB_KIND_IPSET {
            bail!("SRSM blob {blob_index} is not an IPSet blob");
        }
        let data = self.mapping.as_bytes();
        let blob = checked_section(data, desc.offset, desc.length, "ipset blob")?;
        let v4_len = usize::try_from(read_u64_le(blob, 0, "ipset v4 len")?)
            .map_err(|_| anyhow::anyhow!("ipset v4 len overflow"))?;
        let v6_len = usize::try_from(read_u64_le(blob, 8, "ipset v6 len")?)
            .map_err(|_| anyhow::anyhow!("ipset v6 len overflow"))?;
        match ip {
            IpAddr::V4(addr) => {
                let target = u32::from(addr);
                let mut lo = 0usize;
                let mut hi = v4_len;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let off = 16 + mid * 8;
                    let from = read_u32_le(blob, off, "v4 from")?;
                    if from <= target {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if lo == 0 {
                    return Ok(false);
                }
                let off = 16 + (lo - 1) * 8;
                let to = read_u32_le(blob, off + 4, "v4 to")?;
                Ok(target <= to)
            }
            IpAddr::V6(addr) => {
                let target = u128::from(addr);
                let base = 16 + v4_len * 8;
                let mut lo = 0usize;
                let mut hi = v6_len;
                while lo < hi {
                    let mid = lo + (hi - lo) / 2;
                    let off = base + mid * 32;
                    let from = read_u128_le(blob, off, "v6 from")?;
                    if from <= target {
                        lo = mid + 1;
                    } else {
                        hi = mid;
                    }
                }
                if lo == 0 {
                    return Ok(false);
                }
                let off = base + (lo - 1) * 32;
                let to = read_u128_le(blob, off + 16, "v6 to")?;
                Ok(target <= to)
            }
        }
    }
}

fn validate_blob_layout(kind: u64, blob: &[u8]) -> Result<()> {
    match kind {
        BLOB_KIND_SUCCINCT => {
            if blob.len() < 40 {
                bail!("truncated succinct blob header");
            }
            let leaves_len = usize::try_from(read_u64_le(blob, 0, "leaves_len")?)?;
            let bm_len = usize::try_from(read_u64_le(blob, 8, "label_bitmap_len")?)?;
            let labels_len = usize::try_from(read_u64_le(blob, 16, "labels_len")?)?;
            let ranks_len = usize::try_from(read_u64_le(blob, 24, "ranks_len")?)?;
            let selects_len = usize::try_from(read_u64_le(blob, 32, "selects_len")?)?;

            let expected = 40usize
                .checked_add(
                    leaves_len
                        .checked_mul(8)
                        .ok_or_else(|| anyhow::anyhow!("overflow"))?,
                )
                .and_then(|v| v.checked_add(bm_len.checked_mul(8)?))
                .and_then(|v| v.checked_add(align8(labels_len)))
                .and_then(|v| v.checked_add(align8(ranks_len.checked_mul(4)?)))
                .and_then(|v| v.checked_add(align8(selects_len.checked_mul(4)?)))
                .ok_or_else(|| anyhow::anyhow!("succinct blob size overflow"))?;
            if blob.len() != expected {
                bail!(
                    "succinct blob size mismatch (have {}, expected {expected})",
                    blob.len()
                );
            }
            Ok(())
        }
        BLOB_KIND_IPSET => {
            if blob.len() < 16 {
                bail!("truncated ipset blob header");
            }
            let v4_len = usize::try_from(read_u64_le(blob, 0, "v4_len")?)?;
            let v6_len = usize::try_from(read_u64_le(blob, 8, "v6_len")?)?;
            let expected = 16usize
                .checked_add(
                    v4_len
                        .checked_mul(8)
                        .ok_or_else(|| anyhow::anyhow!("overflow"))?,
                )
                .and_then(|v| v.checked_add(v6_len.checked_mul(32)?))
                .ok_or_else(|| anyhow::anyhow!("ipset blob size overflow"))?;
            if blob.len() != expected {
                bail!(
                    "ipset blob size mismatch (have {}, expected {expected})",
                    blob.len()
                );
            }
            Ok(())
        }
        other => bail!("unknown SRSM blob kind: {other}"),
    }
}

struct MmapBlobSource<'a> {
    data: &'a [u8],
    blobs: &'a [BlobDescriptor],
}

impl<'a> MmapBlobSource<'a> {
    fn blob_slice(&self, index: usize, expected_kind: u64) -> Result<&'a [u8]> {
        let desc = self
            .blobs
            .get(index)
            .ok_or_else(|| anyhow::anyhow!("SRSM blob index {index} out of bounds"))?;
        if desc.kind != expected_kind {
            bail!(
                "SRSM blob[{index}] kind mismatch (got {}, expected {expected_kind})",
                desc.kind
            );
        }
        checked_section(self.data, desc.offset, desc.length, "blob")
    }

    fn decode_succinct(&self, index: usize) -> Result<SuccinctSet> {
        let blob = self.blob_slice(index, BLOB_KIND_SUCCINCT)?;
        let leaves_len = usize::try_from(read_u64_le(blob, 0, "leaves_len")?)?;
        let bm_len = usize::try_from(read_u64_le(blob, 8, "label_bitmap_len")?)?;
        let labels_len = usize::try_from(read_u64_le(blob, 16, "labels_len")?)?;
        let ranks_len = usize::try_from(read_u64_le(blob, 24, "ranks_len")?)?;
        let selects_len = usize::try_from(read_u64_le(blob, 32, "selects_len")?)?;

        let mut pos = 40usize;
        let mut leaves = Vec::with_capacity(leaves_len);
        for _ in 0..leaves_len {
            leaves.push(read_u64_le(blob, pos, "leaf word")?);
            pos += 8;
        }
        let mut label_bitmap = Vec::with_capacity(bm_len);
        for _ in 0..bm_len {
            label_bitmap.push(read_u64_le(blob, pos, "bitmap word")?);
            pos += 8;
        }
        let labels = blob
            .get(pos..pos + labels_len)
            .ok_or_else(|| anyhow::anyhow!("truncated succinct labels"))?
            .to_vec();
        pos += align8(labels_len);
        let mut ranks = Vec::with_capacity(ranks_len);
        for _ in 0..ranks_len {
            ranks.push(read_u32_le(blob, pos, "rank")?);
            pos += 4;
        }
        pos = align8(pos);
        let mut selects = Vec::with_capacity(selects_len);
        for _ in 0..selects_len {
            selects.push(read_u32_le(blob, pos, "select")?);
            pos += 4;
        }
        SuccinctSet::from_validated_parts(leaves, label_bitmap, labels, ranks, selects)
    }

    fn decode_ip_set(&self, index: usize) -> Result<SrsIpSet> {
        let blob = self.blob_slice(index, BLOB_KIND_IPSET)?;
        let v4_len = usize::try_from(read_u64_le(blob, 0, "v4_len")?)?;
        let v6_len = usize::try_from(read_u64_le(blob, 8, "v6_len")?)?;
        let mut pos = 16usize;
        let mut v4 = Vec::with_capacity(v4_len);
        for _ in 0..v4_len {
            let from = read_u32_le(blob, pos, "v4 from")?;
            let to = read_u32_le(blob, pos + 4, "v4 to")?;
            v4.push((from, to));
            pos += 8;
        }
        let mut v6 = Vec::with_capacity(v6_len);
        for _ in 0..v6_len {
            let from = read_u128_le(blob, pos, "v6 from")?;
            let to = read_u128_le(blob, pos + 16, "v6 to")?;
            v6.push((from, to));
            pos += 32;
        }
        SrsIpSet::from_validated_ranges(v4, v6)
    }
}

impl SrsBlobSource for MmapBlobSource<'_> {
    fn read_domain_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<SuccinctDomainMatcher> {
        let index = cursor.read_uvarint_usize("SRSM domain blob index")?;
        Ok(SuccinctDomainMatcher::from_succinct_set(
            self.decode_succinct(index)?,
        ))
    }

    fn read_adguard_matcher(&mut self, cursor: &mut BinCursor<'_>) -> Result<AdGuardDomainMatcher> {
        let index = cursor.read_uvarint_usize("SRSM adguard blob index")?;
        Ok(AdGuardDomainMatcher::from_succinct_set(
            self.decode_succinct(index)?,
        ))
    }

    fn read_ip_set(&mut self, cursor: &mut BinCursor<'_>) -> Result<SrsIpSet> {
        let index = cursor.read_uvarint_usize("SRSM ipset blob index")?;
        self.decode_ip_set(index)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::srs::SrsMatchInput;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn sample_rule_set() -> SrsRuleSet {
        SrsRuleSet::from_source_json(
            r#"{
                "version": 3,
                "rules": [
                    {
                        "domain": ["exact.example.com"],
                        "domain_suffix": ["corp.internal", ".sub.test"],
                        "domain_keyword": ["metrics"]
                    },
                    {
                        "ip_cidr": ["10.20.0.0/16", "2001:db8:abcd::/48"]
                    },
                    {
                        "type": "logical",
                        "mode": "and",
                        "rules": [
                            { "network": ["tcp"] },
                            { "port": [443] }
                        ]
                    }
                ]
            }"#,
        )
        .expect("valid sample source rule-set")
    }

    #[test]
    fn srsm_write_open_round_trip_parity() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.srsm");
        let original = sample_rule_set();

        write_srsm(&path, &original).expect("write_srsm");
        let mapped = MmapRuleSet::open(&path).expect("MmapRuleSet::open");
        assert_eq!(mapped.srs_version(), original.version);
        assert_eq!(mapped.blob_count(), 2);
        assert!(mapped.len_bytes() >= SRSM_HEADER_SIZE);

        // Zero-copy IP blob lookup directly against the mmap.
        assert!(
            mapped
                .matches_ip_blob(1, IpAddr::V4(Ipv4Addr::new(10, 20, 1, 2)))
                .unwrap()
        );
        assert!(
            mapped
                .matches_ip_blob(
                    1,
                    IpAddr::V6("2001:db8:abcd::42".parse::<Ipv6Addr>().unwrap())
                )
                .unwrap()
        );
        assert!(
            !mapped
                .matches_ip_blob(1, IpAddr::V4(Ipv4Addr::new(10, 21, 0, 1)))
                .unwrap()
        );

        let decoded = mapped.to_rule_set().expect("to_rule_set");
        assert_eq!(decoded.metadata(), original.metadata());

        let cases = [
            SrsMatchInput {
                domain: Some("exact.example.com"),
                ..Default::default()
            },
            SrsMatchInput {
                domain: Some("api.corp.internal"),
                ..Default::default()
            },
            SrsMatchInput {
                domain: Some("a.sub.test"),
                ..Default::default()
            },
            SrsMatchInput {
                domain: Some("unmatched.org"),
                ..Default::default()
            },
            SrsMatchInput {
                dst_ip: Some(IpAddr::V4(Ipv4Addr::new(10, 20, 5, 6))),
                ..Default::default()
            },
            SrsMatchInput {
                dst_ip: Some(IpAddr::V6("2001:db8:abcd::1".parse().unwrap())),
                ..Default::default()
            },
            SrsMatchInput {
                network: Some("tcp"),
                dst_port: Some(443),
                ..Default::default()
            },
            SrsMatchInput {
                network: Some("udp"),
                dst_port: Some(443),
                ..Default::default()
            },
        ];
        for input in &cases {
            assert_eq!(decoded.matches(input), original.matches(input));
        }
    }

    #[test]
    fn srsm_rejects_corrupted_and_truncated_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("corrupt.srsm");
        let original = sample_rule_set();
        let valid_bytes = encode_srsm(&original).unwrap();

        // 1. Truncated header
        std::fs::write(&path, &valid_bytes[..16]).unwrap();
        assert!(MmapRuleSet::open(&path).is_err());

        // 2. Bad magic
        let mut bad_magic = valid_bytes.clone();
        bad_magic[0] = b'X';
        std::fs::write(&path, &bad_magic).unwrap();
        assert!(MmapRuleSet::open(&path).is_err());

        // 3. Unsupported format version
        let mut bad_ver = valid_bytes.clone();
        bad_ver[4..8].copy_from_slice(&99u32.to_le_bytes());
        std::fs::write(&path, &bad_ver).unwrap();
        assert!(MmapRuleSet::open(&path).is_err());

        // 4. Out-of-bounds blob table offset
        let mut bad_offset = valid_bytes.clone();
        bad_offset[24..32].copy_from_slice(&(valid_bytes.len() as u64 + 64).to_le_bytes());
        std::fs::write(&path, &bad_offset).unwrap();
        assert!(MmapRuleSet::open(&path).is_err());

        // 5. Truncated payload
        std::fs::write(&path, &valid_bytes[..valid_bytes.len() - 4]).unwrap();
        assert!(MmapRuleSet::open(&path).is_err());
    }
}
