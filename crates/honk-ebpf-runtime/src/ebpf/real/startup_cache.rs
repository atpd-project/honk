//! Best-effort local startup cache (`<data_dir>/state/ebpf-cache.bin`) for
//! deterministic per-boot kernel BTF offsets, object layout validation, and
//! probe outcomes (`PnameCaptureMode`, `bpf_redirect_peer`).

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::os::fd::AsRawFd as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::Path;

use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat, renameat};
use nix::sys::stat::{Mode, mkdirat};
use nix::unistd::unlinkat;
use sha2::{Digest as _, Sha256};

use super::process_name::{PnameCaptureMode, ProcessNameOffsets};
#[cfg(feature = "native-api")]
use super::receive_trace::ReceiveTraceOffsets;

const MAGIC: &[u8; 8] = b"HONKCAC1";
const CACHE_FILE: &str = "ebpf-cache.bin";
const STATE_DIR: &str = "state";
const RECORD_LEN: usize = 168;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct VmlinuxStat {
    dev: u64,
    ino: u64,
    size: u64,
    mtime_sec: i64,
    mtime_nsec: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct CachedStartup {
    pub(super) process_name_offsets: Option<ProcessNameOffsets>,
    #[cfg(feature = "native-api")]
    pub(super) receive_trace_offsets: Option<ReceiveTraceOffsets>,
    pub(super) pname_mode: Option<PnameCaptureMode>,
    pub(super) use_redirect_peer: Option<bool>,
}

pub(super) fn object_sha256(obj: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(obj);
    hasher.finalize().into()
}

pub(super) fn vmlinux_stat() -> Option<VmlinuxStat> {
    if std::env::var_os(super::btf::VMLINUX_BTF_ENV).is_some() {
        return None;
    }
    let meta = std::fs::metadata(super::btf::VMLINUX_BTF_PATH)
        .or_else(|_| std::fs::metadata(super::btf::VMLINUX_BTF_FALLBACK_PATH))
        .ok()?;
    Some(VmlinuxStat {
        dev: meta.dev(),
        ino: meta.ino(),
        size: meta.size(),
        mtime_sec: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
    })
}

fn kernel_fingerprint() -> Option<[u8; 32]> {
    let boot_id = std::fs::read("/proc/sys/kernel/random/boot_id").ok()?;
    let mut uts: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut uts) } != 0 {
        return None;
    }
    let cstr = |buf: &[libc::c_char]| -> &[u8] {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), len) }
    };
    let mut hasher = Sha256::new();
    hasher.update(&boot_id);
    hasher.update([0]);
    hasher.update(cstr(&uts.release));
    hasher.update([0]);
    hasher.update(cstr(&uts.version));
    hasher.update([0]);
    hasher.update(cstr(&uts.machine));
    Some(hasher.finalize().into())
}

fn is_private_owned(file: &File, expect_dir: bool) -> bool {
    let Ok(meta) = file.metadata() else {
        return false;
    };
    if meta.file_type().is_symlink() {
        return false;
    }
    if expect_dir != meta.is_dir() || (!expect_dir && !meta.is_file()) {
        return false;
    }
    let uid = unsafe { libc::geteuid() };
    let mode = meta.permissions().mode() & 0o7777;
    meta.uid() == uid && (mode & 0o077) == 0
}

fn open_private_state_dir(data_dir: &Path, create: bool) -> Option<File> {
    let parent_flags = OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let parent = open(data_dir, parent_flags, Mode::empty())
        .map(File::from)
        .ok()?;
    let dir = match openat(&parent, STATE_DIR, parent_flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::ENOENT) if create => {
            if let Err(err) = mkdirat(&parent, STATE_DIR, Mode::from_bits_truncate(0o700))
                && err != Errno::EEXIST
            {
                return None;
            }
            openat(&parent, STATE_DIR, parent_flags, Mode::empty())
                .map(File::from)
                .ok()?
        }
        Err(_) => return None,
    };
    is_private_owned(&dir, true).then_some(dir)
}

fn encode_record(
    kernel_fp: &[u8; 32],
    vmlinux: VmlinuxStat,
    obj_sha256: &[u8; 32],
    entry: &CachedStartup,
) -> [u8; RECORD_LEN] {
    let mut buf = [0u8; RECORD_LEN];
    let mut off = 0;
    {
        let mut push = |bytes: &[u8]| {
            buf[off..off + bytes.len()].copy_from_slice(bytes);
            off += bytes.len();
        };
        push(MAGIC);
        push(kernel_fp);
        push(&vmlinux.dev.to_le_bytes());
        push(&vmlinux.ino.to_le_bytes());
        push(&vmlinux.size.to_le_bytes());
        push(&vmlinux.mtime_sec.to_le_bytes());
        push(&vmlinux.mtime_nsec.to_le_bytes());
        push(obj_sha256);

        match entry.process_name_offsets {
            Some(pn) => {
                push(&[1]);
                push(&pn.task_mm.to_le_bytes());
                push(&pn.mm_arg_start.to_le_bytes());
            }
            None => {
                push(&[0]);
                push(&[0; 8]);
            }
        }

        #[cfg(feature = "native-api")]
        match entry.receive_trace_offsets {
            Some(rt) => {
                let (cookie, priority, mark) = rt.raw_offsets();
                push(&[1]);
                push(&cookie.to_le_bytes());
                push(&priority.to_le_bytes());
                push(&mark.to_le_bytes());
            }
            None => {
                push(&[0]);
                push(&[0; 12]);
            }
        }
        #[cfg(not(feature = "native-api"))]
        {
            push(&[0]);
            push(&[0; 12]);
        }

        let pname_byte = match entry.pname_mode {
            None => 0,
            Some(PnameCaptureMode::Argv0) => 1,
            Some(PnameCaptureMode::Comm) => 2,
        };
        let peer_byte = match entry.use_redirect_peer {
            None => 0,
            Some(false) => 1,
            Some(true) => 2,
        };
        push(&[pname_byte, peer_byte]);
    }
    debug_assert_eq!(off, RECORD_LEN - 32);

    let digest: [u8; 32] = Sha256::digest(&buf[..RECORD_LEN - 32]).into();
    buf[off..].copy_from_slice(&digest);
    buf
}

fn decode_record(
    buf: &[u8; RECORD_LEN],
    expected_kernel_fp: &[u8; 32],
    expected_vmlinux: VmlinuxStat,
    expected_obj_sha256: &[u8; 32],
) -> Option<CachedStartup> {
    if &buf[0..8] != MAGIC {
        return None;
    }
    let expected_digest: [u8; 32] = Sha256::digest(&buf[..RECORD_LEN - 32]).into();
    if buf[RECORD_LEN - 32..] != expected_digest {
        return None;
    }
    let mut off = 8;
    let take = |off: &mut usize, n: usize| -> &[u8] {
        let s = &buf[*off..*off + n];
        *off += n;
        s
    };
    let read_u32 =
        |off: &mut usize| -> u32 { u32::from_le_bytes(take(off, 4).try_into().expect("4 bytes")) };
    let read_u64 =
        |off: &mut usize| -> u64 { u64::from_le_bytes(take(off, 8).try_into().expect("8 bytes")) };
    let read_i64 =
        |off: &mut usize| -> i64 { i64::from_le_bytes(take(off, 8).try_into().expect("8 bytes")) };

    if take(&mut off, 32) != expected_kernel_fp {
        return None;
    }
    let stat = VmlinuxStat {
        dev: read_u64(&mut off),
        ino: read_u64(&mut off),
        size: read_u64(&mut off),
        mtime_sec: read_i64(&mut off),
        mtime_nsec: read_i64(&mut off),
    };
    if stat != expected_vmlinux {
        return None;
    }
    if take(&mut off, 32) != expected_obj_sha256 {
        return None;
    }

    let has_pn = take(&mut off, 1)[0];
    let task_mm = read_u32(&mut off);
    let mm_arg_start = read_u32(&mut off);
    let process_name_offsets = match has_pn {
        0 => None,
        1 => Some(ProcessNameOffsets {
            task_mm,
            mm_arg_start,
        }),
        _ => return None,
    };

    let has_rt = take(&mut off, 1)[0];
    let rt_cookie = read_u32(&mut off);
    let rt_priority = read_u32(&mut off);
    let rt_mark = read_u32(&mut off);
    #[cfg(feature = "native-api")]
    let receive_trace_offsets = match has_rt {
        0 => None,
        1 => Some(ReceiveTraceOffsets::from_cached(
            rt_cookie,
            rt_priority,
            rt_mark,
        )),
        _ => return None,
    };
    #[cfg(not(feature = "native-api"))]
    if has_rt > 1 {
        let _ = (rt_cookie, rt_priority, rt_mark);
        return None;
    }

    let modes = take(&mut off, 2);
    let pname_mode = match modes[0] {
        0 => None,
        1 => Some(PnameCaptureMode::Argv0),
        2 => Some(PnameCaptureMode::Comm),
        _ => return None,
    };
    let use_redirect_peer = match modes[1] {
        0 => None,
        1 => Some(false),
        2 => Some(true),
        _ => return None,
    };
    Some(CachedStartup {
        process_name_offsets,
        #[cfg(feature = "native-api")]
        receive_trace_offsets,
        pname_mode,
        use_redirect_peer,
    })
}

pub(super) fn try_load(
    data_dir: &Path,
    vmlinux: VmlinuxStat,
    obj_sha256: &[u8; 32],
) -> Option<CachedStartup> {
    if std::env::var_os(super::btf::VMLINUX_BTF_ENV).is_some() {
        return None;
    }
    let kernel_fp = kernel_fingerprint()?;
    let dir = open_private_state_dir(data_dir, false)?;
    let fd = openat(
        &dir,
        CACHE_FILE,
        OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .ok()?;
    let mut file = File::from(fd);
    if !is_private_owned(&file, false) {
        return None;
    }
    let meta = file.metadata().ok()?;
    if meta.len() != RECORD_LEN as u64 {
        return None;
    }
    let mut buf = [0u8; RECORD_LEN];
    file.read_exact(&mut buf).ok()?;
    decode_record(&buf, &kernel_fp, vmlinux, obj_sha256)
}

pub(super) fn save(
    data_dir: &Path,
    vmlinux: VmlinuxStat,
    obj_sha256: &[u8; 32],
    entry: &CachedStartup,
) {
    if std::env::var_os(super::btf::VMLINUX_BTF_ENV).is_some() {
        return;
    }
    let Some(kernel_fp) = kernel_fingerprint() else {
        return;
    };
    let Some(dir) = open_private_state_dir(data_dir, true) else {
        return;
    };
    let record = encode_record(&kernel_fp, vmlinux, obj_sha256, entry);
    let tmp_name = format!("ebpf-cache.tmp.{}", std::process::id());
    let _ = unlinkat(
        &dir,
        tmp_name.as_str(),
        nix::unistd::UnlinkatFlags::NoRemoveDir,
    );
    let Ok(fd) = openat(
        &dir,
        tmp_name.as_str(),
        OFlag::O_RDWR | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    ) else {
        return;
    };
    let mut file = File::from(fd);
    let ok = file.write_all(&record).is_ok()
        && file.flush().is_ok()
        && std::fs::set_permissions(
            format!("/proc/self/fd/{}", file.as_raw_fd()),
            std::fs::Permissions::from_mode(0o600),
        )
        .is_ok();
    drop(file);
    if !ok || renameat(&dir, tmp_name.as_str(), &dir, CACHE_FILE).is_err() {
        let _ = unlinkat(
            &dir,
            tmp_name.as_str(),
            nix::unistd::UnlinkatFlags::NoRemoveDir,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encode_decode_round_trip_and_invalidates_on_change() {
        let fp = [0x11u8; 32];
        let vmlinux = VmlinuxStat {
            dev: 1,
            ino: 2,
            size: 3,
            mtime_sec: 4,
            mtime_nsec: 5,
        };
        let obj = [0x22u8; 32];
        let entry = CachedStartup {
            process_name_offsets: Some(ProcessNameOffsets {
                task_mm: 1200,
                mm_arg_start: 288,
            }),
            #[cfg(feature = "native-api")]
            receive_trace_offsets: Some(ReceiveTraceOffsets::from_cached(56, 128, 176)),
            pname_mode: Some(PnameCaptureMode::Argv0),
            use_redirect_peer: Some(true),
        };
        let encoded = encode_record(&fp, vmlinux, &obj, &entry);
        let decoded = decode_record(&encoded, &fp, vmlinux, &obj).expect("valid cache");
        assert_eq!(decoded.process_name_offsets, entry.process_name_offsets);
        #[cfg(feature = "native-api")]
        assert_eq!(
            decoded.receive_trace_offsets.unwrap().raw_offsets(),
            (56, 128, 176)
        );
        assert_eq!(decoded.pname_mode, Some(PnameCaptureMode::Argv0));
        assert_eq!(decoded.use_redirect_peer, Some(true));

        let mut fp2 = fp;
        fp2[0] ^= 1;
        assert!(decode_record(&encoded, &fp2, vmlinux, &obj).is_none());

        let mut vmlinux2 = vmlinux;
        vmlinux2.mtime_nsec += 1;
        assert!(decode_record(&encoded, &fp, vmlinux2, &obj).is_none());

        let mut obj2 = obj;
        obj2[31] ^= 1;
        assert!(decode_record(&encoded, &fp, vmlinux, &obj2).is_none());

        let mut corrupted = encoded;
        corrupted[10] ^= 0xff;
        assert!(decode_record(&corrupted, &fp, vmlinux, &obj).is_none());
    }
}
