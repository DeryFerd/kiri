//! Virtio-BLK device (device ID 2) backed by a host disk image file.
//!
//! Supports `VIRTIO_BLK_F_FLUSH` (`fsync`), `VIRTIO_BLK_F_BLK_SIZE` (4 KiB),
//! and `VIRTIO_BLK_F_DISCARD` (`fcntl(F_PUNCHHOLE)` so guest `fstrim` reclaims
//! sparse blocks on APFS).

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::path::Path;

use super::mem::GuestMemory;
use super::virtio::{Desc, VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE, VirtQueue, VirtioDevice};

const VIRTIO_BLK_F_SEG_MAX: u64 = 1 << 2;
const VIRTIO_BLK_F_BLK_SIZE: u64 = 1 << 6;
const VIRTIO_BLK_F_FLUSH: u64 = 1 << 9;
const VIRTIO_BLK_F_DISCARD: u64 = 1 << 13;

const BLK_SEG_MAX: u32 = 128;
const MAX_BLK_REQ_BYTES: usize = 16 * 1024 * 1024;
const BLK_IO_CHUNK: usize = 1024 * 1024;

const VIRTIO_BLK_T_IN: u32 = 0;
const VIRTIO_BLK_T_OUT: u32 = 1;
const VIRTIO_BLK_T_FLUSH: u32 = 4;
const VIRTIO_BLK_T_GET_ID: u32 = 8;
const VIRTIO_BLK_T_DISCARD: u32 = 11;

const VIRTIO_BLK_S_OK: u8 = 0;
const VIRTIO_BLK_S_IOERR: u8 = 1;
const VIRTIO_BLK_S_UNSUPP: u8 = 2;

const SECTOR_SIZE: u64 = 512;
const APFS_BLOCK_SIZE: u64 = 4096;
const MAX_DISCARD_SEGMENTS: usize = 128;

/// Decodes `VIRTIO_BLK_T_DISCARD` 16-byte segments across descriptor boundaries
/// and validates flags and disk capacity bounds.
fn parse_discard_segments(
    data_descs: &[Desc],
    capacity_sectors: u64,
    mut read: impl FnMut(u64, &mut [u8]) -> bool,
) -> Result<Vec<(u64, u64)>, ()> {
    let max_bytes = MAX_DISCARD_SEGMENTS * 16;
    let mut bytes = Vec::new();
    for d in data_descs {
        if d.flags & VRING_DESC_F_WRITE != 0 {
            return Err(());
        }
        let len = d.len as usize;
        if len == 0 {
            continue;
        }
        if bytes.len().saturating_add(len) > max_bytes {
            return Err(());
        }
        let start = bytes.len();
        bytes.resize(start + len, 0);
        if !read(d.addr, &mut bytes[start..]) {
            return Err(());
        }
    }
    if bytes.is_empty() || !bytes.len().is_multiple_of(16) {
        return Err(());
    }
    let mut out = Vec::with_capacity(bytes.len() / 16);
    for seg in bytes.as_chunks::<16>().0 {
        let seg_sector = u64::from_le_bytes(seg[0..8].try_into().unwrap());
        let num_sectors = u32::from_le_bytes(seg[8..12].try_into().unwrap()) as u64;
        let flags = u32::from_le_bytes(seg[12..16].try_into().unwrap());
        if flags != 0 {
            return Err(());
        }
        let end_sector = seg_sector.checked_add(num_sectors).ok_or(())?;
        if end_sector > capacity_sectors {
            return Err(());
        }
        out.push((seg_sector, num_sectors));
    }
    Ok(out)
}

#[repr(C)]
struct Fpunchhole {
    fp_flags: libc::c_uint,
    reserved: libc::c_uint,
    fp_offset: libc::off_t,
    fp_length: libc::off_t,
}

pub struct VirtioBlk {
    file: File,
    capacity_sectors: u64,
    config: [u8; 64],
    scratch: Vec<u8>,
}

impl VirtioBlk {
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        // Take a non-blocking exclusive advisory lock matching Virtualization.framework's
        // O_EXLOCK so two daemons or disk resize (`wait_unlocked_and_grow`) cannot
        // touch `data.img` concurrently. Retry briefly to smooth over a previous VM's
        // final fd close.
        let fd = file.as_raw_fd();
        let mut locked = false;
        let mut last_err = None;
        for attempt in 0..5 {
            if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
                locked = true;
                break;
            }
            let err = io::Error::last_os_error();
            let retryable = err.kind() == io::ErrorKind::WouldBlock || err.kind() == io::ErrorKind::Interrupted;
            last_err = Some(err);
            if !retryable || attempt == 4 {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        if !locked {
            return Err(last_err.unwrap_or_else(io::Error::last_os_error));
        }
        let len = file.metadata()?.len();
        let capacity_sectors = len / SECTOR_SIZE;
        let mut config = [0u8; 64];
        // 0x00: capacity (u64 LE, 512-byte sectors)
        config[0..8].copy_from_slice(&capacity_sectors.to_le_bytes());
        // 0x0c: seg_max (u32 LE) = 128
        config[0x0c..0x10].copy_from_slice(&BLK_SEG_MAX.to_le_bytes());
        // 0x14: blk_size (u32 LE) = 4096
        config[0x14..0x18].copy_from_slice(&(APFS_BLOCK_SIZE as u32).to_le_bytes());
        // 0x24: max_discard_sectors (u32 LE) = 1 GiB
        config[0x24..0x28].copy_from_slice(&(0x0020_0000u32).to_le_bytes());
        // 0x28: max_discard_seg (u32 LE) = 128
        config[0x28..0x2c].copy_from_slice(&128u32.to_le_bytes());
        // 0x2c: discard_sector_alignment (u32 LE) = 8 sectors (4096 bytes)
        config[0x2c..0x30].copy_from_slice(&((APFS_BLOCK_SIZE / SECTOR_SIZE) as u32).to_le_bytes());
        Ok(Self { file, capacity_sectors, config, scratch: Vec::new() })
    }

    fn pread_exact(&self, mut off: u64, buf: &mut [u8]) -> bool {
        let fd = self.file.as_raw_fd();
        let mut done = 0usize;
        while done < buf.len() {
            // SAFETY: valid fd and buffer slice.
            let n = unsafe { libc::pread(fd, buf[done..].as_mut_ptr().cast(), buf.len() - done, off as libc::off_t) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if n == 0 {
                buf[done..].fill(0);
                return true;
            }
            done += n as usize;
            off += n as u64;
        }
        true
    }

    fn pwrite_exact(&self, mut off: u64, buf: &[u8]) -> bool {
        let fd = self.file.as_raw_fd();
        let mut done = 0usize;
        while done < buf.len() {
            // SAFETY: valid fd and buffer slice.
            let n = unsafe { libc::pwrite(fd, buf[done..].as_ptr().cast(), buf.len() - done, off as libc::off_t) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return false;
            }
            if n == 0 {
                return false;
            }
            done += n as usize;
            off += n as u64;
        }
        true
    }

    fn punch_hole(&self, byte_off: u64, byte_len: u64) {
        let start = byte_off.saturating_add(APFS_BLOCK_SIZE - 1) & !(APFS_BLOCK_SIZE - 1);
        let end = byte_off.saturating_add(byte_len) & !(APFS_BLOCK_SIZE - 1);
        if end <= start {
            return;
        }
        let mut arg = Fpunchhole {
            fp_flags: 0,
            reserved: 0,
            fp_offset: start as libc::off_t,
            fp_length: (end - start) as libc::off_t,
        };
        // SAFETY: `F_PUNCHHOLE` takes `*mut Fpunchhole` on macOS.
        if unsafe { libc::fcntl(self.file.as_raw_fd(), libc::F_PUNCHHOLE, &mut arg) } != 0 {
            let err = io::Error::last_os_error();
            let raw = err.raw_os_error().unwrap_or(0);
            if raw != libc::ENOTSUP && raw != libc::EOPNOTSUPP && raw != libc::EINVAL {
                eprintln!("[kiri-vmm/hvf/blk] F_PUNCHHOLE failed at {start}+{}: {err}", end - start);
            }
        }
    }

    fn drain_queue(
        &mut self,
        queue_idx: usize,
        q: &mut VirtQueue,
        mem: &GuestMemory,
        notify_each: Option<&dyn Fn()>,
    ) -> bool {
        if queue_idx != 0 {
            return false;
        }
        let mut signaled = false;
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            if chain.len() < 2 {
                q.push_used(mem, head, 0);
                if let Some(cb) = notify_each {
                    cb();
                } else {
                    signaled = true;
                }
                continue;
            }
            let hdr_desc = chain[0];
            let status_desc = chain[chain.len() - 1];
            let data_descs = &chain[1..chain.len() - 1];
            let valid_status_desc = (status_desc.flags & VRING_DESC_F_WRITE != 0) && status_desc.len >= 1;

            let mut hdr = [0u8; 16];
            let mut status = VIRTIO_BLK_S_IOERR;
            let mut written_bytes: u32 = if valid_status_desc { 1 } else { 0 };

            if valid_status_desc && hdr_desc.len >= 16 && mem.read_bytes(hdr_desc.addr, &mut hdr).is_ok() {
                let req_type = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
                let sector = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
                match req_type {
                    VIRTIO_BLK_T_IN => {
                        let cap_bytes = self.capacity_sectors.saturating_mul(SECTOR_SIZE);
                        let mut total_req = 0usize;
                        let mut ok = sector.checked_mul(SECTOR_SIZE).is_some();
                        for d in data_descs {
                            if d.flags & VRING_DESC_F_WRITE == 0 {
                                ok = false;
                                break;
                            }
                            let Some(next) = total_req.checked_add(d.len as usize) else {
                                ok = false;
                                break;
                            };
                            if next > MAX_BLK_REQ_BYTES {
                                ok = false;
                                break;
                            }
                            total_req = next;
                        }
                        let mut off = sector.saturating_mul(SECTOR_SIZE);
                        if ok && off.checked_add(total_req as u64).is_none_or(|end| end > cap_bytes) {
                            ok = false;
                        }
                        if ok && total_req > 0 {
                            let need = total_req.min(BLK_IO_CHUNK);
                            if self.scratch.len() < need {
                                self.scratch.resize(need, 0);
                            }
                            let mut buf = std::mem::take(&mut self.scratch);
                            'in_descs: for d in data_descs {
                                let len = d.len as usize;
                                let mut pos = 0usize;
                                while pos < len {
                                    let n = (len - pos).min(need);
                                    let Some(dst) = d.addr.checked_add(pos as u64) else {
                                        ok = false;
                                        break 'in_descs;
                                    };
                                    if !self.pread_exact(off, &mut buf[..n]) || mem.write_bytes(dst, &buf[..n]).is_err() {
                                        ok = false;
                                        break 'in_descs;
                                    }
                                    off += n as u64;
                                    pos += n;
                                    written_bytes = written_bytes.saturating_add(n as u32);
                                }
                            }
                            self.scratch = buf;
                        }
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_OUT => {
                        let cap_bytes = self.capacity_sectors.saturating_mul(SECTOR_SIZE);
                        let mut total_req = 0usize;
                        let mut ok = sector.checked_mul(SECTOR_SIZE).is_some();
                        for d in data_descs {
                            if d.flags & VRING_DESC_F_WRITE != 0 {
                                ok = false;
                                break;
                            }
                            let Some(next) = total_req.checked_add(d.len as usize) else {
                                ok = false;
                                break;
                            };
                            if next > MAX_BLK_REQ_BYTES {
                                ok = false;
                                break;
                            }
                            total_req = next;
                        }
                        let mut off = sector.saturating_mul(SECTOR_SIZE);
                        if ok && off.checked_add(total_req as u64).is_none_or(|end| end > cap_bytes) {
                            ok = false;
                        }
                        if ok && total_req > 0 {
                            let need = total_req.min(BLK_IO_CHUNK);
                            if self.scratch.len() < need {
                                self.scratch.resize(need, 0);
                            }
                            let mut buf = std::mem::take(&mut self.scratch);
                            'out_descs: for d in data_descs {
                                let len = d.len as usize;
                                let mut pos = 0usize;
                                while pos < len {
                                    let n = (len - pos).min(need);
                                    let Some(src) = d.addr.checked_add(pos as u64) else {
                                        ok = false;
                                        break 'out_descs;
                                    };
                                    if mem.read_bytes(src, &mut buf[..n]).is_err() || !self.pwrite_exact(off, &buf[..n]) {
                                        ok = false;
                                        break 'out_descs;
                                    }
                                    off += n as u64;
                                    pos += n;
                                }
                            }
                            self.scratch = buf;
                        }
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_FLUSH => {
                        // SAFETY: valid file descriptor.
                        let ok = unsafe { libc::fsync(self.file.as_raw_fd()) == 0 };
                        status = if ok { VIRTIO_BLK_S_OK } else { VIRTIO_BLK_S_IOERR };
                    }
                    VIRTIO_BLK_T_GET_ID => {
                        let id = b"kiri-data\0";
                        if let Some(d) = data_descs.first() {
                            if d.flags & VRING_DESC_F_WRITE != 0 {
                                let n = (d.len as usize).min(id.len());
                                if mem.write_bytes(d.addr, &id[..n]).is_ok() {
                                    written_bytes = written_bytes.saturating_add(n as u32);
                                    status = VIRTIO_BLK_S_OK;
                                }
                            }
                        } else {
                            status = VIRTIO_BLK_S_OK;
                        }
                    }
                    VIRTIO_BLK_T_DISCARD => {
                        match parse_discard_segments(data_descs, self.capacity_sectors, |addr, buf| {
                            mem.read_bytes(addr, buf).is_ok()
                        }) {
                            Ok(segs) => {
                                for (seg_sector, num_sectors) in segs {
                                    self.punch_hole(
                                        seg_sector.saturating_mul(SECTOR_SIZE),
                                        num_sectors.saturating_mul(SECTOR_SIZE),
                                    );
                                }
                                status = VIRTIO_BLK_S_OK;
                            }
                            Err(()) => {
                                status = VIRTIO_BLK_S_IOERR;
                            }
                        }
                    }
                    _ => {
                        status = VIRTIO_BLK_S_UNSUPP;
                    }
                }
            }

            if valid_status_desc {
                let _ = mem.write_bytes(status_desc.addr, &[status]);
            }
            q.push_used(mem, head, written_bytes);
            if let Some(cb) = notify_each {
                cb();
            } else {
                signaled = true;
            }
        }
        signaled
    }
}

impl VirtioDevice for VirtioBlk {
    fn device_id(&self) -> u32 {
        2
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1 | VIRTIO_BLK_F_SEG_MAX | VIRTIO_BLK_F_BLK_SIZE | VIRTIO_BLK_F_FLUSH | VIRTIO_BLK_F_DISCARD
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn read_config(&self, offset: u64, size: usize) -> u64 {
        let off = offset as usize;
        if off >= self.config.len() {
            return 0;
        }
        let mut val = 0u64;
        for i in 0..size.min(8) {
            if let Some(&b) = self.config.get(off + i) {
                val |= (b as u64) << (i * 8);
            }
        }
        val
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        self.drain_queue(queue_idx, q, mem, None)
    }

    fn handle_queue_with_irq(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory, raise_irq: &dyn Fn()) -> bool {
        self.drain_queue(queue_idx, q, mem, Some(raise_irq))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtio_blk_config_reports_sectors_and_discard_geometry() {
        let path = std::env::temp_dir().join(format!("kiri-hvf-blk-test-{}.img", std::process::id()));
        let f = File::create(&path).unwrap();
        f.set_len(16 << 20).unwrap();
        drop(f);

        let blk = VirtioBlk::open(&path).unwrap();
        assert_eq!(blk.read_config(0, 8), (16 << 20) / SECTOR_SIZE);
        assert_eq!(blk.read_config(0x0c, 4), u64::from(BLK_SEG_MAX));
        assert_eq!(blk.read_config(0x14, 4), APFS_BLOCK_SIZE);
        assert_eq!(blk.read_config(0x2c, 4), APFS_BLOCK_SIZE / SECTOR_SIZE);
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_SEG_MAX, 0);
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_DISCARD, 0);
        assert_ne!(blk.device_features() & VIRTIO_BLK_F_FLUSH, 0);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn virtio_blk_takes_exclusive_flock_and_sets_cloexec() {
        let path = std::env::temp_dir().join(format!("kiri-hvf-blk-lock-{}.img", std::process::id()));
        let f = File::create(&path).unwrap();
        f.set_len(4 << 20).unwrap();
        drop(f);

        let blk = VirtioBlk::open(&path).unwrap();
        let flags = unsafe { libc::fcntl(blk.file.as_raw_fd(), libc::F_GETFD) };
        assert_ne!(flags & libc::FD_CLOEXEC, 0, "VirtioBlk fd must have FD_CLOEXEC");

        let err = VirtioBlk::open(&path).err().expect("second open must fail while first holds flock");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock, "expected WouldBlock, got {err:?}");

        drop(blk);
        let _blk2 = VirtioBlk::open(&path).expect("open must succeed after previous VirtioBlk drops");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn virtio_blk_discard_validates_bounds_and_handles_split_descriptors() {
        let mut raw = Vec::new();
        raw.extend_from_slice(&8u64.to_le_bytes()); // sector 8
        raw.extend_from_slice(&16u32.to_le_bytes()); // 16 sectors
        raw.extend_from_slice(&0u32.to_le_bytes()); // flags = 0

        // Split 16-byte discard entry across two 8-byte descriptors.
        let split = [
            Desc { addr: 0, len: 8, flags: 0, next: 0 },
            Desc { addr: 8, len: 8, flags: 0, next: 0 },
        ];
        let segs = parse_discard_segments(&split, 64, |addr, buf| {
            buf.copy_from_slice(&raw[addr as usize..addr as usize + buf.len()]);
            true
        })
        .unwrap();
        assert_eq!(segs, [(8, 16)]);

        // Out-of-bounds discard (sector 8 + 16 > capacity 20) must be rejected.
        assert!(
            parse_discard_segments(&split, 20, |addr, buf| {
                buf.copy_from_slice(&raw[addr as usize..addr as usize + buf.len()]);
                true
            })
            .is_err()
        );

        // Device-writable descriptor on discard must be rejected.
        let writable = [Desc { addr: 0, len: 16, flags: VRING_DESC_F_WRITE, next: 0 }];
        assert!(parse_discard_segments(&writable, 64, |_, _| true).is_err());

        // Non-zero discard flags must be rejected.
        let mut bad_flags = raw.clone();
        bad_flags[12..16].copy_from_slice(&1u32.to_le_bytes());
        let one = [Desc { addr: 0, len: 16, flags: 0, next: 0 }];
        assert!(
            parse_discard_segments(&one, 64, |addr, buf| {
                buf.copy_from_slice(&bad_flags[addr as usize..addr as usize + buf.len()]);
                true
            })
            .is_err()
        );
    }

    #[test]
    fn virtio_blk_rejects_oversized_requests_without_allocating() {
        use crate::hvf::RAM_BASE;
        use crate::hvf::virtio::VRING_DESC_F_NEXT;

        let path = std::env::temp_dir().join(format!("kiri-hvf-blk-cap-{}.img", std::process::id()));
        let f = File::create(&path).unwrap();
        // Sparse 64 MiB disk (> MAX_BLK_REQ_BYTES = 16 MiB).
        f.set_len(64 << 20).unwrap();
        drop(f);

        let mut blk = VirtioBlk::open(&path).unwrap();
        let mem = GuestMemory::new_for_test(64 * 1024);
        let desc_gpa = RAM_BASE;
        let avail_gpa = RAM_BASE + 0x1000;
        let used_gpa = RAM_BASE + 0x2000;
        let hdr_gpa = RAM_BASE + 0x3000;
        let status_gpa = RAM_BASE + 0x3100;

        for (req_type, data_flags) in [(VIRTIO_BLK_T_IN, VRING_DESC_F_WRITE), (VIRTIO_BLK_T_OUT, 0u16)] {
            mem.write_u32(hdr_gpa, req_type).unwrap();
            mem.write_u32(hdr_gpa + 4, 0).unwrap();
            mem.write_bytes(hdr_gpa + 8, &0u64.to_le_bytes()).unwrap();
            mem.write_bytes(status_gpa, &[0xff]).unwrap();

            // desc 0: hdr -> desc 1: 32 MiB data (> 16 MiB cap) -> desc 2: status byte
            mem.write_bytes(desc_gpa, &hdr_gpa.to_le_bytes()).unwrap();
            mem.write_u32(desc_gpa + 8, 16).unwrap();
            mem.write_u16(desc_gpa + 12, VRING_DESC_F_NEXT).unwrap();
            mem.write_u16(desc_gpa + 14, 1).unwrap();

            mem.write_bytes(desc_gpa + 16, &(RAM_BASE + 0x4000).to_le_bytes()).unwrap();
            mem.write_u32(desc_gpa + 24, 32 << 20).unwrap();
            mem.write_u16(desc_gpa + 28, data_flags | VRING_DESC_F_NEXT).unwrap();
            mem.write_u16(desc_gpa + 30, 2).unwrap();

            mem.write_bytes(desc_gpa + 32, &status_gpa.to_le_bytes()).unwrap();
            mem.write_u32(desc_gpa + 40, 1).unwrap();
            mem.write_u16(desc_gpa + 44, VRING_DESC_F_WRITE).unwrap();
            mem.write_u16(desc_gpa + 46, 0).unwrap();

            let mut q = VirtQueue::new_for_test(8, desc_gpa, avail_gpa, used_gpa);
            mem.write_u16(avail_gpa + 4, 0).unwrap();
            mem.write_u16(avail_gpa + 2, 1).unwrap();

            assert!(blk.handle_queue(0, &mut q, &mem));
            let mut st = [0u8; 1];
            mem.read_bytes(status_gpa, &mut st).unwrap();
            assert_eq!(st[0], VIRTIO_BLK_S_IOERR, "oversized blk request type {req_type} must return IOERR");
        }

        drop(blk);
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn virtio_blk_skips_readonly_status_desc_and_notifies_per_request() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use crate::hvf::RAM_BASE;
        use crate::hvf::virtio::VRING_DESC_F_NEXT;

        let path = std::env::temp_dir().join(format!("kiri-hvf-blk-status-{}.img", std::process::id()));
        let f = File::create(&path).unwrap();
        f.set_len(4 << 20).unwrap();
        drop(f);

        let mut blk = VirtioBlk::open(&path).unwrap();
        let mem = GuestMemory::new_for_test(64 * 1024);
        let desc_gpa = RAM_BASE;
        let avail_gpa = RAM_BASE + 0x1000;
        let used_gpa = RAM_BASE + 0x2000;
        let hdr_gpa = RAM_BASE + 0x3000;
        let status_gpa = RAM_BASE + 0x3100;

        // Request 0: FLUSH with READ-ONLY status descriptor (missing VRING_DESC_F_WRITE).
        // Device must NOT overwrite sentinel byte 0xaa and must report used len = 0.
        mem.write_u32(hdr_gpa, VIRTIO_BLK_T_FLUSH).unwrap();
        mem.write_bytes(status_gpa, &[0xaa]).unwrap();
        mem.write_bytes(desc_gpa, &hdr_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 8, 16).unwrap();
        mem.write_u16(desc_gpa + 12, VRING_DESC_F_NEXT).unwrap();
        mem.write_u16(desc_gpa + 14, 1).unwrap();
        mem.write_bytes(desc_gpa + 16, &status_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 24, 1).unwrap();
        mem.write_u16(desc_gpa + 28, 0).unwrap(); // read-only!
        mem.write_u16(desc_gpa + 30, 0).unwrap();

        // Request 1: valid GET_ID with writable status descriptor.
        let status2_gpa = RAM_BASE + 0x3200;
        mem.write_u32(hdr_gpa + 64, VIRTIO_BLK_T_GET_ID).unwrap();
        mem.write_bytes(status2_gpa, &[0xff]).unwrap();
        mem.write_bytes(desc_gpa + 32, &(hdr_gpa + 64).to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 40, 16).unwrap();
        mem.write_u16(desc_gpa + 44, VRING_DESC_F_NEXT).unwrap();
        mem.write_u16(desc_gpa + 46, 3).unwrap();
        mem.write_bytes(desc_gpa + 48, &status2_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 56, 1).unwrap();
        mem.write_u16(desc_gpa + 60, VRING_DESC_F_WRITE).unwrap();
        mem.write_u16(desc_gpa + 62, 0).unwrap();

        let mut q = VirtQueue::new_for_test(8, desc_gpa, avail_gpa, used_gpa);
        mem.write_u16(avail_gpa + 4, 0).unwrap();
        mem.write_u16(avail_gpa + 6, 2).unwrap();
        mem.write_u16(avail_gpa + 2, 2).unwrap();

        let irqs = AtomicUsize::new(0);
        assert!(!blk.handle_queue_with_irq(0, &mut q, &mem, &|| {
            irqs.fetch_add(1, Ordering::Relaxed);
        }));
        assert_eq!(irqs.load(Ordering::Relaxed), 2, "each completed blk request should signal IRQ");
        let mut s1 = [0u8; 1];
        mem.read_bytes(status_gpa, &mut s1).unwrap();
        assert_eq!(s1[0], 0xaa, "read-only status descriptor must not be overwritten");
        assert_eq!(mem.read_u32(used_gpa + 4 + 4), Some(0));
        let mut s2 = [0u8; 1];
        mem.read_bytes(status2_gpa, &mut s2).unwrap();
        assert_eq!(s2[0], VIRTIO_BLK_S_OK);

        drop(blk);
        let _ = std::fs::remove_file(&path);
    }
}
