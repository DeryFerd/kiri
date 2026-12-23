//! Virtio-RNG device (device ID 4) backed by macOS `getentropy(2)`.

use super::mem::GuestMemory;
use super::virtio::{VIRTIO_F_VERSION_1, VRING_DESC_F_WRITE, VirtQueue, VirtioDevice};

#[derive(Default)]
pub struct VirtioRng;

impl VirtioRng {
    pub fn new() -> Self {
        Self
    }
}

impl VirtioDevice for VirtioRng {
    fn device_id(&self) -> u32 {
        4
    }

    fn device_features(&self) -> u64 {
        VIRTIO_F_VERSION_1
    }

    fn num_queues(&self) -> usize {
        1
    }

    fn handle_queue(&mut self, queue_idx: usize, q: &mut VirtQueue, mem: &GuestMemory) -> bool {
        const MAX_RNG_REQ_BYTES: usize = 64 * 1024;
        if queue_idx != 0 {
            return false;
        }
        let mut signaled = false;
        let mut chunk_buf = [0u8; 256];
        while let Some(head) = q.pop_avail(mem) {
            let chain = q.collect_chain(mem, head);
            let mut total = 0usize;
            for d in chain {
                if d.flags & VRING_DESC_F_WRITE == 0 {
                    continue;
                }
                let remaining = MAX_RNG_REQ_BYTES.saturating_sub(total);
                if remaining == 0 {
                    break;
                }
                let len = (d.len as usize).min(remaining);
                if len == 0 {
                    continue;
                }
                let mut off = 0usize;
                while off < len {
                    let chunk = (len - off).min(chunk_buf.len());
                    let Some(dst) = d.addr.checked_add(off as u64) else { break };
                    // SAFETY: valid slice of <= 256 bytes, macOS `getentropy` limit.
                    if unsafe { libc::getentropy(chunk_buf.as_mut_ptr().cast(), chunk) } != 0 {
                        break;
                    }
                    if mem.write_bytes(dst, &chunk_buf[..chunk]).is_err() {
                        break;
                    }
                    off += chunk;
                    total += chunk;
                }
            }
            q.push_used(mem, head, total as u32);
            signaled = true;
        }
        signaled
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hvf::RAM_BASE;
    use crate::hvf::virtio::{VRING_DESC_F_NEXT, VRING_DESC_F_WRITE};

    #[test]
    fn virtio_rng_caps_huge_descriptors_without_allocating() {
        let mem = GuestMemory::new_for_test(128 * 1024);
        let desc_gpa = RAM_BASE;
        let avail_gpa = RAM_BASE + 0x1000;
        let used_gpa = RAM_BASE + 0x2000;
        let ro_gpa = RAM_BASE + 0x3000;
        let out_gpa = RAM_BASE + 0x4000;

        // Sentinel in a read-only descriptor (flags without VRING_DESC_F_WRITE)
        // must never be overwritten by the device.
        let sentinel = [0xAAu8; 64];
        mem.write_bytes(ro_gpa, &sentinel).unwrap();

        // Descriptor 0: read-only, chained to descriptor 1.
        mem.write_bytes(desc_gpa, &ro_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 8, sentinel.len() as u32).unwrap();
        mem.write_u16(desc_gpa + 12, VRING_DESC_F_NEXT).unwrap();
        mem.write_u16(desc_gpa + 14, 1).unwrap();

        // Descriptor 1: writable, claiming u32::MAX bytes at out_gpa.
        mem.write_bytes(desc_gpa + 16, &out_gpa.to_le_bytes()).unwrap();
        mem.write_u32(desc_gpa + 24, u32::MAX).unwrap();
        mem.write_u16(desc_gpa + 28, VRING_DESC_F_WRITE).unwrap();
        mem.write_u16(desc_gpa + 30, 0).unwrap();

        mem.write_u16(avail_gpa + 4, 0).unwrap();
        mem.write_u16(avail_gpa + 2, 1).unwrap();

        let mut q = VirtQueue::new_for_test(8, desc_gpa, avail_gpa, used_gpa);

        let mut rng = VirtioRng::new();
        assert!(rng.handle_queue(0, &mut q, &mem));
        let used_len = mem.read_u32(used_gpa + 8).unwrap();
        assert_eq!(used_len, 64 * 1024);
        let mut ro_after = [0u8; 64];
        mem.read_bytes(ro_gpa, &mut ro_after).unwrap();
        assert_eq!(ro_after, sentinel, "read-only descriptor must remain untouched");
    }
}
