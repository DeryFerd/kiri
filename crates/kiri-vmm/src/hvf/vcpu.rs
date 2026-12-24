//! ARM64 vCPU execution loop: MMIO data-abort decoding, PSCI 1.0 over HVC,
//! SMP secondary bring-up, and clean shutdown.

use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};

use super::blk::VirtioBlk;
use super::ffi::{
    HV_EXIT_REASON_CANCELED, HV_EXIT_REASON_EXCEPTION, HV_EXIT_REASON_VTIMER_ACTIVATED, HV_NO_DEVICE, HV_REG_CPSR,
    HV_REG_PC, HV_REG_X0, HV_REG_X1, HV_REG_X2, HV_REG_X3, HV_SUCCESS, HV_SYS_REG_CNTV_CTL_EL0, HV_SYS_REG_CPACR_EL1,
    HV_SYS_REG_MAIR_EL1, HV_SYS_REG_MPIDR_EL1, HV_SYS_REG_SCTLR_EL1, HV_SYS_REG_SP_EL0, HV_SYS_REG_SP_EL1,
    HV_SYS_REG_TCR_EL1, HV_SYS_REG_TTBR0_EL1, HV_SYS_REG_TTBR1_EL1, HV_SYS_REG_VBAR_EL1, hv_err, hv_vcpu_create,
    hv_vcpu_destroy, hv_vcpu_exit_t, hv_vcpu_get_reg, hv_vcpu_get_sys_reg, hv_vcpu_run, hv_vcpu_set_reg,
    hv_vcpu_set_sys_reg, hv_vcpu_set_vtimer_mask, hv_vcpu_t, hv_vcpus_exit,
};
use super::fs::VirtioFs;
use super::mem::{GuestMemory, ipa_in_ram};
use super::net::VirtioNet;
use super::rng::VirtioRng;
use super::virtio::{AsyncVirtioMmio, PooledVirtioMmio, VirtioBalloon, VirtioConsole, VirtioMmio};
use super::vsock::VirtioVsock;

// ARM64 EL1h with DAIF masked (standard Linux boot PSTATE)
const PSTATE_EL1H: u64 = 0x3c5;

// PSCI 1.0 / SMCCC 1.1 function IDs
const SMCCC_VERSION: u32 = 0x8000_0000;
const SMCCC_ARCH_FEATURES: u32 = 0x8000_0001;
const PSCI_VERSION: u32 = 0x8400_0000;
const PSCI_CPU_SUSPEND_32: u32 = 0x8400_0001;
const PSCI_CPU_SUSPEND_64: u32 = 0xc400_0001;
const PSCI_CPU_OFF: u32 = 0x8400_0002;
const PSCI_CPU_ON_32: u32 = 0x8400_0003;
const PSCI_CPU_ON_64: u32 = 0xc400_0003;
const PSCI_AFFINITY_INFO_32: u32 = 0x8400_0004;
const PSCI_AFFINITY_INFO_64: u32 = 0xc400_0004;
const PSCI_SYSTEM_OFF: u32 = 0x8400_0008;
const PSCI_SYSTEM_RESET: u32 = 0x8400_0009;
const PSCI_FEATURES: u32 = 0x8400_000a;

const PSCI_RET_SUCCESS: u64 = 0;
const PSCI_RET_NOT_SUPPORTED: u64 = (-1i64) as u64;
const PSCI_RET_INVALID_PARAMS: u64 = (-2i64) as u64;
const PSCI_RET_ALREADY_ON: u64 = (-4i64) as u64;

#[derive(Clone, Copy)]
pub struct CpuStart {
    pub pc: u64,
    pub x0: u64,
}

pub struct CpuWakeSlot {
    state: Mutex<Option<CpuStart>>,
    cv: Condvar,
}

impl CpuWakeSlot {
    pub fn new(initial: Option<CpuStart>) -> Self {
        Self { state: Mutex::new(initial), cv: Condvar::new() }
    }

    pub fn start(&self, s: CpuStart) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.is_some() {
            return false;
        }
        *g = Some(s);
        self.cv.notify_all();
        true
    }

    pub fn is_on(&self) -> bool {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).is_some()
    }

    /// Marks this secondary vCPU OFF after `PSCI_CPU_OFF` so
    /// `PSCI_AFFINITY_INFO` reports OFF and a later `PSCI_CPU_ON` can wake
    /// the same parked thread without calling `hv_vcpu_destroy` while the VM
    /// is still running.
    pub fn park(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        *g = None;
    }

    pub fn wait(&self, stop: &AtomicBool) -> Option<CpuStart> {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while g.is_none() && !stop.load(Ordering::Acquire) {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        if stop.load(Ordering::Acquire) {
            return None;
        }
        *g
    }

    pub fn notify_stop(&self) {
        let _g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        self.cv.notify_all();
    }
}

pub type StopCallback = Box<dyn FnOnce(Option<String>) + Send>;

/// Cancellable vCPU startup rendezvous: replaces `std::sync::Barrier` so if any
/// vCPU fails `hv_vcpu_create` or thread spawning aborts, waiting vCPUs unblock
/// immediately instead of deadlocking forever.
pub struct StartRendezvous {
    expected: usize,
    state: Mutex<(usize, bool)>,
    cv: Condvar,
}

impl StartRendezvous {
    pub fn new(expected: usize) -> Self {
        Self { expected, state: Mutex::new((0, false)), cv: Condvar::new() }
    }

    pub fn arrive(&self) -> bool {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if g.1 {
            return false;
        }
        g.0 += 1;
        if g.0 >= self.expected {
            self.cv.notify_all();
            return true;
        }
        while g.0 < self.expected && !g.1 {
            g = self.cv.wait(g).unwrap_or_else(|e| e.into_inner());
        }
        !g.1
    }

    pub fn abort(&self) {
        let mut g = self.state.lock().unwrap_or_else(|e| e.into_inner());
        g.1 = true;
        self.cv.notify_all();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioTarget {
    Console,
    Balloon,
    Rng,
    Blk,
    Vsock,
    Net,
    Fs,
}

/// Immutable `(base, size)` routing table checked before acquiring any device
/// mutex, so slow work on one device (such as balloon reclaim or block fsync)
/// never stalls MMIO accesses to unrelated devices on other vCPUs.
#[derive(Clone, Copy, Debug)]
pub struct MmioRange {
    pub base: u64,
    pub size: u64,
    pub target: MmioTarget,
}

fn lookup_mmio_target(ranges: &[MmioRange], ipa: u64) -> Option<(MmioTarget, u64)> {
    for r in ranges {
        if ipa >= r.base && ipa < r.base + r.size {
            return Some((r.target, ipa - r.base));
        }
    }
    None
}

fn psci_target_cpu(mpidr: u64, num_cpus: usize) -> Option<usize> {
    let idx = usize::try_from(mpidr).ok()?;
    (idx < num_cpus).then_some(idx)
}

pub struct VmShared {
    pub stop: AtomicBool,
    pub mem: Arc<GuestMemory>,
    pub vcpus_ready: StartRendezvous,
    pub vcpu_ids: Mutex<Vec<hv_vcpu_t>>,
    pub wake_slots: Vec<CpuWakeSlot>,
    pub mmio_ranges: Vec<MmioRange>,
    pub console: Mutex<VirtioMmio<VirtioConsole>>,
    pub balloon: Mutex<VirtioMmio<VirtioBalloon>>,
    pub rng: Option<Mutex<VirtioMmio<VirtioRng>>>,
    pub blk: Option<AsyncVirtioMmio<VirtioBlk>>,
    pub vsock: Option<Arc<Mutex<VirtioMmio<VirtioVsock>>>>,
    pub net: Option<Arc<Mutex<VirtioMmio<VirtioNet>>>>,
    pub fs: Option<PooledVirtioMmio<VirtioFs>>,
    pub on_stop: Mutex<Option<StopCallback>>,
}

impl VmShared {
    pub fn request_stop(&self) {
        self.request_stop_with(None);
    }

    pub fn request_stop_with(&self, err: Option<String>) {
        self.stop.store(true, Ordering::Release);
        self.vcpus_ready.abort();
        if let Some(blk) = &self.blk {
            blk.shutdown();
        }
        if let Some(fs) = &self.fs {
            fs.shutdown();
        }
        if let Some(cb) = self.on_stop.lock().unwrap_or_else(|e| e.into_inner()).take() {
            cb(err);
        }
        for slot in &self.wake_slots {
            slot.notify_stop();
        }
        let ids = self.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner());
        if !ids.is_empty() {
            // SAFETY: mutex held across `hv_vcpus_exit` so no sibling vCPU can
            // destroy its handle until the call returns.
            let rc = unsafe { hv_vcpus_exit(ids.as_ptr(), ids.len() as u32) };
            if rc != HV_SUCCESS && rc != HV_NO_DEVICE {
                eprintln!("[kiri-vmm/hvf] hv_vcpus_exit failed: 0x{:08x}", rc as u32);
            }
        }
    }

    fn mmio_read(&self, ipa: u64, size: usize) -> u64 {
        let Some((target, off)) = lookup_mmio_target(&self.mmio_ranges, ipa) else {
            return 0;
        };
        match target {
            MmioTarget::Console => self.console.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(off, size),
            MmioTarget::Balloon => self.balloon.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(off, size),
            MmioTarget::Rng => self.rng.as_ref().map_or(0, |r| r.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(off, size)),
            MmioTarget::Blk => self.blk.as_ref().map_or(0, |d| d.mmio_read(off, size)),
            MmioTarget::Vsock => self.vsock.as_ref().map_or(0, |v| v.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(off, size)),
            MmioTarget::Net => self.net.as_ref().map_or(0, |n| n.lock().unwrap_or_else(|e| e.into_inner()).mmio_read(off, size)),
            MmioTarget::Fs => self.fs.as_ref().map_or(0, |f| f.mmio_read(off, size)),
        }
    }

    fn mmio_write(&self, ipa: u64, size: usize, val: u64) {
        let Some((target, off)) = lookup_mmio_target(&self.mmio_ranges, ipa) else {
            return;
        };
        match target {
            MmioTarget::Console => self.console.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(off, size, val),
            MmioTarget::Balloon => self.balloon.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(off, size, val),
            MmioTarget::Rng => {
                if let Some(r) = &self.rng {
                    r.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(off, size, val);
                }
            }
            MmioTarget::Blk => {
                if let Some(d) = &self.blk {
                    d.mmio_write(off, size, val);
                }
            }
            MmioTarget::Vsock => {
                if let Some(v) = &self.vsock {
                    v.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(off, size, val);
                }
            }
            MmioTarget::Net => {
                if let Some(n) = &self.net {
                    n.lock().unwrap_or_else(|e| e.into_inner()).mmio_write(off, size, val);
                }
            }
            MmioTarget::Fs => {
                if let Some(f) = &self.fs {
                    f.mmio_write(off, size, val);
                }
            }
        }
    }
}

fn sign_extend(val: u64, size: usize, sf64: bool) -> u64 {
    let bits = size * 8;
    let shift = 64 - bits;
    let signed = ((val << shift) as i64) >> shift;
    if sf64 { signed as u64 } else { (signed as u32) as u64 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PsciAction {
    Continue,
    CpuOff,
    SystemStop,
}

fn handle_psci(vcpu: hv_vcpu_t, shared: &VmShared) -> PsciAction {
    let mut x0 = 0u64;
    let mut x1 = 0u64;
    let mut x2 = 0u64;
    let mut x3 = 0u64;
    unsafe {
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X0, &mut x0);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X1, &mut x1);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X2, &mut x2);
        let _ = hv_vcpu_get_reg(vcpu, HV_REG_X3, &mut x3);
    }
    let fid = x0 as u32;
    let mut action = PsciAction::Continue;
    let ret = match fid {
        SMCCC_VERSION => 0x0001_0001,
        SMCCC_ARCH_FEATURES => PSCI_RET_NOT_SUPPORTED,
        PSCI_VERSION => 0x0001_0000, // PSCI 1.0
        PSCI_FEATURES => match x1 as u32 {
            PSCI_VERSION
            | PSCI_CPU_OFF
            | PSCI_CPU_ON_32
            | PSCI_CPU_ON_64
            | PSCI_AFFINITY_INFO_32
            | PSCI_AFFINITY_INFO_64
            | PSCI_SYSTEM_OFF
            | PSCI_SYSTEM_RESET
            | PSCI_FEATURES => PSCI_RET_SUCCESS,
            _ => PSCI_RET_NOT_SUPPORTED,
        },
        PSCI_CPU_ON_32 | PSCI_CPU_ON_64 => {
            if let Some(target) = psci_target_cpu(x1, shared.wake_slots.len())
                && let Some(slot) = shared.wake_slots.get(target)
            {
                if slot.start(CpuStart { pc: x2, x0: x3 }) {
                    PSCI_RET_SUCCESS
                } else {
                    PSCI_RET_ALREADY_ON
                }
            } else {
                PSCI_RET_INVALID_PARAMS
            }
        }
        PSCI_AFFINITY_INFO_32 | PSCI_AFFINITY_INFO_64 => {
            match psci_target_cpu(x1, shared.wake_slots.len()).and_then(|t| shared.wake_slots.get(t)) {
                Some(slot) if slot.is_on() => 0, // ON
                Some(_) => 1,                    // OFF
                None => PSCI_RET_INVALID_PARAMS,
            }
        }
        PSCI_CPU_SUSPEND_32 | PSCI_CPU_SUSPEND_64 => PSCI_RET_SUCCESS,
        PSCI_CPU_OFF => {
            action = PsciAction::CpuOff;
            PSCI_RET_SUCCESS
        }
        PSCI_SYSTEM_OFF => {
            shared.request_stop();
            action = PsciAction::SystemStop;
            PSCI_RET_SUCCESS
        }
        PSCI_SYSTEM_RESET => {
            shared.request_stop_with(Some("guest requested system reset".to_owned()));
            action = PsciAction::SystemStop;
            PSCI_RET_SUCCESS
        }
        _ => PSCI_RET_NOT_SUPPORTED,
    };
    unsafe {
        let _ = hv_vcpu_set_reg(vcpu, HV_REG_X0, ret);
    }
    action
}

const RESET_SYS_REGS: &[u16] = &[
    HV_SYS_REG_SCTLR_EL1,
    HV_SYS_REG_CPACR_EL1,
    HV_SYS_REG_TTBR0_EL1,
    HV_SYS_REG_TTBR1_EL1,
    HV_SYS_REG_TCR_EL1,
    HV_SYS_REG_MAIR_EL1,
    HV_SYS_REG_VBAR_EL1,
    HV_SYS_REG_SP_EL0,
    HV_SYS_REG_SP_EL1,
    HV_SYS_REG_CNTV_CTL_EL0,
];

fn snapshot_reset_sys_regs(vcpu: hv_vcpu_t) -> io::Result<Vec<(u16, u64)>> {
    let mut saved = Vec::with_capacity(RESET_SYS_REGS.len());
    for &reg in RESET_SYS_REGS {
        let mut val = 0u64;
        hv_err("snapshot EL1 sysreg", unsafe { hv_vcpu_get_sys_reg(vcpu, reg, &mut val) })?;
        saved.push((reg, val));
    }
    Ok(saved)
}

fn restore_reset_sys_regs(vcpu: hv_vcpu_t, saved: &[(u16, u64)]) -> io::Result<()> {
    for &(reg, val) in saved {
        hv_err("restore EL1 sysreg", unsafe { hv_vcpu_set_sys_reg(vcpu, reg, val) })?;
    }
    Ok(())
}

pub fn run_vcpu(cpu_idx: usize, shared: Arc<VmShared>) -> io::Result<()> {
    let mut vcpu: hv_vcpu_t = 0;
    let mut exit_raw: *mut hv_vcpu_exit_t = std::ptr::null_mut();
    // SAFETY: created on its own owning OS thread, after `hv_vm_create` + `hv_gic_create`.
    if let Err(e) = hv_err("hv_vcpu_create", unsafe { hv_vcpu_create(&mut vcpu, &mut exit_raw, std::ptr::null_mut()) }) {
        shared.request_stop_with(Some(format!("cpu{cpu_idx}: {e}")));
        return Err(e);
    }
    let exit_ptr = match std::ptr::NonNull::new(exit_raw) {
        Some(p) => p,
        None => {
            let e = io::Error::other("hv_vcpu_create returned null exit pointer");
            shared.request_stop_with(Some(format!("cpu{cpu_idx}: {e}")));
            unsafe {
                let _ = hv_vcpu_destroy(vcpu);
            }
            return Err(e);
        }
    };
    // Set MPIDR_EL1 before synchronizing so all GICv3 redistributors match
    // their FDT CPU IDs before vCPU 0 executes its first instruction.
    if let Err(e) = hv_err("set MPIDR", unsafe { hv_vcpu_set_sys_reg(vcpu, HV_SYS_REG_MPIDR_EL1, cpu_idx as u64) }) {
        shared.request_stop_with(Some(format!("cpu{cpu_idx}: {e}")));
        unsafe {
            let _ = hv_vcpu_destroy(vcpu);
        }
        return Err(e);
    }
    // Snapshot the freshly created vCPU's architectural EL1 reset state so
    // PSCI_CPU_ON after PSCI_CPU_OFF restores MMU-off / clean EL1 state.
    let reset_sys_regs = match snapshot_reset_sys_regs(vcpu) {
        Ok(saved) => saved,
        Err(e) => {
            shared.request_stop_with(Some(format!("cpu{cpu_idx}: {e}")));
            unsafe {
                let _ = hv_vcpu_destroy(vcpu);
            }
            return Err(e);
        }
    };
    {
        let mut ids = shared.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner());
        ids.push(vcpu);
    }
    if !shared.vcpus_ready.arrive() {
        {
            let mut ids = shared.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner());
            ids.retain(|&id| id != vcpu);
        }
        unsafe {
            let _ = hv_vcpu_destroy(vcpu);
        }
        return Ok(());
    }

    let mut booted_once = false;
    let result = (|| -> io::Result<()> {
        'lifecycle: loop {
            let Some(start) = shared.wake_slots[cpu_idx].wait(&shared.stop) else {
                return Ok(());
            };
            if booted_once {
                restore_reset_sys_regs(vcpu, &reset_sys_regs)?;
            }
            booted_once = true;
            unsafe {
                hv_err("set CPSR", hv_vcpu_set_reg(vcpu, HV_REG_CPSR, PSTATE_EL1H))?;
                hv_err("set PC", hv_vcpu_set_reg(vcpu, HV_REG_PC, start.pc))?;
                hv_err("set X0", hv_vcpu_set_reg(vcpu, HV_REG_X0, start.x0))?;
                hv_err("set X1", hv_vcpu_set_reg(vcpu, HV_REG_X1, 0))?;
                hv_err("set X2", hv_vcpu_set_reg(vcpu, HV_REG_X2, 0))?;
                hv_err("set X3", hv_vcpu_set_reg(vcpu, HV_REG_X3, 0))?;
            }

            let mut last_ram_fault: Option<(u64, u64, usize)> = None;
            while !shared.stop.load(Ordering::Acquire) {
                hv_err("hv_vcpu_run", unsafe { hv_vcpu_run(vcpu) })?;
                // SAFETY: `exit_ptr` was validated non-null and stays valid for the lifetime of `vcpu`.
                let exit = unsafe { exit_ptr.read() };
                match exit.reason {
                    HV_EXIT_REASON_CANCELED => {
                        last_ram_fault = None;
                        if shared.stop.load(Ordering::Acquire) {
                            break 'lifecycle;
                        }
                    }
                    HV_EXIT_REASON_VTIMER_ACTIVATED => {
                        last_ram_fault = None;
                        // With hardware `hv_gic`, the framework routes vtimer PPIs directly;
                        // unmask in case a host exit fires.
                        unsafe {
                            let _ = hv_vcpu_set_vtimer_mask(vcpu, false);
                        }
                    }
                    HV_EXIT_REASON_EXCEPTION => {
                        let esr = exit.exception.syndrome;
                        let ec = (esr >> 26) & 0x3f;
                        match ec {
                            // WFI / WFE trapped
                            0x01 => {
                                last_ram_fault = None;
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                                }
                            }
                            // HVC64 (PSCI / SMCCC). Note: ELR_EL2 already points past HVC.
                            0x16 => {
                                last_ram_fault = None;
                                match handle_psci(vcpu, &shared) {
                                    PsciAction::Continue => {}
                                    PsciAction::CpuOff => {
                                        shared.wake_slots[cpu_idx].park();
                                        continue 'lifecycle;
                                    }
                                    PsciAction::SystemStop => break 'lifecycle,
                                }
                            }
                            // SMC64 (if anything invokes SMC instead of HVC). Advance PC by 4.
                            0x17 => {
                                last_ram_fault = None;
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                                }
                                match handle_psci(vcpu, &shared) {
                                    PsciAction::Continue => {}
                                    PsciAction::CpuOff => {
                                        shared.wake_slots[cpu_idx].park();
                                        continue 'lifecycle;
                                    }
                                    PsciAction::SystemStop => break 'lifecycle,
                                }
                            }
                            // Instruction Abort from lower EL
                            0x20 => {
                                let ipa = exit.exception.physical_address;
                                if shared.mem.contains_ipa(ipa) {
                                    shared.mem.wait_for_reclaim();
                                    let mut pc = 0u64;
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    }
                                    if shared.mem.fatal_error().is_none()
                                        && should_retry_ram_abort(&mut last_ram_fault, ipa, pc)
                                    {
                                        continue;
                                    }
                                    if let Some(msg) = ram_abort_error(
                                        ipa,
                                        shared.mem.size(),
                                        shared.mem.fatal_error(),
                                        "instruction abort",
                                        cpu_idx,
                                        esr,
                                    ) {
                                        return Err(io::Error::other(msg));
                                    }
                                }
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                }
                                return Err(io::Error::other(format!(
                                    "cpu{cpu_idx}: unhandled instruction abort ec={ec:#x} esr={esr:#x} pc={pc:#x} ipa={ipa:#x}"
                                )));
                            }
                            // Data Abort from lower EL (MMIO)
                            0x24 => {
                                let ipa = exit.exception.physical_address;
                                // Never dispatch a guest RAM IPA fault to MMIO: wait for any
                                // concurrent reclaim window first so benign reads (such as
                                // load_unaligned_zeropad) retry cleanly once remapped.
                                if shared.mem.contains_ipa(ipa) {
                                    shared.mem.wait_for_reclaim();
                                    let mut pc = 0u64;
                                    unsafe {
                                        let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    }
                                    if shared.mem.fatal_error().is_none()
                                        && should_retry_ram_abort(&mut last_ram_fault, ipa, pc)
                                    {
                                        continue;
                                    }
                                    if let Some(msg) = ram_abort_error(
                                        ipa,
                                        shared.mem.size(),
                                        shared.mem.fatal_error(),
                                        "data abort",
                                        cpu_idx,
                                        esr,
                                    ) {
                                        return Err(io::Error::other(msg));
                                    }
                                }
                                last_ram_fault = None;
                                let isv = (esr >> 24) & 1 != 0;
                                if !isv {
                                    return Err(io::Error::other(format!(
                                        "cpu{cpu_idx}: data abort without ISV at ipa={ipa:#x} esr={esr:#x}"
                                    )));
                                }
                                let sas = ((esr >> 22) & 3) as usize;
                                let size = 1usize << sas;
                                let sse = (esr >> 21) & 1 != 0;
                                let srt = ((esr >> 16) & 0x1f) as u32;
                                let sf64 = (esr >> 15) & 1 != 0;
                                let wnr = (esr >> 6) & 1 != 0;

                                if wnr {
                                    let mut val = 0u64;
                                    if srt != 31 {
                                        unsafe {
                                            let _ = hv_vcpu_get_reg(vcpu, srt, &mut val);
                                        }
                                    }
                                    shared.mmio_write(ipa, size, val);
                                    if let Some(err) = shared.mem.fatal_error() {
                                        return Err(io::Error::other(format!("cpu{cpu_idx}: {err}")));
                                    }
                                } else {
                                    let mut val = shared.mmio_read(ipa, size);
                                    if sse {
                                        val = sign_extend(val, size, sf64);
                                    }
                                    if srt != 31 {
                                        unsafe {
                                            let _ = hv_vcpu_set_reg(vcpu, srt, val);
                                        }
                                    }
                                }
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                                }
                            }
                            // Trapped MSR/MRS: advance PC cleanly
                            0x18 => {
                                last_ram_fault = None;
                                let is_read = (esr & 1) != 0;
                                let rt = ((esr >> 5) & 0x1f) as u32;
                                if is_read && rt != 31 {
                                    unsafe {
                                        let _ = hv_vcpu_set_reg(vcpu, rt, 0);
                                    }
                                }
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                    let _ = hv_vcpu_set_reg(vcpu, HV_REG_PC, pc + 4);
                                }
                            }
                            _ => {
                                let mut pc = 0u64;
                                unsafe {
                                    let _ = hv_vcpu_get_reg(vcpu, HV_REG_PC, &mut pc);
                                }
                                return Err(io::Error::other(format!(
                                    "cpu{cpu_idx}: unhandled exception ec={ec:#x} esr={esr:#x} pc={pc:#x} ipa={:#x}",
                                    exit.exception.physical_address
                                )));
                            }
                        }
                    }
                    other => {
                        return Err(io::Error::other(format!("cpu{cpu_idx}: unexpected exit reason {other}")));
                    }
                }
            }
            break 'lifecycle;
        }
        Ok(())
    })();

    // Remove this vCPU from `vcpu_ids` before signaling siblings and destroying
    // it so `hv_vcpus_exit` never receives an already-destroyed vCPU handle.
    {
        let mut ids = shared.vcpu_ids.lock().unwrap_or_else(|e| e.into_inner());
        ids.retain(|&id| id != vcpu);
    }
    if let Err(ref e) = result {
        shared.request_stop_with(Some(e.to_string()));
    }
    unsafe {
        let _ = hv_vcpu_destroy(vcpu);
    }
    result
}

const MAX_RAM_ABORT_RETRIES: usize = 4;

/// Tracks consecutive guest RAM aborts at the same `(ipa, pc)` so a transient
/// fault during a concurrent reclaim window retries without advancing PC while
/// a permanently unmapped page still fails promptly.
fn should_retry_ram_abort(last: &mut Option<(u64, u64, usize)>, ipa: u64, pc: u64) -> bool {
    match last {
        Some((prev_ipa, prev_pc, count)) if *prev_ipa == ipa && *prev_pc == pc => {
            if *count >= MAX_RAM_ABORT_RETRIES {
                return false;
            }
            *count += 1;
            true
        }
        _ => {
            *last = Some((ipa, pc, 1));
            true
        }
    }
}

/// Returns a fatal error message when a guest abort IPA lies inside guest RAM
/// `[RAM_BASE, RAM_BASE + ram_size)`, preventing unmapped RAM faults from
/// falling through to MMIO dispatch.
fn ram_abort_error(
    ipa: u64,
    ram_size: usize,
    fatal: Option<&str>,
    kind: &str,
    cpu_idx: usize,
    esr: u64,
) -> Option<String> {
    if !ipa_in_ram(ipa, ram_size) {
        return None;
    }
    Some(match fatal {
        Some(err) => format!("cpu{cpu_idx}: {err} ({kind} at ipa={ipa:#x} esr={esr:#x})"),
        None => format!("cpu{cpu_idx}: unmapped guest RAM {kind} at ipa={ipa:#x} esr={esr:#x}"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hvf::mem::RAM_BASE;

    #[test]
    fn ram_abort_error_guards_guest_ram_and_preserves_mmio() {
        let ram_size = 512 * 1024 * 1024;
        // MMIO below RAM_BASE is not treated as a RAM abort.
        assert_eq!(ram_abort_error(0x0a00_0000, ram_size, None, "data abort", 0, 0x9300_0047), None);
        // Address at or past RAM end is outside guest RAM.
        assert_eq!(ram_abort_error(RAM_BASE + ram_size as u64, ram_size, None, "data abort", 0, 0x9300_0047), None);

        // Unmapped RAM abort with ISV=1 must return an error instead of falling through to MMIO.
        let msg = ram_abort_error(RAM_BASE + 0x4000, ram_size, None, "data abort", 1, 0x9300_0047).unwrap();
        assert!(msg.contains("unmapped guest RAM data abort"));

        // When GuestMemory recorded a fatal remap error, surface that root cause.
        let fatal_msg = ram_abort_error(
            RAM_BASE + 0x4000,
            ram_size,
            Some("failed to remap guest memory"),
            "data abort",
            1,
            0x9300_0047,
        )
        .unwrap();
        assert!(fatal_msg.contains("failed to remap guest memory"));

        // Consecutive retries at the same (ipa, pc) stop after MAX_RAM_ABORT_RETRIES.
        let mut last = None;
        for _ in 0..MAX_RAM_ABORT_RETRIES {
            assert!(should_retry_ram_abort(&mut last, RAM_BASE + 0x4000, 0x1000));
        }
        assert!(!should_retry_ram_abort(&mut last, RAM_BASE + 0x4000, 0x1000));
        // A different (ipa, pc) starts a fresh transient retry budget.
        assert!(should_retry_ram_abort(&mut last, RAM_BASE + 0x8000, 0x1004));
    }

    #[test]
    fn psci_target_cpu_rejects_non_zero_upper_affinity_bits() {
        assert_eq!(psci_target_cpu(0, 4), Some(0));
        assert_eq!(psci_target_cpu(3, 4), Some(3));
        assert_eq!(psci_target_cpu(4, 4), None);
        // Upper affinity bits must not alias CPU 0 via `mpidr & 0xff`.
        assert_eq!(psci_target_cpu(0x100, 4), None);
        assert_eq!(psci_target_cpu(0x1_0000_0001, 4), None);
    }

    #[test]
    fn start_rendezvous_unblocks_waiting_vcpus_on_startup_abort() {
        let rv = Arc::new(StartRendezvous::new(2));
        let rv2 = Arc::clone(&rv);
        let (tx, rx) = std::sync::mpsc::channel();
        let h = std::thread::spawn(move || {
            let _ = tx.send(rv2.arrive());
        });
        std::thread::sleep(std::time::Duration::from_millis(10));
        rv.abort();
        let arrived = rx
            .recv_timeout(std::time::Duration::from_millis(500))
            .expect("waiting vCPU must unblock when startup aborts");
        assert!(!arrived);
        h.join().unwrap();

        // Healthy arrival still releases all participants.
        let ok_rv = Arc::new(StartRendezvous::new(2));
        let ok_rv2 = Arc::clone(&ok_rv);
        let h2 = std::thread::spawn(move || ok_rv2.arrive());
        assert!(ok_rv.arrive());
        assert!(h2.join().unwrap());
    }

    #[test]
    fn mmio_range_lookup_routes_directly_by_immutable_address() {
        let ranges = [
            MmioRange { base: 0x0a00_0000, size: 0x200, target: MmioTarget::Console },
            MmioRange { base: 0x0a00_0400, size: 0x200, target: MmioTarget::Blk },
            MmioRange { base: 0x0a00_0800, size: 0x200, target: MmioTarget::Balloon },
            MmioRange { base: 0x0a00_0c00, size: 0x200, target: MmioTarget::Fs },
        ];
        assert_eq!(lookup_mmio_target(&ranges, 0x0a00_0050), Some((MmioTarget::Console, 0x50)));
        assert_eq!(lookup_mmio_target(&ranges, 0x0a00_0c70), Some((MmioTarget::Fs, 0x70)));
        assert_eq!(lookup_mmio_target(&ranges, 0x0a00_0200), None);
    }

    #[test]
    fn cpu_wake_slot_park_allows_psci_cpu_off_and_re_on() {
        let slot = Arc::new(CpuWakeSlot::new(Some(CpuStart { pc: 0x1000, x0: 1 })));
        let stop = Arc::new(AtomicBool::new(false));
        assert!(slot.is_on());
        assert!(!slot.start(CpuStart { pc: 0x2000, x0: 2 }), "already ON must fail");

        // PSCI_CPU_OFF parks the slot so AFFINITY_INFO reports OFF and CPU_ON can re-wake it.
        slot.park();
        assert!(!slot.is_on());

        let s2 = Arc::clone(&slot);
        let stop2 = Arc::clone(&stop);
        let h = std::thread::spawn(move || s2.wait(&stop2).map(|c| (c.pc, c.x0)));
        std::thread::sleep(std::time::Duration::from_millis(10));
        assert!(slot.start(CpuStart { pc: 0x3000, x0: 42 }));
        assert!(slot.is_on());
        assert_eq!(h.join().unwrap(), Some((0x3000, 42)));

        // Parking again and signaling VM stop unblocks wait with None.
        slot.park();
        let s3 = Arc::clone(&slot);
        let stop3 = Arc::clone(&stop);
        let h2 = std::thread::spawn(move || s3.wait(&stop3).is_some());
        std::thread::sleep(std::time::Duration::from_millis(10));
        stop.store(true, Ordering::Release);
        slot.notify_stop();
        assert!(!h2.join().unwrap());
    }
}
