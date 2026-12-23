//! Phase 0 standalone Hypervisor.framework boot, timing, and live memory
//! reclaim verification probe.

#[cfg(not(all(target_os = "macos", target_arch = "aarch64")))]
fn main() {
    eprintln!("hvf_probe requires macOS arm64");
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn main() -> std::io::Result<()> {
    use std::path::PathBuf;
    use std::process::Command;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use kiri_vmm::hvf::mem::{AllocKind, GuestMemory, ReclaimMode};
    use kiri_vmm::hvf::{Phase0Config, Phase0Vm};

    let mut args = std::env::args().skip(1);
    let mut kernel = PathBuf::from("guest/out/Image");
    let mut initrd = PathBuf::from("/tmp/hvf-initrd.cpio");
    let mut memory_mib: u64 = 8192;
    let mut cpus: usize = 4;
    let mut reclaim_mode = ReclaimMode::MadvFreeReusable;
    let mut alloc_kind = AllocKind::Mmap;
    let mut echo_stdout = false;
    let mut timeout_secs: u64 = 180;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--kernel" => kernel = PathBuf::from(args.next().expect("--kernel value")),
            "--initrd" => initrd = PathBuf::from(args.next().expect("--initrd value")),
            "--memory-mib" => memory_mib = args.next().expect("--memory-mib").parse().expect("u64"),
            "--cpus" => cpus = args.next().expect("--cpus").parse().expect("usize"),
            "--reclaim" => {
                reclaim_mode = match args.next().expect("--reclaim").as_str() {
                    "none" => ReclaimMode::None,
                    "free" => ReclaimMode::MadvFree,
                    "reusable" => ReclaimMode::MadvFreeReusable,
                    "unmap-reusable" => ReclaimMode::UnmapReusable,
                    "unmap-free" => ReclaimMode::UnmapFree,
                    "remap" => ReclaimMode::RemapZero,
                    other => panic!("unknown --reclaim {other}"),
                };
            }
            "--alloc" => {
                alloc_kind = match args.next().expect("--alloc").as_str() {
                    "mmap" => AllocKind::Mmap,
                    "hv" => AllocKind::HvAllocate,
                    other => panic!("unknown --alloc {other}"),
                };
            }
            "--echo" => echo_stdout = true,
            "--timeout" => timeout_secs = args.next().expect("--timeout").parse().expect("u64"),
            other => panic!("unknown arg {other}"),
        }
    }

    let pid = std::process::id();
    println!(
        "=== hvf_probe pid={pid} cpus={cpus} memory_mib={memory_mib} alloc={alloc_kind:?} reclaim={reclaim_mode:?} ==="
    );

    let line_buf = Arc::new(Mutex::new(String::new()));
    let ready_logged = Arc::new(AtomicBool::new(false));
    let boot_t0 = Instant::now();

    // Shared weak/option holder for GuestMemory so the console callback can read live reclaim counters.
    let mem_slot: Arc<Mutex<Option<Arc<GuestMemory>>>> = Arc::new(Mutex::new(None));
    let mem_for_cb = Arc::clone(&mem_slot);
    let ready_for_cb = Arc::clone(&ready_logged);
    let line_for_cb = Arc::clone(&line_buf);

    let sample_vmmap = move |tag: &str| {
        let elapsed_ms = boot_t0.elapsed().as_millis();
        let (reclaimed_mib, calls, errs, page_stats) = {
            let g = mem_for_cb.lock().unwrap_or_else(|e| e.into_inner());
            g.as_ref().map_or((0, 0, 0, String::new()), |m| {
                (
                    m.reclaimed_bytes.load(Ordering::Relaxed) >> 20,
                    m.reclaim_calls.load(Ordering::Relaxed),
                    m.reclaim_errors.load(Ordering::Relaxed),
                    query_ram_pages(m.base_addr(), m.size()),
                )
            })
        };
        let out = Command::new("vmmap")
            .args(["--summary", &pid.to_string()])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        let mut fp = String::new();
        let mut total = String::new();
        for l in out.lines() {
            let t = l.trim();
            if t.starts_with("Physical footprint:") {
                fp = t.to_owned();
            } else if t.starts_with("TOTAL, minus reserved") {
                total = t.to_owned();
            }
        }
        println!(
            "[t={elapsed_ms:>6}ms] SAMPLE {tag:<22} | {fp:<36} | {page_stats} | reclaimed={reclaimed_mib}MiB calls={calls} errs={errs} | {total}"
        );
    };

    let on_output: kiri_vmm::hvf::virtio::OutputCallback = Arc::new(move |chunk: &[u8]| {
        let s = String::from_utf8_lossy(chunk);
        let mut buf = line_for_cb.lock().unwrap_or_else(|e| e.into_inner());
        buf.push_str(&s);
        while let Some(nl) = buf.find('\n') {
            let line = buf[..nl].trim_end_matches('\r').to_owned();
            buf.drain(..=nl);
            if line.starts_with("HVF_READY") && !ready_for_cb.swap(true, Ordering::Relaxed) {
                println!("[t={:>6}ms] BOOT_TO_USERSPACE: {line}", boot_t0.elapsed().as_millis());
            } else if let Some(tag) = line.strip_prefix("HVF_SAMPLE ") {
                sample_vmmap(tag.trim());
            } else if line.starts_with("HVF_CHECK ") || line.starts_with("HVF_INFO ") {
                println!("[t={:>6}ms] {line}", boot_t0.elapsed().as_millis());
            }
        }
    });

    let cfg = Phase0Config {
        cpus,
        memory_mib,
        kernel,
        initrd,
        cmdline: "console=hvc0 quiet loglevel=3 panic=-1".to_owned(),
        alloc_kind,
        reclaim_mode,
        echo_stdout,
    };

    let vm = Phase0Vm::start(cfg, on_output)?;
    *mem_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::clone(&vm.mem));

    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    while !vm.shared.stop.load(Ordering::Acquire) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    let final_mib = vm.mem.reclaimed_bytes.load(Ordering::Relaxed) >> 20;
    let final_calls = vm.mem.reclaim_calls.load(Ordering::Relaxed);
    let final_errs = vm.mem.reclaim_errors.load(Ordering::Relaxed);
    *mem_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;

    let res = vm.stop_and_join(Duration::from_secs(1));
    println!(
        "[t={:>6}ms] DONE reclaimed={final_mib}MiB calls={final_calls} errs={final_errs} result={res:?}",
        boot_t0.elapsed().as_millis(),
    );
    res
}

#[cfg(all(target_os = "macos", target_arch = "aarch64"))]
fn query_ram_pages(base: usize, size: usize) -> String {
    const VM_PAGE_QUERY_PAGE_PRESENT: i32 = 0x0001;
    const VM_PAGE_QUERY_PAGE_DIRTY: i32 = 0x0008;
    const VM_PAGE_QUERY_PAGE_PAGED_OUT: i32 = 0x0010;
    const VM_PAGE_QUERY_PAGE_REUSABLE: i32 = 0x0800;
    const PAGE_SIZE: usize = 16384;

    unsafe extern "C" {
        static mach_task_self_: u32;
        fn mach_vm_page_range_query(
            target_map: u32,
            address: u64,
            size: u64,
            dispositions: u64,
            dispositions_count: *mut u64,
        ) -> i32;
    }

    let pages = size / PAGE_SIZE;
    let mut disp = vec![0i32; pages];
    let mut count = pages as u64;
    let kr = unsafe {
        mach_vm_page_range_query(
            mach_task_self_,
            base as u64,
            size as u64,
            disp.as_mut_ptr() as u64,
            &mut count,
        )
    };
    if kr != 0 {
        return format!("mach_query_err={kr}");
    }
    let (mut present, mut dirty, mut paged_out, mut reusable) = (0usize, 0usize, 0usize, 0usize);
    for &d in &disp[..count as usize] {
        if d & VM_PAGE_QUERY_PAGE_PRESENT != 0 {
            present += 1;
        }
        if d & VM_PAGE_QUERY_PAGE_DIRTY != 0 {
            dirty += 1;
        }
        if d & VM_PAGE_QUERY_PAGE_PAGED_OUT != 0 {
            paged_out += 1;
        }
        if d & VM_PAGE_QUERY_PAGE_REUSABLE != 0 {
            reusable += 1;
        }
    }
    let to_mib = |p: usize| (p * PAGE_SIZE) >> 20;
    format!(
        "ram_present={}MiB dirty={}MiB paged_out={}MiB reusable={}MiB",
        to_mib(present),
        to_mib(dirty),
        to_mib(paged_out),
        to_mib(reusable),
    )
}
