//! Writes JSON through a private temporary file beside the destination, then
//! renames it over the destination. Shared by the engine's Docker context
//! config (`crates/kiri/src/dockerctx.rs`) and the registry sign-in config
//! (`crates/kiri/src/ui/logins.rs`), which both edit `~/.docker/config.json`
//! holding registry credentials and helper configuration.
//!
//! On Unix, `mode(0o600)` is applied at creation so a permissive umask cannot
//! widen an existing private config.json. On Windows, the temporary file is
//! written inside a private sibling directory and its DACL is replaced with
//! the current user's SID alone before rename (Windows' `fs::rename` carries
//! the source's security descriptor onto the target).

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

use serde_json::Value;

#[cfg(unix)]
const PRIVATE_MODE: u32 = 0o600;

/// Replaces `path` with `bytes` atomically, keeping the file private to the
/// user whatever the umask or inherited folder ACLs.
pub fn replace_private(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let dir = path.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
    fs::create_dir_all(dir)?;
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("config.json");

    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
        let mut stamp = 0u64;
        loop {
            let tmp = dir.join(format!(".{name}.kiri-tmp-{}-{stamp}", std::process::id()));
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true).mode(PRIVATE_MODE);
            match opts.open(&tmp) {
                Ok(mut f) => {
                    let res = (|| {
                        f.write_all(bytes)?;
                        f.set_permissions(fs::Permissions::from_mode(PRIVATE_MODE))?;
                        f.flush()?;
                        fs::rename(&tmp, path)
                    })();
                    if res.is_err() {
                        let _ = fs::remove_file(&tmp);
                    }
                    return res;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && stamp < 32 => stamp += 1,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(windows)]
    {
        use std::os::windows::ffi::OsStrExt as _;
        use std::os::windows::fs::OpenOptionsExt as _;
        use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, PSID};
        use windows_sys::Win32::Security::{
            AddAccessAllowedAce, DACL_SECURITY_INFORMATION, GetLengthSid, GetTokenInformation,
            InitializeAcl, InitializeSecurityDescriptor, PROTECTED_DACL_SECURITY_INFORMATION,
            SetKernelObjectSecurity, SetSecurityDescriptorDacl, TokenUser, TOKEN_QUERY, ACL,
            PSECURITY_DESCRIPTOR, SECURITY_DESCRIPTOR,
        };
        use windows_sys::Win32::Storage::FileSystem::{
            CreateFileW, FILE_SHARE_READ, OPEN_EXISTING, READ_CONTROL, WRITE_DAC,
        };
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        const SHARE_READ: u32 = 0x0000_0001;
        let mut stamp = 0u64;
        loop {
            let private_dir = dir.join(format!(".{name}.kiri-private-{}-{stamp}", std::process::id()));
            match fs::DirBuilder::new().create(&private_dir) {
                Ok(()) => {
                    let tmp = private_dir.join(name);
                    let res = (|| -> io::Result<()> {
                        let mut f = OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .share_mode(SHARE_READ)
                            .open(&tmp)?;
                        f.write_all(bytes)?;
                        f.flush()?;
                        drop(f);
                        let wide: Vec<u16> = tmp.as_os_str().encode_wide().chain(std::iter::once(0)).collect();
                        let handle = unsafe {
                            CreateFileW(wide.as_ptr(), READ_CONTROL | WRITE_DAC, FILE_SHARE_READ, std::ptr::null(), OPEN_EXISTING, 0, 0)
                        };
                        if handle == INVALID_HANDLE_VALUE {
                            return Err(io::Error::last_os_error());
                        }
                        let out = (|| -> io::Result<()> {
                            let mut token: HANDLE = 0;
                            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                                return Err(io::Error::last_os_error());
                            }
                            let mut len = 0u32;
                            let _ = unsafe { GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut len) };
                            let mut info = vec![0u8; len as usize];
                            let ok = unsafe { GetTokenInformation(token, TokenUser, info.as_mut_ptr().cast(), len, &mut len) };
                            unsafe { windows_sys::Win32::Foundation::CloseHandle(token) };
                            if ok == 0 {
                                return Err(io::Error::last_os_error());
                            }
                            let owner = unsafe { std::ptr::read_unaligned(info.as_ptr().cast::<PSID>()) };
                            let sid_len = unsafe { GetLengthSid(owner) } as usize;
                            let mut acl_buf = vec![0u8; 8 + 8 + sid_len];
                            let acl = acl_buf.as_mut_ptr().cast::<ACL>();
                            unsafe {
                                let mut sd: SECURITY_DESCRIPTOR = std::mem::zeroed();
                                let sd_ptr = &mut sd as *mut SECURITY_DESCRIPTOR as PSECURITY_DESCRIPTOR;
                                if InitializeAcl(acl, acl_buf.len() as u32, 2) == 0
                                    || AddAccessAllowedAce(acl, 2, 0x001F_01FF, owner) == 0
                                    || InitializeSecurityDescriptor(sd_ptr, 1) == 0
                                    || SetSecurityDescriptorDacl(sd_ptr, 1, acl, 0) == 0
                                    || SetKernelObjectSecurity(handle, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION, sd_ptr) == 0
                                {
                                    return Err(io::Error::last_os_error());
                                }
                            }
                            Ok(())
                        })();
                        unsafe { windows_sys::Win32::Foundation::CloseHandle(handle) };
                        out?;
                        fs::rename(&tmp, path)
                    })();
                    let _ = fs::remove_dir(&private_dir);
                    return res;
                }
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists && stamp < 32 => stamp += 1,
                Err(e) => return Err(e),
            }
        }
    }

    #[cfg(not(any(unix, windows)))]
    {
        let tmp = dir.join(format!(".{name}.kiri-tmp-{}", std::process::id()));
        fs::write(&tmp, bytes)?;
        let res = fs::rename(&tmp, path);
        if res.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        return res;
    }
}

/// Writes `v` as pretty JSON through [`replace_private`].
pub fn write_json(path: &Path, v: &Value) -> io::Result<()> {
    let bytes = serde_json::to_vec_pretty(v).map_err(io::Error::other)?;
    replace_private(path, &bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replace_private_keeps_the_file_private() {
        let dir = std::env::temp_dir().join(format!("kiri-private-json-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.json");
        write_json(&path, &serde_json::json!({"auths": {"ghcr.io": {}}})).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
