//! Named volumes: directories on the VM's data disk, recorded in
//! `state.db` (migrated read-only from legacy `volumes.json` on first boot).
//! Anonymous volumes (an image's VOLUME lines, `-v /path`) are ordinary volumes
//! with generated names that `--rm` and `rm -v` delete.

use std::io;
use std::sync::Arc;
use std::time::SystemTime;

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};

use super::statedb::{KEY_VOLUMES, StateDb, legacy_fingerprint_bytes};

/// Where a volume's data lives inside the VM.
pub fn guest_path(name: &str) -> String {
    format!("/var/lib/kiri/volumes/{name}/_data")
}

/// Docker's rule: `[a-zA-Z0-9][a-zA-Z0-9_.-]*`.
pub fn valid_name(name: &str) -> bool {
    name.bytes().next().is_some_and(|b| b.is_ascii_alphanumeric()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Volume {
    pub name: String,
    pub created_ns: u64,
    #[serde(default)]
    pub labels: serde_json::Value,
    #[serde(default)]
    pub anonymous: bool,
    /// The local driver's options (`--opt`, Compose `driver_opts`):
    /// `type`, `device`, `o`. Empty for a plain directory.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub options: BTreeMap<String, String>,
    /// Integrated WSL distro that created this volume (if any), so a local
    /// bind volume (`o=bind`) resolves relative to `/mnt/wsl/kiri/roots/<distro>`
    /// while keeping `options["device"]` unchanged in `volume inspect`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wsl_distro: Option<String>,
}

#[derive(Debug)]
pub struct Volumes {
    list: Vec<Volume>,
    db: Arc<StateDb>,
}

impl Volumes {
    #[cfg(test)]
    pub fn load(root: &std::path::Path) -> io::Result<Volumes> {
        let db = StateDb::open(root)?;
        Self::load_with_db(root, db)
    }

    pub fn load_with_db(root: &std::path::Path, db: Arc<StateDb>) -> io::Result<Volumes> {
        let legacy = root.join("volumes.json");
        let list = if db.has_pending_corrupt_db() {
            Vec::new()
        } else if db.is_migrated(KEY_VOLUMES)? {
            let rows = db.load_volumes()?;
            let mut out = Vec::with_capacity(rows.len());
            for (name, bytes) in rows {
                match serde_json::from_slice::<Volume>(&bytes) {
                    Ok(v) => out.push(v),
                    Err(e) => {
                        crate::diag::error!("quarantining unreadable volume record in state.db", volume = name, error = e);
                        db.quarantine_row("volumes", &name, &bytes);
                    }
                }
            }
            // If legacy `volumes.json` changed after migration (for example,
            // someone rolled back to v0.3.4, created volumes, and upgraded
            // again), merge only genuinely new volumes (neither in `state.db`
            // nor already seen at migration) so deleted volumes never return.
            if let Ok(Some((stored_fp, seen_legacy))) = db.legacy_state(KEY_VOLUMES) {
                match std::fs::read(&legacy) {
                    Ok(bytes) if legacy_fingerprint_bytes(Some(&bytes)) != stored_fp => {
                        let (from_legacy, copy_ok): (Vec<Volume>, bool) = match serde_json::from_slice(&bytes) {
                            Ok(v) => (v, true),
                            Err(e) => {
                                let salvaged: Vec<Volume> = kiri_image::jsonfile::salvage(&bytes);
                                let copy = kiri_image::jsonfile::keep_copy(&legacy, &bytes);
                                crate::diag::error!(
                                    "legacy volumes.json unreadable during rollback merge: salvaged readable records",
                                    file = legacy.display(),
                                    recovered = salvaged.len(),
                                    copy = copy.as_ref().ok().map(|p| p.display().to_string()).unwrap_or_default(),
                                    error = e
                                );
                                (salvaged, copy.is_ok())
                            }
                        };
                        let mut present: HashSet<String> = out.iter().map(|v| v.name.clone()).collect();
                        let mut all_seen: HashSet<String> = seen_legacy;
                        let mut added = 0usize;
                        for v in from_legacy {
                            let was_seen = !all_seen.insert(v.name.clone());
                            if !was_seen && present.insert(v.name.clone()) {
                                out.push(v);
                                added += 1;
                            }
                        }
                        let seen_vec: Vec<String> = all_seen.into_iter().collect();
                        if copy_ok {
                            let entries: Vec<(String, Vec<u8>)> = out
                                .iter()
                                .filter_map(|v| serde_json::to_vec(v).ok().map(|b| (v.name.clone(), b)))
                                .collect();
                            if added > 0 {
                                crate::diag::info!("merged volumes created in legacy volumes.json after migration", added = added);
                            }
                            if let Err(e) = db.commit_legacy_merge(
                                KEY_VOLUMES,
                                (added > 0).then_some(entries.as_slice()),
                                Some(&bytes),
                                &seen_vec,
                            ) {
                                crate::diag::error!("persisting merged legacy volumes failed", error = e);
                            }
                        }
                        // When `copy_ok` is false, leave the stored fingerprint
                        // unadvanced (and do not queue it into `pending_meta_bytes`)
                        // so ordinary saves cannot mask the damaged legacy file before
                        // a future boot writes a copy.
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        crate::diag::error!(
                            "legacy volumes.json unreadable during rollback check; keeping damage protection active",
                            file = legacy.display(),
                            error = e
                        );
                        db.record_legacy_read_error(format!("could not read {}: {e}", legacy.display()));
                    }
                }
            }
            out
        } else {
            let (raw_list, legacy_bytes): (Vec<Volume>, Option<Vec<u8>>) = match std::fs::read(&legacy) {
                Ok(b) => {
                    let parsed = match serde_json::from_slice(&b) {
                        Ok(v) => v,
                        Err(e) => {
                            let salvaged: Vec<Volume> = kiri_image::jsonfile::salvage(&b);
                            let copy = kiri_image::jsonfile::keep_copy(&legacy, &b).ok();
                            crate::diag::error!(
                                "legacy volumes.json unreadable: salvaged readable records",
                                file = legacy.display(),
                                recovered = salvaged.len(),
                                copy = copy.as_ref().map(|p| p.display().to_string()).unwrap_or_default(),
                                error = e
                            );
                            salvaged
                        }
                    };
                    (parsed, Some(b))
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => (Vec::new(), None),
                Err(e) => return Err(e),
            };
            // Preserve first-entry-wins semantics if legacy JSON held duplicate names.
            let mut seen = HashSet::with_capacity(raw_list.len());
            let list: Vec<Volume> = raw_list
                .into_iter()
                .filter(|v| seen.insert(v.name.clone()))
                .collect();
            let seen_names: Vec<String> = list.iter().map(|v| v.name.clone()).collect();
            db.remember_legacy_state(KEY_VOLUMES, legacy_bytes.as_deref(), &seen_names);
            if db.is_writable() {
                let entries: Vec<(String, Vec<u8>)> = list
                    .iter()
                    .filter_map(|v| serde_json::to_vec(v).ok().map(|b| (v.name.clone(), b)))
                    .collect();
                if let Err(e) = db.migrate_volumes(&entries, legacy_bytes.as_deref(), &seen_names) {
                    crate::diag::error!("migrating volumes into state.db failed; continuing with in-memory volumes", error = e);
                }
            }
            list
        };
        Ok(Volumes { list, db })
    }

    fn save(&self) -> io::Result<()> {
        let entries: Vec<(String, Vec<u8>)> = self
            .list
            .iter()
            .filter_map(|v| serde_json::to_vec(v).ok().map(|b| (v.name.clone(), b)))
            .collect();
        if let Err(e) = self.db.save_volumes(&entries) {
            crate::diag::error!("saving volumes failed", error = e);
            return Err(e);
        }
        Ok(())
    }

    pub fn all(&self) -> &[Volume] {
        &self.list
    }

    pub fn get(&self, name: &str) -> Option<&Volume> {
        self.list.iter().find(|v| v.name == name)
    }

    /// Creates the volume if it does not exist yet; returns it either way.
    pub fn ensure(&mut self, name: &str, labels: serde_json::Value, anonymous: bool) -> Result<Volume, String> {
        self.ensure_with(name, labels, anonymous, BTreeMap::new())
    }

    /// [`Volumes::ensure`] with the local driver's options for a new volume.
    /// An existing volume keeps its own, as Docker's local driver does.
    pub fn ensure_with(&mut self, name: &str, labels: serde_json::Value, anonymous: bool, options: BTreeMap<String, String>) -> Result<Volume, String> {
        self.ensure_with_distro(name, labels, anonymous, options, None)
    }

    pub fn ensure_with_distro(
        &mut self,
        name: &str,
        labels: serde_json::Value,
        anonymous: bool,
        options: BTreeMap<String, String>,
        wsl_distro: Option<String>,
    ) -> Result<Volume, String> {
        if !valid_name(name) {
            return Err(format!("invalid volume name {name:?}: only [a-zA-Z0-9][a-zA-Z0-9_.-] are allowed"));
        }
        if let Some(v) = self.get(name) {
            return Ok(v.clone());
        }
        // Docker's local driver refuses a new one-character name.
        if name.len() == 1 {
            return Err("volume name is too short, names should be at least two alphanumeric characters".into());
        }
        let v = Volume {
            name: name.to_owned(),
            created_ns: SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0),
            labels,
            anonymous,
            options,
            wsl_distro,
        };
        self.list.push(v.clone());
        if let Err(e) = self.save() {
            self.list.pop();
            return Err(format!("failed to persist volume {name}: {e}"));
        }
        Ok(v)
    }

    pub fn forget(&mut self, name: &str) -> io::Result<bool> {
        let Some(pos) = self.list.iter().position(|v| v.name == name) else {
            return Ok(false);
        };
        let removed = self.list.remove(pos);
        if let Err(e) = self.save() {
            self.list.insert(pos, removed);
            return Err(e);
        }
        Ok(true)
    }
}

/// Checks `DriverOpts` for the local driver as Docker's does: only `type`,
/// `device` and `o`, and none of them alone (`size` needs a quota-capable
/// filesystem, which the data disk is not).
pub fn local_options(opts: &serde_json::Value) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    let Some(map) = opts.as_object() else { return Ok(out) };
    for (k, v) in map {
        let v = v.as_str().unwrap_or_default();
        match k.as_str() {
            "type" | "device" | "o" => {}
            "size" => return Err("quota size requested but no quota support".into()),
            _ => return Err(format!("invalid option: {k:?}")),
        }
        if v.contains(['\t', '\n', '\0']) {
            return Err(format!("invalid value for option {k:?}"));
        }
        out.insert(k.clone(), v.to_owned());
    }
    for (opt, needs) in [("device", &["type"][..]), ("type", &["device"]), ("o", &["device", "type"])] {
        if out.contains_key(opt) {
            if let Some(missing) = needs.iter().find(|n| !out.contains_key(**n)) {
                return Err(format!("missing required option: {missing:?}"));
            }
        }
    }
    if out.get("type").map(String::as_str) == Some("cifs") {
        let host = out["device"].strip_prefix("//").and_then(|d| d.split('/').next()).unwrap_or("");
        if host.rsplit_once(':').is_some_and(|(_, p)| p.bytes().all(|b| b.is_ascii_digit())) && !host.ends_with(']') {
            return Err("port not allowed in CIFS device URL, include 'port' in 'o='".into());
        }
    }
    Ok(out)
}

/// Mount flags by option word, as Docker's `mount.ParseOptions` reads `o`:
/// (word, clears the flag, flag). Everything else is filesystem data.
const MOUNT_FLAGS: [(&str, bool, u64); 25] = [
    ("defaults", false, 0),
    ("ro", false, 1),
    ("rw", true, 1),
    ("suid", true, 2),
    ("nosuid", false, 2),
    ("dev", true, 4),
    ("nodev", false, 4),
    ("exec", true, 8),
    ("noexec", false, 8),
    ("sync", false, 16),
    ("async", true, 16),
    ("remount", false, 32),
    ("mand", false, 64),
    ("nomand", true, 64),
    ("dirsync", false, 128),
    ("atime", true, 1024),
    ("noatime", false, 1024),
    ("diratime", true, 2048),
    ("nodiratime", false, 2048),
    ("bind", false, 4096),
    ("rbind", false, 4096 | 16384),
    ("relatime", false, 1 << 21),
    ("norelatime", true, 1 << 21),
    ("strictatime", false, 1 << 24),
    ("nostrictatime", true, 1 << 24),
];

/// Propagation words: Docker's mount sets them on the mount afterwards;
/// a volume's own mount point is private here, so they change nothing.
const PROPAGATION: [&str; 8] = ["private", "rprivate", "shared", "rshared", "slave", "rslave", "unbindable", "runbindable"];

/// `o` as mount(2) takes it: flags and the data string.
pub fn mount_options(o: &str) -> (u64, String) {
    let mut flags = 0;
    let mut data = Vec::new();
    for word in o.split(',').filter(|w| !w.is_empty()) {
        if let Some((_, clear, f)) = MOUNT_FLAGS.iter().find(|(w, _, _)| *w == word) {
            if *clear {
                flags &= !f;
            } else {
                flags |= f;
            }
        } else if !PROPAGATION.contains(&word) {
            data.push(word);
        }
    }
    (flags, data.join(","))
}

/// The extra fields a volume mount carries to the guest when the volume
/// has options: `\ttype\tdevice\tflags(hex)\tdata`; empty when it has none.
/// `host_path` maps a bind device to the guest's path for it; `resolve`
/// turns an NFS or CIFS server name into an address (None leaves it, and
/// the guest reports it at start, as Docker does).
pub fn guest_mount_fields(options: &BTreeMap<String, String>, host_path: impl Fn(&str) -> String, resolve: impl Fn(&str) -> Option<String>) -> String {
    let Some(kind) = options.get("type").filter(|t| !t.is_empty()) else { return String::new() };
    let device = options.get("device").cloned().unwrap_or_default();
    let (flags, mut data) = mount_options(options.get("o").map_or("", String::as_str));
    let device = if flags & 4096 != 0 {
        // A bind of a host directory. TODO(windows): a `C:\...` device from
        // the Windows CLI needs the same drive-letter translation as binds.
        host_path(&device)
    } else if kind == "cifs" {
        cifs_device(&device, &resolve)
    } else {
        device
    };
    // Docker resolves `addr=` for nfs and cifs alike; the kernel takes only
    // an address there.
    if kind.starts_with("nfs") || kind == "cifs" {
        data = data
            .split(',')
            .map(|w| match w.strip_prefix("addr=") {
                Some(a) if a.parse::<std::net::IpAddr>().is_err() => resolve(a).map_or_else(|| w.to_owned(), |ip| format!("addr={ip}")),
                _ => w.to_owned(),
            })
            .collect::<Vec<_>>()
            .join(",");
    }
    format!("\t{kind}\t{device}\t{flags:x}\t{data}")
}

/// `//server/share` with the server as an address: the kernel's cifs
/// client takes an address, not a name, without a userspace resolver.
fn cifs_device(device: &str, resolve: &impl Fn(&str) -> Option<String>) -> String {
    let Some(rest) = device.strip_prefix("//") else { return device.to_owned() };
    let (host, share) = rest.split_once('/').unwrap_or((rest, ""));
    if host.parse::<std::net::IpAddr>().is_ok() {
        return device.to_owned();
    }
    match resolve(host) {
        Some(ip) if share.is_empty() => format!("//{ip}"),
        Some(ip) => format!("//{ip}/{share}"),
        None => device.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn local_options_like_docker() {
        let o = local_options(&json!({"type": "none", "o": "bind", "device": "/Users/me/data"})).unwrap();
        assert_eq!(o.len(), 3);
        assert!(local_options(&json!({})).unwrap().is_empty());
        assert!(local_options(&serde_json::Value::Null).unwrap().is_empty());
        assert_eq!(local_options(&json!({"type": "nfs"})).unwrap_err(), "missing required option: \"device\"");
        assert_eq!(local_options(&json!({"device": ":/x"})).unwrap_err(), "missing required option: \"type\"");
        assert_eq!(local_options(&json!({"o": "addr=1.2.3.4", "type": "nfs"})).unwrap_err(), "missing required option: \"device\"");
        assert_eq!(local_options(&json!({"foo": "bar"})).unwrap_err(), "invalid option: \"foo\"");
        assert_eq!(local_options(&json!({"size": "1g"})).unwrap_err(), "quota size requested but no quota support");
        assert!(local_options(&json!({"type": "cifs", "device": "//nas:445/share"})).is_err());
        assert!(local_options(&json!({"type": "cifs", "device": "//nas/share", "o": "port=445"})).is_ok());
    }

    #[test]
    fn o_splits_into_flags_and_data() {
        assert_eq!(mount_options("bind"), (4096, String::new()));
        assert_eq!(mount_options("rbind,ro"), (4096 | 16384 | 1, String::new()));
        assert_eq!(mount_options("size=100m,uid=1000"), (0, "size=100m,uid=1000".into()));
        assert_eq!(mount_options("addr=10.0.0.5,rw,nfsvers=4,noexec"), (8, "addr=10.0.0.5,nfsvers=4".into()));
        assert_eq!(mount_options("ro,rw,rprivate"), (0, String::new()));
    }

    #[test]
    fn guest_fields() {
        let opts = |v: serde_json::Value| local_options(&v).unwrap();
        let mac = |p: &str| format!("/mnt/mac{p}");
        let dns = |h: &str| (h == "nas.local").then(|| "10.0.0.9".to_owned());
        assert_eq!(guest_mount_fields(&BTreeMap::new(), mac, dns), "");
        assert_eq!(guest_mount_fields(&opts(json!({"type": "none", "o": "bind", "device": "/Users/me/d"})), mac, dns), "\tnone\t/mnt/mac/Users/me/d\t1000\t");
        assert_eq!(
            guest_mount_fields(&opts(json!({"type": "tmpfs", "device": "tmpfs", "o": "size=100m,uid=1000"})), mac, dns),
            "\ttmpfs\ttmpfs\t0\tsize=100m,uid=1000"
        );
        assert_eq!(
            guest_mount_fields(&opts(json!({"type": "nfs", "device": ":/export", "o": "addr=nas.local,rw,nfsvers=4"})), mac, dns),
            "\tnfs\t:/export\t0\taddr=10.0.0.9,nfsvers=4"
        );
        // A name that does not resolve is left for the guest to report.
        assert_eq!(guest_mount_fields(&opts(json!({"type": "nfs", "device": ":/e", "o": "addr=gone"})), mac, dns), "\tnfs\t:/e\t0\taddr=gone");
        assert_eq!(
            guest_mount_fields(&opts(json!({"type": "cifs", "device": "//nas.local/share", "o": "username=u,password=p"})), mac, dns),
            "\tcifs\t//10.0.0.9/share\t0\tusername=u,password=p"
        );
    }

    #[test]
    fn a_cifs_addr_is_resolved_like_an_nfs_one() {
        let opts = |v: serde_json::Value| local_options(&v).unwrap();
        let dns = |h: &str| (h == "nas.local").then(|| "10.0.0.9".to_owned());
        assert_eq!(
            guest_mount_fields(&opts(json!({"type": "cifs", "device": "//nas.local/share", "o": "addr=nas.local,username=u,password=p"})), str::to_owned, dns),
            "\tcifs\t//10.0.0.9/share\t0\taddr=10.0.0.9,username=u,password=p"
        );
        assert_eq!(
            guest_mount_fields(&opts(json!({"type": "cifs", "device": "//10.0.0.9/share", "o": "addr=gone,username=u"})), str::to_owned, dns),
            "\tcifs\t//10.0.0.9/share\t0\taddr=gone,username=u"
        );
    }

    #[test]
    fn a_new_one_character_name_is_refused_as_docker_does() {
        let d = std::env::temp_dir().join(format!("kiri-volumes-short-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let mut v = Volumes::load(&d).unwrap();
        assert_eq!(v.ensure("a", json!({}), false).unwrap_err(), "volume name is too short, names should be at least two alphanumeric characters");
        assert!(v.get("a").is_none());
        v.ensure("ab", json!({}), false).unwrap();
        drop(v);
        // One made before this rule (in legacy volumes.json) keeps working after migration.
        let _ = std::fs::remove_file(d.join(super::super::statedb::FILE_NAME));
        let legacy = json!([{"name": "a", "created_ns": 1, "labels": {}, "anonymous": false}]);
        std::fs::write(d.join("volumes.json"), serde_json::to_vec(&legacy).unwrap()).unwrap();
        let mut v = Volumes::load(&d).unwrap();
        assert_eq!(v.ensure("a", json!({}), false).unwrap().name, "a");
        drop(v);
        let _ = std::fs::remove_dir_all(&d);
    }
}
