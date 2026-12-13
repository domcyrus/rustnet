//! Publish a complete, disabled rule set using Linux directory descriptors.
use std::fs::{self, File};
use std::io::{ErrorKind, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

use anyhow::{Context, Result, ensure};
use rustix::fs::{
    AtFlags, CWD, Mode, OFlags, RenameFlags, fstat, mkdirat, openat, renameat_with, unlinkat,
};
use rustix::io::Errno;
use serde_json::{Value, json};

use rustnet_opensnitch::{Action, Entry, Report};

fn identity(path: impl AsRef<Path>) -> std::io::Result<(u64, u64)> {
    let m = fs::metadata(path)?;
    Ok((m.dev(), m.ino()))
}

fn rule(entry: &Entry, action: Action) -> Value {
    let c = &entry.conditions;
    let simple = |operand: &str, data: &str| {
        json!({
            "type":"simple", "operand":operand, "sensitive":true, "data":data
        })
    };
    json!({
        "name":entry.rule_name(action), "created":entry.first_seen,
        "description":"Review shared paths and IPs. Matches all negotiations, including secure ones.",
        "action":action, "duration":"always", "enabled":false, "precedence":false,
        "operator":{"type":"list", "operand":"list", "data":"", "list":[
            simple("process.path",c.executable.as_deref().expect("selected path")),
            simple("dest.ip",&c.ip.to_string()), simple("dest.port",&c.port.to_string()),
            simple("protocol",&c.protocol),
        ]}
    })
}

const DIR: OFlags = OFlags::DIRECTORY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

fn live_directory() -> Result<Option<(u64, u64)>> {
    match identity("/etc/opensnitchd/rules") {
        Ok(id) => Ok(Some(id)),
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::PermissionDenied) => Ok(None),
        Err(e) => Err(e).context("cannot check live rules path"),
    }
}

fn check_location(path: &Path) -> Result<()> {
    ensure!(
        !path
            .components()
            .any(|c| c == Component::ParentDir || c.as_os_str() == "opensnitchd")
            && !path.ancestors().any(|p| p.ends_with("opensnitch/rules")),
        "refusing traversal or OpenSnitch directory"
    );
    Ok(())
}

fn parent(path: &Path, name: &std::ffi::OsStr, live: Option<(u64, u64)>) -> Result<OwnedFd> {
    // Resolve symlinked homes and workspaces, then pin the checked parent.
    let resolved = fs::canonicalize(path)?;
    check_location(&resolved.join(name))?;
    let expected = identity(&resolved)?;
    if let Some(live) = live {
        for ancestor in resolved.ancestors() {
            ensure!(identity(ancestor)? != live, "live rules alias");
        }
    }
    let dir = openat(CWD, &resolved, DIR | OFlags::PATH, Mode::empty())?;
    let stat = fstat(&dir)?;
    ensure!(
        (stat.st_dev, stat.st_ino) == expected,
        "staging parent changed"
    );
    let uid = rustix::process::geteuid().as_raw();
    ensure!(
        (stat.st_uid == uid || stat.st_uid == 0)
            && (stat.st_mode & 0o002 == 0 || stat.st_mode & 0o1000 != 0),
        "unsafe staging parent"
    );
    Ok(dir)
}

fn write(dir: &OwnedFd, name: &str, value: &impl serde::Serialize) -> Result<()> {
    let fd = openat(
        dir,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW,
        Mode::RUSR | Mode::WUSR,
    )?;
    let mut file = File::from(fd);
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}

pub fn export(path: &Path, report: &Report) -> Result<()> {
    ensure!(!report.entries.is_empty(), "empty selection");
    let path = std::env::current_dir()?.join(path);
    check_location(&path)?;
    let name = path
        .file_name()
        .context("expected staging directory name")?;
    let live = live_directory()?;
    let dir = parent(path.parent().context("missing parent")?, name, live)?;
    let flags = match openat(&dir, name, DIR, Mode::empty()) {
        Err(Errno::NOENT) => RenameFlags::NOREPLACE,
        Err(e) => return Err(e).context("expected new or empty directory without symlinks"),
        Ok(existing) => {
            // Also check the final inode against bind mounts of the live directory.
            let stat = fstat(&existing)?;
            ensure!(Some((stat.st_dev, stat.st_ino)) != live, "live rules alias");
            ensure!(
                stat.st_uid == rustix::process::geteuid().as_raw(),
                "directory belongs to another user"
            );
            RenameFlags::empty()
        }
    };
    // All writes are relative to pinned descriptors. renameat2 cannot replace
    // a nonempty directory, even if another writer adds a file during export.
    let tmp = format!(".rustnet-stage-{:016x}", getrandom::u64()?);
    ensure!(name != tmp.as_str(), "reserved directory name");
    mkdirat(&dir, tmp.as_str(), Mode::RWXU)?;
    let result = (|| -> Result<()> {
        let stage = openat(&dir, tmp.as_str(), DIR, Mode::empty())?;
        let stat = fstat(&stage)?;
        ensure!(
            stat.st_uid == rustix::process::geteuid().as_raw() && stat.st_mode & 0o077 == 0,
            "unsafe temporary directory"
        );
        mkdirat(&stage, "rules", Mode::RWXU)?;
        let publish = || -> Result<()> {
            let rules = openat(&stage, "rules", DIR, Mode::empty())?;
            for entry in &report.entries {
                let action = entry.action.context("missing action")?;
                write(
                    &rules,
                    entry
                        .file
                        .as_deref()
                        .and_then(|file| file.strip_prefix("rules/"))
                        .context("missing filename")?,
                    &rule(entry, action),
                )?;
            }
            write(&stage, "manifest.json", report)?;
            let current = fstat(openat(&dir, tmp.as_str(), DIR, Mode::empty())?)?;
            ensure!(
                (stat.st_dev, stat.st_ino) == (current.st_dev, current.st_ino),
                "temporary directory changed"
            );
            renameat_with(&dir, tmp.as_str(), &dir, name, flags)
                .context("output must be new or empty")?;
            Ok(())
        };
        let result = publish();
        if result.is_err() {
            if let Ok(rules) = openat(&stage, "rules", DIR, Mode::empty()) {
                for name in report
                    .entries
                    .iter()
                    .filter_map(|e| e.file.as_deref()?.strip_prefix("rules/"))
                {
                    let _ = unlinkat(&rules, name, AtFlags::empty());
                }
            }
            let _ = unlinkat(&stage, "manifest.json", AtFlags::empty());
            let _ = unlinkat(&stage, "rules", AtFlags::REMOVEDIR);
        }
        result
    })();
    if result.is_err() {
        let _ = unlinkat(&dir, tmp.as_str(), AtFlags::REMOVEDIR);
    }
    result
}
