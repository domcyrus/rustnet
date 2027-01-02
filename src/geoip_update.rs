//! Explicit, short-lived GeoIP management. Never called from capture workers.
use crate::network::geoip::{DBIP_CREDIT, GeoIpConfig, GeoIpResolver};
use anyhow::{Context, Result, bail, ensure};
use flate2::read::MultiGzDecoder;
use maxminddb::{Reader, geoip2};
use std::fs::{self, File};
use std::io::{self, Read, Seek, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use tempfile::NamedTempFile;
use time::{Date, OffsetDateTime};

const COMPRESSED_LIMIT: u64 = 192 * 1024 * 1024;
const DATABASE_LIMIT: u64 = 512 * 1024 * 1024;
const LICENSE: &str = "https://creativecommons.org/licenses/by/4.0/";

pub(crate) fn run(args: &clap::ArgMatches) -> Result<()> {
    // A setcap installation can grant privileges even when run without sudo.
    #[cfg(target_os = "linux")]
    {
        use caps::CapSet;
        // SAFETY: PR_SET_NO_NEW_PRIVS takes only integer arguments.
        if unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        for set in [CapSet::Inheritable, CapSet::Effective, CapSet::Permitted] {
            caps::clear(None, set)?;
        }
    }

    if let Some(update) = args.subcommand_matches("update") {
        #[cfg(unix)]
        {
            // SAFETY: these identity queries have no arguments or failure cases.
            let regular = unsafe {
                libc::geteuid() != 0
                    && libc::getuid() == libc::geteuid()
                    && libc::getgid() == libc::getegid()
            };
            ensure!(regular, "run without sudo, root, setuid or setgid");
        }
        #[cfg(windows)]
        ensure!(!crate::is_admin(), "run from a non-elevated terminal");

        let dir = GeoIpResolver::user_directory().context("no user data directory")?;
        fs::create_dir_all(&dir)?;
        let location = if update.get_flag("city") {
            "City"
        } else {
            "Country"
        };
        println!("{DBIP_CREDIT} ({LICENSE})");
        let today = OffsetDateTime::now_utc().date();
        for kind in [location, "ASN"] {
            install(&dir, kind, today, download).with_context(|| format!("updating {kind}"))?;
        }
        return status(Some((&dir, location)));
    }
    status(None)
}

fn status(updated: Option<(&Path, &str)>) -> Result<()> {
    let resolver = GeoIpResolver::new(GeoIpConfig::from_paths(None, None, None));
    let mut found = false;
    let mut invalid = false;
    for (kind, path, metadata) in resolver.databases() {
        found = true;
        if let Some(meta) = metadata
            && let Ok(built) = meta.build_time()
        {
            let age = built.elapsed().unwrap_or_default().as_secs() / 86400;
            let unit = if age == 1 { "day" } else { "days" };
            println!(
                "{kind}: {:?}, {age} {unit} old, {path:?}",
                meta.database_type
            );
        } else {
            invalid = true;
            eprintln!("{kind}: invalid MMDB or build timestamp at {path:?}");
        }
    }
    if !found {
        println!("No databases discovered. Run rustnet geoip update to install DB-IP Lite.");
    }
    if let Some((dir, location)) = updated {
        for kind in [location, "ASN"] {
            let installed = dir.join(format!("dbip-{}-lite.mmdb", kind.to_ascii_lowercase()));
            if !resolver.databases().any(|(_, path, _)| path == installed) {
                println!("DB-IP {kind} is installed but another database takes precedence.");
            }
        }
    } else if resolver.uses_dbip() {
        println!("{DBIP_CREDIT} ({LICENSE})");
    }
    ensure!(!invalid, "invalid GeoIP database");
    Ok(())
}

fn open(path: &Path) -> Result<Reader<Vec<u8>>> {
    let meta = path.metadata()?;
    ensure!(meta.is_file(), "expected an MMDB file");
    Ok(Reader::open_readfile(path)?)
}

fn month(date: Date) -> String {
    format!("{:04}-{:02}", date.year(), date.month() as u8)
}

fn install(
    dir: &Path,
    kind: &str,
    today: Date,
    mut fetch: impl FnMut(&str, &Path) -> Result<Option<File>>,
) -> Result<()> {
    let stem = format!("dbip-{}-lite", kind.to_ascii_lowercase());
    let dest = dir.join(format!("{stem}.mmdb"));
    let expected = format!("DBIP-{kind}-Lite");
    let old = open(&dest).ok().and_then(|reader| {
        let meta = reader.metadata();
        meta.database_type
            .starts_with(&expected)
            .then_some(meta.build_epoch)
    });
    let first = today.replace_day(1)?;
    let previous = first.previous_day().context("invalid calendar date")?;
    for date in [today, previous] {
        let edition = month(date);
        if let Some(epoch) = old {
            let built = OffsetDateTime::from_unix_timestamp(epoch.try_into()?)?;
            // Allow editions stamped on the final UTC day before publication.
            let start = date.replace_day(1)?;
            if built.date() >= start.previous_day().unwrap_or(start)
                && (built.date() - today).whole_days() <= 1
            {
                println!("{kind}: already installed at {dest:?}");
                return Ok(());
            }
        }
        let url = format!("https://download.db-ip.com/free/{stem}-{edition}.mmdb.gz");
        println!("Downloading {kind} ({edition})...");
        let Some(archive) = fetch(&url, dir)? else {
            continue;
        };
        let mut temp = NamedTempFile::new_in(dir)?;
        copy_limited(MultiGzDecoder::new(archive), &mut temp, DATABASE_LIMIT)?;
        temp.as_file().sync_all()?;
        let reader = open(temp.path())?;
        let meta = reader.metadata();
        ensure!(
            meta.database_type.starts_with(&expected),
            "expected {expected}"
        );
        ensure!(old.is_none_or(|t| meta.build_epoch >= t), "older database");
        let built = OffsetDateTime::from_unix_timestamp(meta.build_epoch.try_into()?)?;
        let age = (today - built.date()).whole_days();
        ensure!(
            (-1..=62).contains(&age),
            "unexpected build date {} (today {today})",
            built.date()
        );
        let record = reader.lookup("8.8.8.8".parse()?)?;
        let valid = match kind {
            "ASN" => record
                .decode::<geoip2::Asn>()?
                .is_some_and(|a| a.autonomous_system_number.is_some()),
            "City" => record
                .decode::<geoip2::City>()?
                .is_some_and(|c| c.country.iso_code.is_some()),
            _ => record
                .decode::<geoip2::Country>()?
                .is_some_and(|c| c.country.iso_code.is_some()),
        };
        ensure!(valid, "missing {kind} data in test lookup");
        temp.persist(&dest)?;
        println!("Installed {dest:?}");
        return Ok(());
    }
    bail!("current and previous editions unavailable")
}

fn copy_limited(input: impl Read, mut output: impl Write, limit: u64) -> Result<()> {
    let size = io::copy(&mut input.take(limit + 1), &mut output)?;
    ensure!(size <= limit, "GeoIP download exceeds size limit");
    Ok(())
}

// No shell, curl configuration, redirects or HTTP fallback. Only a 404
// prompts a retry for the previous month. Keep the compressed body on disk.
fn download(url: &str, dir: &Path) -> Result<Option<File>> {
    let mut archive = tempfile::tempfile_in(dir)?;
    // Don't leave stderr in an unread pipe while draining the download.
    let mut diagnostics = tempfile::tempfile_in(dir)?;
    let mut child = Command::new("curl")
        .args(["--disable", "--silent", "--show-error", "--proto", "=https"])
        .args(["--connect-timeout", "15", "--max-time", "300"])
        .args(["--write-out", "%{stderr}\n%{http_code}"])
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(diagnostics.try_clone()?)
        .spawn()
        .context("could not start curl; install curl to update GeoIP databases")?;
    let body = child.stdout.take().context("missing curl output")?;
    let copied = copy_limited(body, &mut archive, COMPRESSED_LIMIT);
    if copied.is_err() {
        let _ = child.kill();
    }
    let result = child.wait()?;
    copied?;
    diagnostics.rewind()?;
    let mut message = Vec::new();
    diagnostics.take(4096).read_to_end(&mut message)?;
    if !result.success() {
        let text = String::from_utf8_lossy(&message);
        let detail = text.lines().next().unwrap_or_default().escape_default();
        bail!("curl failed ({result}): {detail}");
    }
    if !download_available(&message)? {
        return Ok(None);
    }
    archive.rewind()?;
    Ok(Some(archive))
}

fn download_available(message: &[u8]) -> Result<bool> {
    match message.trim_ascii() {
        b"404" => Ok(false),
        b"200" => Ok(true),
        code if code.len() == 3 && code.iter().all(u8::is_ascii_digit) => {
            bail!("DB-IP returned HTTP {}", String::from_utf8_lossy(code))
        }
        _ => bail!("cannot read HTTP status from curl; curl 7.63 or newer is required"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use time::macros::date;

    fn gzip(bytes: &[u8]) -> Result<Option<File>> {
        let mut writer = GzEncoder::new(tempfile::tempfile()?, Compression::fast());
        writer.write_all(bytes)?;
        let mut file = writer.finish()?;
        file.rewind()?;
        Ok(Some(file))
    }

    fn city_fixture() -> Vec<u8> {
        // Reuse RustNet's synthetic December fixture with a DB-IP type label.
        // MMDB short UTF-8 strings encode their length in the control byte.
        let mut bytes = include_bytes!(
            "../crates/rustnet-core/src/network/testdata/GeoLite2-City-Test.mmdb.bin"
        )
        .to_vec();
        let label = b"MGeoLite2-City";
        let pos = bytes.windows(label.len()).position(|w| w == label).unwrap();
        bytes.splice(pos..pos + label.len(), *b"NDBIP-City-Lite");
        bytes
    }

    #[test]
    fn fallback_install_and_skip_current_edition() -> Result<()> {
        let bytes = city_fixture();
        let dir = tempfile::tempdir()?;
        let mut calls = 0;
        install(dir.path(), "City", date!(2027 - 01 - 01), |url, _| {
            calls += 1;
            if calls == 1 {
                assert!(url.ends_with("dbip-city-lite-2027-01.mmdb.gz"));
                return Ok(None);
            }
            assert!(url.ends_with("dbip-city-lite-2026-12.mmdb.gz"));
            gzip(&bytes)
        })?;
        assert_eq!(calls, 2);
        assert_eq!(fs::read(dir.path().join("dbip-city-lite.mmdb"))?, bytes);
        install(dir.path(), "City", date!(2027 - 01 - 01), |url, _| {
            assert!(url.ends_with("dbip-city-lite-2027-01.mmdb.gz"));
            Ok(None)
        })?;
        install(dir.path(), "City", date!(2026 - 12 - 31), |_, _| {
            panic!("already current")
        })
    }

    #[test]
    fn dbip_selection_uses_metadata_even_on_renamed_files() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let country = dir.path().join("renamed-country.mmdb");
        let city = dir.path().join("renamed-city.mmdb");
        let mut bytes = city_fixture();
        fs::write(&city, &bytes)?;
        let label = b"NDBIP-City-Lite";
        let pos = bytes.windows(label.len()).position(|w| w == label).unwrap();
        bytes.splice(pos..pos + label.len(), *b"QDBIP-Country-Lite");
        let config = GeoIpConfig::from_paths(country.to_str(), None, city.to_str());
        let epoch = u32::try_from(open(&city)?.metadata().build_epoch)?;
        let pos = bytes
            .windows(4)
            .position(|w| w == epoch.to_be_bytes())
            .unwrap();
        for offset in [-1, 0, 1] {
            bytes[pos..pos + 4]
                .copy_from_slice(&epoch.checked_add_signed(offset).unwrap().to_be_bytes());
            fs::write(&country, &bytes)?;
            let resolver = GeoIpResolver::new(config.clone());
            assert!(resolver.uses_dbip());
            assert_eq!(resolver.databases().count(), if offset > 0 { 2 } else { 1 });
            let info = resolver.lookup("8.8.8.8".parse()?);
            assert_eq!(info.country_code.as_deref(), Some("US"));
        }
        fs::write(&city, b"not a database")?;
        let resolver = GeoIpResolver::new(config);
        assert_eq!(resolver.get_status(), (true, false, false));
        Ok(())
    }

    #[test]
    fn rejects_wrong_type_downgrade_and_invalid_build_dates() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let data = city_fixture();
        let built = Reader::from_source(data.as_slice())?.metadata().build_epoch;
        let today = OffsetDateTime::from_unix_timestamp(built.try_into()?)?.date();
        let wrong = install(dir.path(), "ASN", today, |_, _| gzip(&data)).unwrap_err();
        assert!(wrong.to_string().contains("expected DBIP-ASN-Lite"));
        for delta in [-2, 63] {
            let date = today + time::Duration::days(delta);
            let err = install(dir.path(), "City", date, |_, _| gzip(&data)).unwrap_err();
            assert!(err.to_string().contains(&today.to_string()));
        }
        install(dir.path(), "City", today.previous_day().unwrap(), |_, _| {
            gzip(&data)
        })?;
        let mut older = data.clone();
        let epoch = u32::try_from(built)?;
        let pos = older
            .windows(4)
            .position(|w| w == epoch.to_be_bytes())
            .unwrap();
        older[pos..pos + 4].copy_from_slice(&(epoch - 1).to_be_bytes());
        let err = install(
            dir.path(),
            "City",
            today + time::Duration::days(31),
            |_, _| gzip(&older),
        )
        .unwrap_err();
        assert!(err.to_string().contains("older database"));
        assert_eq!(fs::read(dir.path().join("dbip-city-lite.mmdb"))?, data);
        Ok(())
    }

    #[test]
    fn only_http_404_requests_month_fallback() {
        assert!(download_available(b"\n200").unwrap());
        assert!(!download_available(b"\r\n404").unwrap());
        let err = download_available(b"\n429").unwrap_err();
        assert!(err.to_string().contains("HTTP 429"));
        assert!(
            download_available(b"")
                .unwrap_err()
                .to_string()
                .contains("7.63")
        );
    }

    #[test]
    fn failed_updates_preserve_destination() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("dbip-asn-lite.mmdb");
        fs::write(&path, b"previous")?;
        let today = date!(2027 - 01 - 01);
        let result = install(dir.path(), "ASN", today, |_, _| gzip(b"bad mmdb"));
        assert!(result.is_err());
        let result = install(dir.path(), "ASN", today, |_, _| bail!("offline"));
        assert!(result.is_err());
        assert_eq!(fs::read(path)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }

    #[test]
    fn size_limit_is_inclusive() {
        assert!(copy_limited(&b"abc"[..], io::sink(), 3).is_ok());
        assert!(copy_limited(&b"abcd"[..], io::sink(), 3).is_err());
    }
}
