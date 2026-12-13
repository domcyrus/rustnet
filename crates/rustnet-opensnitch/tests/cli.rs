use std::fs;
use std::process::{Command, Output};

use serde_json::{Value, json};
use tempfile::tempdir;

const TIME: &str = "2026-12-01T15:00:00.000Z";

fn flow(id: &str) -> Value {
    json!({
        "id":id, "protocol":"TCP","direction":"outbound",
        "local":{"ip":"192.0.2.2","port":53000,"address_kind":"unicast"},
        "remote":{"ip":"192.0.2.10","port":443,"address_kind":"unicast"},
        "process":{"executable":"/usr/bin/demo","pid":123,"attribution_match":"exact-tuple"},
        "historic":false, "created_at":TIME, "last_activity":TIME,
        "container":null, "kubernetes":null,
        "security":{"findings":["tls_weak_cipher"],"tls":{"version":"TLS 1.2","version_from_server":true,
        "group":"X25519","group_kind":"Classical","group_from_server":false}},
        "protocol_details":[{"detail":"secret"}], "hostname":"secret.example"
    })
}

fn snapshot(rows: Vec<Value>) -> Value {
    json!({"schema_version":1, "type":"snapshot", "timestamp":TIME,
           "runtime":{"snapshot_generation":1,"capture_status":"healthy"},
           "stats":{"packets_dropped":0,"capture_packets_dropped":0,"interface_packets_dropped":0},
           "connection_count":rows.len(), "connections":rows})
}

fn run(input: &str, args: &[&str]) -> Output {
    let dir = tempdir().unwrap();
    let path = dir.path().join("capture");
    fs::write(&path, input).unwrap();
    Command::new(env!("CARGO_BIN_EXE_rustnet-opensnitch"))
        .arg(path)
        .args(args)
        .output()
        .unwrap()
}

fn report(input: &str) -> Value {
    let result = run(input, &["--json"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn report_only_deduplicates_and_ignores_private_details() {
    let mut inbound = flow("in");
    inbound["direction"] = json!("inbound");
    let mut unknown = flow("unknown");
    unknown["direction"] = Value::Null;
    unknown["security"] = Value::Null;
    let mut other = flow("clean");
    other["remote"]["port"] = json!(8443);
    other["security"] = json!({"findings":[],"ssh":{"negotiated":true,"kex_kind":"PQ Hybrid"}});
    let input = snapshot(vec![flow("a"), flow("b"), inbound, unknown, other]).to_string();
    let r = report(&format!("{input}\n{input}"));
    assert_eq!(r["entries"].as_array().unwrap().len(), 2);
    assert_eq!(r["entries"][0]["findings"], json!(["tls_weak_cipher"]));
    assert!(r.get("action").is_none());
    assert!(!r.to_string().contains("secret"));
    assert!(r.to_string().contains("PQ Hybrid"));
    let out = run(&input, &["--security-findings", "--dry-run"]);
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("offered or unknown") && text.contains("server selection"));
    assert!(!text.contains("8443"));
    assert!(!run(&input, &["--output", "stage"]).status.success());
}

#[test]
fn unsafe_attribution_remains_visible_without_selection() {
    for (key, value) in [
        ("direction", Value::Null),
        ("process", Value::Null),
        ("process", json!({"pid":123,"name":"demo"})),
        ("container", json!({})),
        ("kubernetes", json!({"pod":"test"})),
    ] {
        let mut f = flow("a");
        f[key] = value;
        assert!(report(&snapshot(vec![f]).to_string())["entries"][0]["report_only"].is_string());
    }
    for (field, value) in [
        ("attribution_match", "procfs-relaxed"),
        ("executable", "short"),
        ("executable", "/bin/../demo"),
        ("executable", "/bin/demo (deleted)"),
        ("executable", "/tmp/truncated..."),
        ("executable", "/bin/\u{1b}"),
    ] {
        let mut f = flow("a");
        f["process"][field] = json!(value);
        assert!(report(&snapshot(vec![f]).to_string())["entries"][0]["report_only"].is_string());
    }
}

#[test]
fn incremental_replacement_removal_identity_changes_and_gaps() {
    let mut basic = flow("a");
    basic.as_object_mut().unwrap().remove("security");
    basic["process"] = Value::Null;
    let mut first = snapshot(vec![basic]);
    first["schema_version"] = json!(2);
    first["sequence"] = json!(1);
    first["removed_connection_ids"] = json!([]);
    let mut delta = first.clone();
    delta["type"] = json!("delta");
    delta["sequence"] = json!(2);
    delta["base_sequence"] = json!(1);
    delta["connections"][0] = flow("a");
    let mut removed = delta.clone();
    removed["sequence"] = json!(3);
    removed["base_sequence"] = json!(2);
    removed["removed_connection_ids"] = json!(["a"]);
    removed["connection_count"] = json!(0);
    removed["connections"] = json!([]);
    let active = format!("{first}\n{delta}");
    let input = format!("{active}\n{removed}");
    let r = report(&input);
    assert_eq!(r["missing_security"], true);
    assert_eq!(r["entries"][0]["findings"], json!(["tls_weak_cipher"]));
    assert!(r["entries"][0]["report_only"].is_null());
    assert!(!run(&format!("{first}\n{removed}"), &[]).status.success());
    assert!(!run(&delta.to_string(), &[]).status.success());
    first["sequence"] = json!(5);
    first["connections"][0] = flow("a");
    first["connections"][0]["process"]["pid"] = json!(999);
    let changed = report(&format!("{active}\n{first}"));
    assert_eq!(changed["gaps"], true);
    assert!(changed["entries"][0]["report_only"].is_string());
}

#[test]
fn rejects_invalid_records_before_creating_output() {
    let mut unsupported = snapshot(vec![]);
    unsupported["schema_version"] = json!(3);
    let mut malformed = flow("a");
    malformed["remote"]["port"] = json!(65536);
    let mut missing = flow("b");
    missing.as_object_mut().unwrap().remove("container");
    let valid = snapshot(vec![flow("one")]).to_string();
    let review = report(&valid);
    let id = review["entries"][0]["id"].as_str().unwrap();
    let dir = tempdir().unwrap();
    let path = dir.path().join("out");
    for invalid in [
        "{".into(),
        unsupported.to_string(),
        snapshot(vec![flow("a"), flow("a")]).to_string(),
        snapshot(vec![malformed]).to_string(),
        snapshot(vec![missing]).to_string(),
        " ".repeat(16 * 1024 * 1024 + 1),
    ] {
        let out = run(
            &format!("{valid}\n{invalid}"),
            &["--deny", id, "--output", path.to_str().unwrap()],
        );
        assert!(!out.status.success());
        assert!(!path.exists());
        assert!(String::from_utf8_lossy(&out.stderr).contains("record 2"));
    }
}

#[test]
fn outbound_evidence_resolves_only_the_initiator_for_the_same_tuple() {
    let mut existing = flow("existing");
    existing["direction"] = Value::Null;
    let mut new = flow("new");
    new["local"]["port"] = json!(53001);
    new["security"] = json!({"findings":[]});
    for rows in [
        vec![existing.clone(), new.clone()],
        vec![new.clone(), existing.clone()],
    ] {
        let result = report(&snapshot(rows).to_string());
        let entry = &result["entries"][0];
        assert_eq!(entry["findings"], json!(["tls_weak_cipher"]));
        assert!(entry["report_only"].is_null());
    }

    let mut other = new.clone();
    other["remote"]["port"] = json!(8443);
    let result = report(&snapshot(vec![existing.clone(), other]).to_string());
    assert_eq!(result["entries"][0]["report_only"], "unknown initiator");

    existing["process"]["attribution_match"] = json!("procfs-relaxed");
    let result = report(&snapshot(vec![existing, new]).to_string());
    assert_eq!(
        result["entries"][0]["report_only"],
        "missing or inexact attribution"
    );
}

#[test]
fn restrictions_and_findings_are_combined_before_filtering() {
    let mut container = flow("container");
    container["container"] = json!({"name":"test"});
    container["security"] = json!({"findings":[]});
    let mut weak = flow("weak");
    weak["security"] = json!({"findings":["ssh_weak_kex"]});
    weak["process"]["attribution_match"] = json!("procfs-relaxed");
    let id = report(&snapshot(vec![flow("a")]).to_string())["entries"][0]["id"].clone();
    let input = snapshot(vec![flow("a"), container, weak]).to_string();
    let result = run(&input, &["--json", "--security-findings"]);
    let r: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(r["entries"].as_array().unwrap().len(), 1);
    let entry = &r["entries"][0];
    assert_eq!(entry["id"], id);
    assert_eq!(
        entry["findings"],
        json!(["ssh_weak_kex", "tls_weak_cipher"])
    );
    let reasons = entry["report_only"].as_str().unwrap();
    assert!(reasons.contains("container") && reasons.contains("inexact"));
    let out = run(
        &input,
        &[
            "--security-findings",
            "-o",
            "unused",
            "--allow",
            id.as_str().unwrap(),
        ],
    );
    assert!(String::from_utf8_lossy(&out.stderr).contains("report only"));
}

#[test]
fn completed_flows_do_not_exhaust_active_limit() {
    use std::fmt::Write;
    let mut first = snapshot(vec![flow("0")]);
    first["schema_version"] = json!(2);
    first["sequence"] = json!(1);
    first["removed_connection_ids"] = json!([]);
    let mut input = format!("{first}\n");
    let mut delta = first;
    delta["type"] = json!("delta");
    delta["connections"][0]["security"] = json!({"findings":[]});
    for i in 1..=10000 {
        delta["sequence"] = json!(i + 1);
        delta["base_sequence"] = json!(i);
        delta["removed_connection_ids"] = json!([(i - 1).to_string()]);
        delta["connections"][0]["id"] = json!(i.to_string());
        writeln!(&mut input, "{delta}").unwrap();
    }
    let r = report(&input);
    assert_eq!(r["entries"].as_array().unwrap().len(), 1);
    assert_eq!(r["entries"][0]["findings"], json!(["tls_weak_cipher"]));
}

fn batch() -> String {
    let mut rows = Vec::new();
    for port in [443, 444, 445, 446] {
        let mut row = flow(&port.to_string());
        row["remote"]["port"] = json!(port);
        if port == 444 {
            row["container"] = json!({});
        }
        rows.push(row);
    }
    snapshot(rows).to_string()
}

#[test]
fn stdin_reviews_only_and_noninteractive_staging_needs_choices() {
    use std::io::Write;
    use std::process::Stdio;
    let input = batch();
    let binary = env!("CARGO_BIN_EXE_rustnet-opensnitch");
    let mut child = Command::new(binary)
        .args(["-", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let expected = report(&input);
    assert_eq!(
        serde_json::from_slice::<Value>(&out.stdout).unwrap(),
        expected
    );
    let dir = tempdir().unwrap();
    let output = dir.path().join("review");
    let path = output.to_str().unwrap();
    let id = expected["entries"][0]["id"].as_str().unwrap();
    let stdin = Command::new(binary)
        .args(["-", "-o", path, "--allow", id])
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&stdin.stderr).contains("stdin is report only"));
    let out = run(&input, &["-o", path]);
    assert!(String::from_utf8_lossy(&out.stderr).contains("requires a terminal"));
    assert!(!run(&input, &["-o", path, "--json"]).status.success());
    assert!(!run(&input, &["--allow", id]).status.success());
    assert!(
        !run(&input, &["--dry-run", "-o", path, "--deny", id])
            .status
            .success()
    );
    assert!(!output.exists());
}

#[test]
fn prompt_skips_restricted_tuples_and_cancels_the_whole_batch() {
    let input = batch();
    let mut report = rustnet_opensnitch::review(input.as_bytes(), false).unwrap();
    for cancel in ["d\nq\n", "d\n", "\n\ns\n"] {
        assert!(
            report
                .prompt(cancel.as_bytes(), Vec::new())
                .unwrap()
                .is_empty()
        );
    }
    let mut out = Vec::new();
    let choices = report.prompt(&b"invalid\nd\n\na\n"[..], &mut out).unwrap();
    let text = String::from_utf8(out).unwrap();
    assert_eq!(text.matches("Stage disabled rule?").count(), 4);
    assert!(text.contains("Report only") && text.contains("[4/4]"));
    assert!(text.contains("tls weak cipher") && text.contains("TLS (server selection)"));
    report.select(choices).unwrap();
    let staged = serde_json::to_value(report).unwrap();
    let entries = staged["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0]["conditions"]["port"], 443);
    assert_eq!(entries[0]["action"], "deny");
    assert_eq!(entries[1]["conditions"]["port"], 446);
    assert_eq!(entries[1]["action"], "allow");
}

#[test]
fn prefixes_must_be_unique_even_when_the_other_match_is_report_only() {
    use rustnet_opensnitch::{Action, review};
    let input = batch();
    let mut r = review(input.as_bytes(), false).unwrap();
    r.entries[0].id = "abcdef0123456789".into();
    r.entries[1].id = "abcdef1123456789".into();
    let err = r
        .select(vec![("abcdef".into(), Action::Allow)])
        .unwrap_err();
    assert!(err.to_string().contains("ambiguous"));
    r.select(vec![("ABCDEF0".into(), Action::Deny)]).unwrap();
    assert_eq!(r.entries.len(), 1);
}

#[test]
fn rejects_bad_or_conflicting_choices_before_creating_files() {
    let input = batch();
    let review = report(&input);
    let id = review["entries"][0]["id"].as_str().unwrap();
    let restricted = review["entries"][1]["id"].as_str().unwrap();
    let dir = tempdir().unwrap();
    let out = dir.path().join("review");
    for (bad, error) in [
        (&id[..5], "hexadecimal"),
        ("abcdefg", "hexadecimal"),
        ("0123456789abcdef0", "hexadecimal"),
        ("ffffffffffffffff", "unknown"),
        (restricted, "report only"),
        (&id[..6], "duplicate"),
    ] {
        let result = run(
            &input,
            &["-o", out.to_str().unwrap(), "--deny", id, "--allow", bad],
        );
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains(error));
        assert!(!out.exists());
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
    use std::path::Path;

    fn export(input: &str, path: &Path, action: &str) -> Output {
        let review = report(input);
        let flag = format!("--{action}");
        let mut args = vec!["--output", path.to_str().unwrap()];
        for entry in review["entries"].as_array().unwrap() {
            args.extend([flag.as_str(), entry["id"].as_str().unwrap()]);
        }
        run(input, &args)
    }

    #[test]
    fn mixed_actions_share_one_private_directory() {
        let input = batch();
        let review = report(&input);
        let id = |i: usize| &review["entries"][i]["id"].as_str().unwrap()[..6];
        let dir = tempdir().unwrap();
        let path = dir.path().join("review");
        let out = run(
            &input,
            &[
                "--deny",
                id(0),
                "--allow",
                id(2),
                "-o",
                path.to_str().unwrap(),
                "--json",
            ],
        );
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let manifest: Value =
            serde_json::from_slice(&fs::read(path.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(
            manifest,
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        );
        assert!(manifest.get("action").is_none());
        assert_eq!(manifest["entries"].as_array().unwrap().len(), 2);
        assert_eq!(fs::read_dir(path.join("rules")).unwrap().count(), 2);
        for (i, action) in ["deny", "allow"].into_iter().enumerate() {
            let e = &manifest["entries"][i];
            let file = e["file"].as_str().unwrap();
            assert!(file.starts_with(&format!("rules/rustnet-{action}-")));
            let rule: Value = serde_json::from_slice(&fs::read(path.join(file)).unwrap()).unwrap();
            assert_eq!(e["action"], action);
            assert_eq!(rule["action"], action);
            assert_eq!(rule["enabled"], false);
            assert_eq!(rule["precedence"], false);
        }
    }

    #[test]
    fn exact_disabled_alternatives_are_private_and_reproducible() {
        let a = flow("a");
        let mut b = flow("b");
        b["remote"]["port"] = json!(8443);
        let mut c = flow("c");
        c["protocol"] = json!("UDP");
        c["remote"]["ip"] = json!("2001:db8::2");
        c["local"]["ip"] = json!("2001:db8::1");
        let input = snapshot(vec![a, b, c]).to_string();
        let dir = tempdir().unwrap();
        let one = dir.path().join("one");
        let two = dir.path().join("two");
        fs::create_dir(&two).unwrap();
        for path in [&one, &two] {
            let out = export(&input, path, "deny");
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            assert_eq!(fs::metadata(path).unwrap().mode() & 0o777, 0o700);
        }
        let manifest: Value =
            serde_json::from_slice(&fs::read(one.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["entries"].as_array().unwrap().len(), 3);
        for e in manifest["entries"].as_array().unwrap() {
            let name = e["file"].as_str().unwrap();
            let path = one.join(name);
            assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
            let raw = fs::read(path).unwrap();
            assert_eq!(raw, fs::read(two.join(name)).unwrap());
            let r: Value = serde_json::from_slice(&raw).unwrap();
            assert!(name.starts_with("rules/rustnet-deny-demo-"));
            assert_eq!(name, format!("rules/{}.json", r["name"].as_str().unwrap()));
            assert_eq!(r["enabled"], false);
            assert_eq!(r["precedence"], false);
            assert_eq!(r["action"], "deny");
            assert_eq!(r["operator"]["type"], "list");
            let children = r["operator"]["list"].as_array().unwrap();
            assert_eq!(children.len(), 4);
            let cond = &e["conditions"];
            for (child, (operand, data)) in children.iter().zip([
                ("process.path", cond["executable"].clone()),
                ("dest.ip", cond["ip"].clone()),
                ("dest.port", json!(cond["port"].to_string())),
                (
                    "protocol",
                    json!(if cond["ip"] == "2001:db8::2" {
                        "udp6"
                    } else {
                        "tcp"
                    }),
                ),
            ]) {
                assert_eq!(
                    *child,
                    json!({"type":"simple","sensitive":true,"operand":operand,"data":data})
                );
            }
        }
    }

    #[test]
    fn refuses_stale_output_final_symlinks_traversal_and_live_aliases() {
        let dir = tempdir().unwrap();
        let base = dir.path();
        let link = base.join("alias");
        symlink(base, &link).unwrap();
        let live = base.join("opensnitchd/rules");
        fs::create_dir_all(&live).unwrap();
        symlink(&live, base.join("live-alias")).unwrap();
        let input = snapshot(vec![flow("a")]).to_string();
        let out = base.join("out");
        assert!(export(&input, &out, "allow").status.success());
        let before = fs::read(out.join("manifest.json")).unwrap();
        for path in [
            &out,
            &link,
            &base.join("live-alias/nested"),
            &out.join("../escape"),
            &base.join("opensnitchd"),
        ] {
            assert!(!export(&input, path, "deny").status.success());
        }
        assert_eq!(before, fs::read(out.join("manifest.json")).unwrap());
        assert_eq!(fs::read_dir(base).unwrap().count(), 4);
        assert_eq!(fs::read_dir(live).unwrap().count(), 0);
    }

    #[test]
    fn rejects_rules_under_a_symlink_to_opensnitch() {
        let dir = tempdir().unwrap();
        let parent = dir.path().join("opensnitch");
        fs::create_dir(&parent).unwrap();
        let alias = dir.path().join("alias");
        symlink(&parent, &alias).unwrap();
        let input = snapshot(vec![flow("a")]).to_string();
        let out = export(&input, &alias.join("rules"), "deny");
        assert!(!out.status.success());
        assert!(String::from_utf8_lossy(&out.stderr).contains("OpenSnitch directory"));
        assert_eq!(fs::read_dir(parent).unwrap().count(), 0);
    }

    #[test]
    fn offline_historic_long_path_through_symlinked_group_writable_parent() {
        let dir = tempdir().unwrap();
        let base = dir.path();
        let link = base.join("home");
        symlink(base, &link).unwrap();
        let mut f = flow("historic");
        f["historic"] = json!(true);
        f["process"]["pid"] = json!(999999999);
        f["process"]["executable"] = json!(format!("/opt/{}curl", "long/".repeat(60)));
        let input = snapshot(vec![f]).to_string();
        let path = link.join("review");
        fs::set_permissions(base, fs::Permissions::from_mode(0o777)).unwrap();
        assert!(!export(&input, &path, "deny").status.success());
        fs::set_permissions(base, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(export(&input, &path, "deny").status.success());
        let manifest: Value =
            serde_json::from_slice(&fs::read(path.join("manifest.json")).unwrap()).unwrap();
        let e = &manifest["entries"][0];
        assert!(
            e["file"]
                .as_str()
                .unwrap()
                .starts_with("rules/rustnet-deny-curl-443-")
        );
        assert_eq!(e["includes_historic"], true);
        assert!(
            manifest["limitations"]
                .as_str()
                .unwrap()
                .contains("Kubernetes detection is optional")
        );
    }
}
