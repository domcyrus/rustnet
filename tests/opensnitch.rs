#[test]
fn opensnitch_reviews_real_full_snapshots_and_incremental_updates() {
    use rustnet_monitor::network::types::{
        ApplicationProtocol, Connection, DpiInfo, HttpsInfo, MatchQuality, Protocol, ProtocolState,
        SshInfo, SshNegotiated, TcpState, TlsInfo, TlsVersion,
    };

    let client = |port, name: &str| {
        let mut conn = Connection::new(
            Protocol::Tcp,
            format!("192.0.2.2:{port}").parse().unwrap(),
            format!("192.0.2.10:{port}").parse().unwrap(),
            ProtocolState::Tcp(TcpState::Established),
        );
        conn.pid = Some(42);
        conn.connection_direction = Some(true);
        conn.executable = Some(std::path::Path::new(name).into());
        conn.attribution_quality = Some(MatchQuality::ExactTuple);
        conn
    };
    let mut tls = client(443, "/usr/bin/curl");
    let mut ssh = client(22, "/usr/bin/ssh");
    let initial = vec![tls.clone(), ssh.clone()];

    tls.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Https(HttpsInfo {
            tls_info: Some(TlsInfo {
                version: Some(TlsVersion::Tls10),
                version_from_server: true,
                key_exchange_group: Some(29),
                key_exchange_from_server: true,
                ..TlsInfo::new()
            }),
        }),
    });
    ssh.dpi_info = Some(DpiInfo {
        application: ApplicationProtocol::Ssh(SshInfo {
            negotiated: Some(Box::new(SshNegotiated {
                kex: Some("mlkem768x25519-sha256".into()),
                strict_kex: true,
                ..Default::default()
            })),
            ..Default::default()
        }),
    });
    let records =
        rustnet_monitor::headless::encode_snapshots_for_test([initial, vec![tls, ssh], Vec::new()])
            .unwrap();
    let full = &records[1].0;
    let stream: Vec<u8> = records
        .iter()
        .flat_map(|(_, delta)| delta.iter().copied())
        .collect();

    for bytes in [full, &stream] {
        let review = rustnet_opensnitch::review(bytes.as_slice(), false).unwrap();
        let report = serde_json::to_value(review).unwrap();
        assert_eq!(report["missing_security"], false);
        let entries = report["entries"].as_array().unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries.iter().all(|e| e["report_only"].is_null()));
        assert_eq!(
            entries[0]["conditions"],
            serde_json::json!({
                "executable":"/usr/bin/curl", "ip":"192.0.2.10", "port":443, "protocol":"tcp"
            })
        );
        assert_eq!(
            entries[0]["findings"],
            serde_json::json!(["tls_deprecated_version"])
        );
        assert!(
            entries[0]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("server selection")
        );
        assert!(
            entries[0]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("x25519")
        );
        assert_eq!(entries[1]["findings"], serde_json::json!([]));
        assert!(
            entries[1]["cryptography"][0]
                .as_str()
                .unwrap()
                .contains("PQ Hybrid")
        );
    }
}
