use crate::network::dpi::CryptoGrade;
use crate::network::types::{SshConnectionState, SshInfo, SshKexInit, SshNegotiated, SshVersion};
use log::debug;

/// Maximum byte length accepted for a single RFC 4253 §7.1 KEXINIT name-list.
const MAX_KEXINIT_LIST_BYTES: usize = 8192;
/// Maximum algorithm entries retained per KEXINIT name-list.
const MAX_KEXINIT_ENTRIES: usize = 64;
/// Tag lengths of the AES-GCM ciphers and the `-etm@openssh.com` MACs, which
/// follow a packet whose length field is sent unencrypted.
const CLEAR_LENGTH_TAG_LENS: [usize; 6] = [8, 12, 16, 20, 32, 64];

/// Classification of a negotiated SSHv2 key-exchange algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SshKexKind {
    /// Post-quantum hybrid key exchange (OpenSSH 9.9+/10.x default `mlkem768x25519-sha256`,
    /// `sntrup761x25519-sha512`, IETF ML-KEM hybrids).
    PqHybrid,
    /// Modern classical ECDH / Curve25519 / strong FFDH (SHA-256/512).
    ClassicalModern,
    /// Deprecated SHA-1 key exchange (`diffie-hellman-group14-sha1`, `group-exchange-sha1`).
    Weak,
    /// Cryptographically broken 1024-bit DH + SHA-1 (`diffie-hellman-group1-sha1`).
    Broken,
    /// Unknown/vendor algorithm.
    Unknown,
}

impl SshKexKind {
    pub const fn label(self) -> Option<&'static str> {
        match self {
            Self::PqHybrid => Some("PQ Hybrid"),
            Self::ClassicalModern => Some("Classical"),
            Self::Weak => Some("Weak"),
            Self::Broken => Some("Broken"),
            Self::Unknown => None,
        }
    }
}

fn is_rfc5647_gcm(name: &str) -> bool {
    matches!(name, "AEAD_AES_128_GCM" | "AEAD_AES_256_GCM")
}

/// AEAD ciphers provide integrity without a separate MAC. RFC 5647 still
/// requires the same algorithm to be selected in the MAC list.
pub fn is_ssh_aead_cipher(name: &str) -> bool {
    is_rfc5647_gcm(name)
        || matches!(
            name,
            "chacha20-poly1305@openssh.com" | "aes128-gcm@openssh.com" | "aes256-gcm@openssh.com"
        )
}

/// Classify a negotiated SSHv2 key-exchange algorithm.
pub fn classify_ssh_kex(name: &str) -> (SshKexKind, Option<&'static str>) {
    match name {
        "mlkem768x25519-sha256"
        | "sntrup761x25519-sha512"
        | "sntrup761x25519-sha512@openssh.com"
        | "mlkem768nistp256-sha256"
        | "mlkem1024nistp384-sha384" => (SshKexKind::PqHybrid, None),
        "curve25519-sha256"
        | "curve25519-sha256@libssh.org"
        | "curve448-sha512"
        | "ecdh-sha2-nistp256"
        | "ecdh-sha2-nistp384"
        | "ecdh-sha2-nistp521"
        | "diffie-hellman-group14-sha256"
        | "diffie-hellman-group16-sha512"
        | "diffie-hellman-group18-sha512"
        | "diffie-hellman-group-exchange-sha256" => (SshKexKind::ClassicalModern, None),
        "diffie-hellman-group1-sha1" => (
            SshKexKind::Broken,
            Some("1024-bit Oakley Group 2 + SHA-1 broken KEX"),
        ),
        n if n.starts_with("gss-group1-sha1-") => (
            SshKexKind::Broken,
            Some("1024-bit GSS Group 1 + SHA-1 broken KEX"),
        ),
        "diffie-hellman-group14-sha1" | "diffie-hellman-group-exchange-sha1" => {
            (SshKexKind::Weak, Some("deprecated SHA-1 key exchange"))
        }
        n if n.starts_with("gss-group14-sha1-") || n.starts_with("gss-gex-sha1-") => {
            (SshKexKind::Weak, Some("deprecated SHA-1 GSS key exchange"))
        }
        _ => (SshKexKind::Unknown, None),
    }
}

/// Format an SSHv2 KEX algorithm with its category suffix.
pub fn format_ssh_kex(name: &str) -> String {
    match classify_ssh_kex(name).0.label() {
        Some(label) => format!("{name} ({label})"),
        None => name.to_string(),
    }
}

/// Classify a negotiated SSHv2 server host-key algorithm.
pub fn classify_ssh_host_key(name: &str) -> (CryptoGrade, Option<&'static str>) {
    match name {
        "ssh-dss" | "ssh-dss-cert-v01@openssh.com" => (
            CryptoGrade::Broken,
            Some("1024-bit DSA broken host key (removed in OpenSSH 10.0)"),
        ),
        "ssh-rsa" | "ssh-rsa-cert-v01@openssh.com" => (
            CryptoGrade::Weak,
            Some("deprecated SHA-1 RSA host key (use rsa-sha2-256/512 or ed25519)"),
        ),
        "ssh-ed25519"
        | "ssh-ed25519-cert-v01@openssh.com"
        | "sk-ssh-ed25519@openssh.com"
        | "sk-ssh-ed25519-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp256"
        | "ecdsa-sha2-nistp384"
        | "ecdsa-sha2-nistp521"
        | "ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp384-cert-v01@openssh.com"
        | "ecdsa-sha2-nistp521-cert-v01@openssh.com"
        | "sk-ecdsa-sha2-nistp256@openssh.com"
        | "sk-ecdsa-sha2-nistp256-cert-v01@openssh.com"
        | "rsa-sha2-256"
        | "rsa-sha2-512"
        | "rsa-sha2-256-cert-v01@openssh.com"
        | "rsa-sha2-512-cert-v01@openssh.com" => (CryptoGrade::Recommended, None),
        _ => (CryptoGrade::Unknown, None),
    }
}

/// Classify a negotiated SSHv2 cipher algorithm, returning `(grade, is_aead, is_cbc, reason)`.
pub fn classify_ssh_cipher(name: &str) -> (CryptoGrade, bool, bool, Option<&'static str>) {
    match name {
        n if is_ssh_aead_cipher(n) => (CryptoGrade::Recommended, true, false, None),
        "aes128-ctr" | "aes192-ctr" | "aes256-ctr" => {
            (CryptoGrade::Recommended, false, false, None)
        }
        "aes128-cbc" | "aes192-cbc" | "aes256-cbc" => (
            CryptoGrade::Weak,
            false,
            true,
            Some("deprecated CBC mode cipher"),
        ),
        "none" => (
            CryptoGrade::Broken,
            false,
            false,
            Some("unencrypted SSH cipher (none)"),
        ),
        "arcfour" | "arcfour128" | "arcfour256" => (
            CryptoGrade::Broken,
            false,
            false,
            Some("RC4 broken stream cipher"),
        ),
        "3des-cbc" | "blowfish-cbc" | "cast128-cbc" => (
            CryptoGrade::Broken,
            false,
            true,
            Some("broken 64-bit block CBC cipher"),
        ),
        "rijndael-cbc@lysator.liu.se" => (
            CryptoGrade::Weak,
            false,
            true,
            Some("legacy CBC mode cipher"),
        ),
        _ => (CryptoGrade::Unknown, false, name.ends_with("-cbc"), None),
    }
}

/// Classify a negotiated SSHv2 MAC algorithm, returning `(grade, is_etm, reason)`.
pub fn classify_ssh_mac(name: &str) -> (CryptoGrade, bool, Option<&'static str>) {
    let is_etm = name.ends_with("-etm@openssh.com");
    match name {
        "hmac-sha2-256-etm@openssh.com"
        | "hmac-sha2-512-etm@openssh.com"
        | "umac-128-etm@openssh.com"
        | "hmac-sha2-256"
        | "hmac-sha2-512"
        | "umac-128@openssh.com" => (CryptoGrade::Recommended, is_etm, None),
        "hmac-sha1"
        | "hmac-sha1-etm@openssh.com"
        | "hmac-sha1-96"
        | "hmac-sha1-96-etm@openssh.com" => {
            (CryptoGrade::Weak, is_etm, Some("deprecated SHA-1 MAC"))
        }
        "umac-64@openssh.com" | "umac-64-etm@openssh.com" => (
            CryptoGrade::Weak,
            is_etm,
            Some("64-bit truncated UMAC-64 tag"),
        ),
        "hmac-ripemd160" | "hmac-ripemd160@openssh.com" | "hmac-ripemd160-etm@openssh.com" => {
            (CryptoGrade::Weak, is_etm, Some("deprecated RIPEMD-160 MAC"))
        }
        "none" => (
            CryptoGrade::Broken,
            false,
            Some("unauthenticated SSH MAC (none)"),
        ),
        "hmac-md5" | "hmac-md5-96" | "hmac-md5-etm@openssh.com" | "hmac-md5-96-etm@openssh.com" => {
            (CryptoGrade::Broken, is_etm, Some("broken MD5 MAC"))
        }
        _ => (CryptoGrade::Unknown, is_etm, None),
    }
}

/// Whether the negotiated SSHv2 session is exposed to the Terrapin prefix
/// truncation attack (`CVE-2023-48795`): missing `kex-strict` on either side
/// while negotiating ChaCha20-Poly1305 or a CBC cipher with Encrypt-then-MAC.
pub fn is_ssh_terrapin_vulnerable(neg: &SshNegotiated) -> bool {
    if neg.strict_kex {
        return false;
    }
    let dir_vulnerable = |cipher: Option<&str>, mac: Option<&str>| -> bool {
        let Some(c) = cipher else {
            return false;
        };
        if c == "chacha20-poly1305@openssh.com" {
            return true;
        }
        let (_, _, is_cbc, _) = classify_ssh_cipher(c);
        is_cbc && mac.is_some_and(|m| m.ends_with("-etm@openssh.com"))
    };
    dir_vulnerable(neg.cipher_c2s.as_deref(), neg.mac_c2s.as_deref())
        || dir_vulnerable(neg.cipher_s2c.as_deref(), neg.mac_s2c.as_deref())
}

/// Intersect client and server preference lists per RFC 4253 §7.1 (client
/// preference order), remaining sound when either list was truncated by a TCP
/// MSS boundary:
/// - If `server_truncated` is `false`, every intact prefix entry in `client`
///   outranks any truncated tail entry in `client`, so the first match in
///   `client` that appears in `server` is exact (otherwise `None`).
/// - If `server_truncated` is `true`, only `client.first()` can be proved to be
///   the negotiated algorithm (when present in the observed `server` prefix),
///   because an earlier client choice missing from `server` might sit in the
///   server's truncated tail.
fn negotiate_list(client: &[String], server: &[String], server_truncated: bool) -> Option<String> {
    if server_truncated {
        let first = client.first()?;
        server.iter().any(|s| s == first).then(|| first.clone())
    } else {
        client
            .iter()
            .find(|c| server.iter().any(|s| s == *c))
            .cloned()
    }
}

/// Deterministically intersect client and server `SSH_MSG_KEXINIT` algorithm
/// lists per RFC 4253 §7.1 (client preference order).
///
/// Returns `None` when the two offers are provably incompatible (so SSH must
/// disconnect rather than establish a session):
/// - No common key-exchange algorithm (`kex_algorithms` is always complete).
/// - Complete host-key, cipher, compression or required MAC lists are disjoint.
/// - The selected cipher and MAC violate RFC 5647 §5.1.
pub(crate) fn negotiate_ssh_kexinit(
    client: &SshKexInit,
    server: &SshKexInit,
) -> Option<SshNegotiated> {
    let kex = negotiate_list(&client.kex_algorithms, &server.kex_algorithms, false)?;

    // Compression is mandatory in each direction (RFC 4253 §7.1). A missing
    // tail can hide a common choice, but two complete disjoint lists prove failure.
    for (flag, offered, supported) in [
        (
            SshKexInit::TRUNC_COMPRESSION_C2S,
            &client.compression_c2s,
            &server.compression_c2s,
        ),
        (
            SshKexInit::TRUNC_COMPRESSION_S2C,
            &client.compression_s2c,
            &server.compression_s2c,
        ),
    ] {
        if !client.is_truncated(flag)
            && !server.is_truncated(flag)
            && !offered.iter().any(|name| supported.contains(name))
        {
            return None;
        }
    }

    let host_key = negotiate_list(
        &client.host_key_algorithms,
        &server.host_key_algorithms,
        server.is_truncated(SshKexInit::TRUNC_HOST_KEY),
    );
    if host_key.is_none()
        && !client.is_truncated(SshKexInit::TRUNC_HOST_KEY)
        && !server.is_truncated(SshKexInit::TRUNC_HOST_KEY)
    {
        return None;
    }

    let cipher_c2s = negotiate_list(
        &client.cipher_c2s,
        &server.cipher_c2s,
        server.is_truncated(SshKexInit::TRUNC_CIPHER_C2S),
    );
    if cipher_c2s.is_none()
        && !client.is_truncated(SshKexInit::TRUNC_CIPHER_C2S)
        && !server.is_truncated(SshKexInit::TRUNC_CIPHER_C2S)
    {
        return None;
    }

    let cipher_s2c = negotiate_list(
        &client.cipher_s2c,
        &server.cipher_s2c,
        server.is_truncated(SshKexInit::TRUNC_CIPHER_S2C),
    );
    if cipher_s2c.is_none()
        && !client.is_truncated(SshKexInit::TRUNC_CIPHER_S2C)
        && !server.is_truncated(SshKexInit::TRUNC_CIPHER_S2C)
    {
        return None;
    }

    let mut mac_c2s = None;
    let mut mac_s2c = None;
    for (cipher, offered, supported, flag, result) in [
        (
            cipher_c2s.as_deref(),
            &client.mac_c2s,
            &server.mac_c2s,
            SshKexInit::TRUNC_MAC_C2S,
            &mut mac_c2s,
        ),
        (
            cipher_s2c.as_deref(),
            &client.mac_s2c,
            &server.mac_s2c,
            SshKexInit::TRUNC_MAC_S2C,
            &mut mac_s2c,
        ),
    ] {
        let Some(cipher) = cipher else { continue };
        let (grade, aead, cbc, _) = classify_ssh_cipher(cipher);
        // OpenSSH AEAD ignores the MAC lists. Unknown modes may do so too.
        // CBC and CTR use a separate MAC even for ungraded ciphers like Twofish.
        if (aead && !is_rfc5647_gcm(cipher))
            || (grade == CryptoGrade::Unknown && !cbc && !cipher.ends_with("-ctr"))
        {
            continue;
        }

        let client_cut = client.is_truncated(flag);
        let server_cut = server.is_truncated(flag);
        let mac = negotiate_list(offered, supported, server_cut);
        if is_rfc5647_gcm(cipher) {
            // A missing tail can hide the required match, but a complete list
            // without the cipher or a proven different choice rules it out.
            if (!client_cut && !offered.iter().any(|name| name == cipher))
                || (!server_cut && !supported.iter().any(|name| name == cipher))
                || mac.as_deref().is_some_and(|name| name != cipher)
            {
                return None;
            }
        } else {
            if (mac.is_none() && !client_cut && !server_cut)
                || mac.as_deref().is_some_and(is_rfc5647_gcm)
            {
                return None;
            }
            *result = mac;
        }
    }

    Some(SshNegotiated {
        kex: Some(kex),
        host_key,
        cipher_c2s,
        cipher_s2c,
        mac_c2s,
        mac_s2c,
        strict_kex: client.has_strict_kex_c && server.has_strict_kex_s,
    })
}

/// Analyze payload for SSH protocol
/// At packet scope, banner fields use provisional local/remote slots. Flow
/// merging orients these using the TCP initiator and KEXINIT role signals.
pub(super) fn analyze_ssh(payload: &[u8], is_outgoing: bool) -> Option<SshInfo> {
    if !is_likely_ssh(payload) {
        return None;
    }

    let mut info = SshInfo::default();

    // Empty payloads fall through the loop as a no-op.
    let text = String::from_utf8_lossy(payload);

    for line in text.lines() {
        if let Some(banner_info) = parse_ssh_banner(line) {
            if is_outgoing {
                if info.client_software.is_none() {
                    info.client_software = Some(banner_info.software);
                    info.version = Some(banner_info.version);
                }
            } else {
                if info.server_software.is_none() {
                    info.server_software = Some(banner_info.software);
                    info.version = Some(banner_info.version);
                }
            }
        }
    }

    // Detect SSH message types for connection state. A packet signature
    // needs 6 bytes: the last valid start offset is `len - 6`, so the
    // exclusive range end is `len - 5`.
    let packet_state = (0..payload.len().saturating_sub(5))
        .filter(|&i| is_valid_ssh_packet_at_offset(payload, i))
        .find_map(|i| ssh_msg_state(payload[i + 5]).map(|(state, label)| (i, state, label)));

    if let Some((offset, state, label)) = packet_state {
        info.connection_state = state;
        debug!("SSH: Detected {} message at offset {}", label, offset);
        if payload[offset + 5] == 20
            && let Some(kexinit) = parse_structured_kexinit(payload, offset)
        {
            // Store by wire direction; peer role (client vs server) is resolved
            // during flow merge once both flights or connection direction are known.
            if is_outgoing {
                info.outgoing_kexinit = Some(Box::new(kexinit));
            } else {
                info.incoming_kexinit = Some(Box::new(kexinit));
            }
        }
    } else if info.server_software.is_some() || info.client_software.is_some() {
        // No packet state found but we have banner info: default to Banner state
        info.connection_state = SshConnectionState::Banner;
    }

    if info.outgoing_kexinit.is_none()
        && info.incoming_kexinit.is_none()
        && let Some(algorithms) = parse_kexinit_algorithms(payload)
    {
        info.algorithms = algorithms;
    }

    debug!("SSH analysis result: {:?}", info);
    Some(info)
}

/// Map an SSH message number (RFC 4250 Section 4.1.2) to the connection state
/// it implies, together with a label for logging. Message types that say
/// nothing about the state (e.g. DISCONNECT, IGNORE, DEBUG) yield `None`.
fn ssh_msg_state(msg_type: u8) -> Option<(SshConnectionState, &'static str)> {
    match msg_type {
        20 => Some((SshConnectionState::KeyExchange, "KEXINIT")),
        21 => Some((SshConnectionState::KeyExchange, "NEWKEYS")),
        50 => Some((SshConnectionState::Authentication, "USERAUTH_REQUEST")),
        51 => Some((SshConnectionState::Authentication, "USERAUTH_FAILURE")),
        52 => Some((SshConnectionState::Established, "USERAUTH_SUCCESS")),
        90..=127 => Some((SshConnectionState::Established, "connection protocol")),
        _ => None,
    }
}

/// Check if payload might be SSH
pub(super) fn is_likely_ssh(payload: &[u8]) -> bool {
    if payload.len() < 4 {
        return false;
    }

    // SSH banner identification string
    payload.starts_with(b"SSH-1.") || 
    payload.starts_with(b"SSH-2.") ||
    // Sometimes we might see SSH packets without banners
    is_ssh_packet_structure(payload)
}

/// Check if payload is recognisably SSH on a port that is not registered for it.
///
/// The packet header check alone is too weak there. It needs little more than
/// two zero bytes and a known message number, so a copy of program files over
/// SMB matches it by chance about once per megabyte.
pub(super) fn is_ssh_signature(payload: &[u8]) -> bool {
    payload.starts_with(b"SSH-1.")
        || payload.starts_with(b"SSH-2.")
        || (is_ssh_packet_structure(payload)
            && (parse_structured_kexinit(payload, 0).is_some()
                || is_whole_encrypted_packet(payload)))
}

/// Check if the length field at the start describes exactly one encrypted
/// packet and its tag. This finds sessions that were already running, as long
/// as their cipher or MAC leaves the length field readable.
fn is_whole_encrypted_packet(payload: &[u8]) -> bool {
    let Some((length, rest)) = payload.split_first_chunk::<4>() else {
        return false;
    };
    let packet_length = u32::from_be_bytes(*length) as usize;

    packet_length.is_multiple_of(8)
        && rest
            .len()
            .checked_sub(packet_length)
            .is_some_and(|tag_len| CLEAR_LENGTH_TAG_LENS.contains(&tag_len))
}

/// Parse SSH banner line
fn parse_ssh_banner(line: &str) -> Option<BannerInfo> {
    if !line.starts_with("SSH-") {
        return None;
    }

    let parts: Vec<&str> = line.splitn(3, '-').collect();
    if parts.len() < 2 {
        return None;
    }

    let version = match parts[1] {
        "1.99" | "2.0" => SshVersion::V2,
        v if v.starts_with("1.") => SshVersion::V1,
        _ => SshVersion::V2, // Default to V2 for unknown versions
    };

    let software = if parts.len() >= 3 {
        parts[2].trim().to_string()
    } else {
        "Unknown".to_string()
    };

    Some(BannerInfo { version, software })
}

/// Check if payload has SSH packet structure
fn is_ssh_packet_structure(payload: &[u8]) -> bool {
    if payload.len() < 6 {
        return false;
    }

    is_valid_ssh_packet_at_offset(payload, 0)
}

/// Check if there's a valid SSH packet structure at the given offset
fn is_valid_ssh_packet_at_offset(payload: &[u8], offset: usize) -> bool {
    if payload.len() < offset + 6 {
        return false;
    }

    // SSH packet format:
    // 4 bytes: packet length
    // 1 byte: padding length
    // 1+ bytes: payload (message type + data)
    // N bytes: padding

    let packet_length = u32::from_be_bytes([
        payload[offset],
        payload[offset + 1],
        payload[offset + 2],
        payload[offset + 3],
    ]);
    let padding_length = payload[offset + 4] as u32;
    let msg_type = payload[offset + 5];

    // 1. Realistic packet size (min 8 bytes for smallest valid packet)
    if !(8..=35000).contains(&packet_length) {
        return false;
    }

    // 2. RFC 4253 requires minimum 4 bytes padding
    if padding_length < 4 {
        return false;
    }

    // 3. Padding must fit within packet (padding + 1 for msg_type < packet_length)
    if padding_length + 1 >= packet_length {
        return false;
    }

    // 4. Only known SSH message types (not the full 1..=127 range)
    matches!(
        msg_type,
        1..=4 |      // transport: disconnect, ignore, unimplemented, debug
        20..=21 |    // kex: kexinit, newkeys
        50..=52 |    // auth: userauth request/failure/success
        80 |         // connection: global request
        90..=100     // channel: open/confirm/data/eof/close/request/success/failure
    )
}

/// Parse a structured RFC 4253 §7.1 `SSH_MSG_KEXINIT` starting at `offset`
/// (pointing at the 4-byte `packet_length` field).
///
/// Tolerates TCP MSS truncation on trailing algorithm lists (e.g. default
/// unconfigured OpenSSH 10.0 `KEXINIT` exceeding a 1,448-byte segment so
/// `mac_s2c` splits into the next segment): `kex_algorithms` must be complete
/// and uncapped (to preserve exact `kex-strict` and role signals), while
/// subsequent lists retain intact prefix entries and mark their
/// [`SshKexInit::truncated_fields`] bit whenever truncated by MSS or capped at
/// [`MAX_KEXINIT_ENTRIES`].
fn parse_structured_kexinit(payload: &[u8], offset: usize) -> Option<SshKexInit> {
    let header = payload.get(offset..offset + 6)?;
    if header[5] != 20 {
        return None;
    }
    let packet_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    let padding_len = usize::from(header[4]);
    let full_end = offset.checked_add(4)?.checked_add(packet_len)?;
    let packet_truncated = full_end > payload.len();
    let packet_end = full_end.min(payload.len());
    // Strip trailing padding only when the full packet is in this buffer.
    let body_end = if packet_truncated {
        packet_end
    } else {
        packet_end.checked_sub(padding_len)?
    };
    // Skip 4 (len) + 1 (pad_len) + 1 (msg_type) + 16 (cookie) = 22 bytes.
    let mut pos = offset.checked_add(22)?;
    if pos > body_end {
        return None;
    }
    let body = &payload[..body_end];

    // `kex_algorithms` sits at the front (~250-350 B) and carries `kex-strict`
    // and `ext-info` at the end, so require it to be complete and uncapped.
    let NameListParse::Complete(raw_kex) = read_name_list(body, &mut pos, false) else {
        return None;
    };

    let mut truncated_fields = 0u8;
    let mut hit_truncation = false;
    let mut read_or_truncate = |flag: u8| -> Option<Vec<String>> {
        if hit_truncation {
            truncated_fields |= flag;
            return Some(Vec::new());
        }
        match read_name_list(body, &mut pos, packet_truncated) {
            NameListParse::Complete(list) => Some(list),
            // Full bytes consumed, but more than `MAX_KEXINIT_ENTRIES` entries
            // were advertised: mark this list incomplete while continuing to
            // parse subsequent complete lists.
            NameListParse::Capped(list) => {
                truncated_fields |= flag;
                Some(list)
            }
            NameListParse::Truncated(prefix) => {
                hit_truncation = true;
                truncated_fields |= flag;
                Some(prefix)
            }
            NameListParse::Malformed => None,
        }
    };

    let host_key_algorithms = read_or_truncate(SshKexInit::TRUNC_HOST_KEY)?;
    let cipher_c2s = read_or_truncate(SshKexInit::TRUNC_CIPHER_C2S)?;
    let cipher_s2c = read_or_truncate(SshKexInit::TRUNC_CIPHER_S2C)?;
    let mac_c2s = read_or_truncate(SshKexInit::TRUNC_MAC_C2S)?;
    let mac_s2c = read_or_truncate(SshKexInit::TRUNC_MAC_S2C)?;
    let compression_c2s = read_or_truncate(SshKexInit::TRUNC_COMPRESSION_C2S)?;
    let compression_s2c = read_or_truncate(SshKexInit::TRUNC_COMPRESSION_S2C)?;

    let mut has_strict_kex_c = false;
    let mut has_strict_kex_s = false;
    let mut explicit_is_client = None;
    let mut kex_algorithms = Vec::with_capacity(raw_kex.len());

    for alg in raw_kex {
        match alg.as_str() {
            "kex-strict-c-v00@openssh.com" => {
                has_strict_kex_c = true;
                explicit_is_client = Some(true);
            }
            "kex-strict-s-v00@openssh.com" => {
                has_strict_kex_s = true;
                explicit_is_client = Some(false);
            }
            "ext-info-c" => {
                explicit_is_client.get_or_insert(true);
            }
            "ext-info-s" => {
                explicit_is_client.get_or_insert(false);
            }
            _ => kex_algorithms.push(alg),
        }
    }

    if kex_algorithms.is_empty() && cipher_c2s.is_empty() {
        return None;
    }

    Some(SshKexInit {
        kex_algorithms,
        host_key_algorithms,
        cipher_c2s,
        cipher_s2c,
        mac_c2s,
        mac_s2c,
        compression_c2s,
        compression_s2c,
        has_strict_kex_c,
        has_strict_kex_s,
        explicit_is_client,
        truncated_fields,
    })
}

enum NameListParse {
    Complete(Vec<String>),
    /// Full name-list bytes were parsed, but the list exceeded
    /// `MAX_KEXINIT_ENTRIES` and was capped to a prefix.
    Capped(Vec<String>),
    /// Packet ended mid-field due to TCP segment truncation; contains only
    /// intact prefix tokens before the cut.
    Truncated(Vec<String>),
    Malformed,
}

fn collect_bounded_names(text: &str) -> (Vec<String>, bool) {
    let mut items = Vec::new();
    let mut capped = false;
    for entry in text.split(',').filter(|s| !s.is_empty()) {
        if items.len() == MAX_KEXINIT_ENTRIES {
            capped = true;
            break;
        }
        items.push(entry.to_owned());
    }
    (items, capped)
}

/// Read one RFC 4251 §5 `name-list` (`u32` big-endian length + comma-separated ASCII).
///
/// When `allow_truncated` is `true` (packet declared length exceeds the
/// captured TCP segment), hitting `data.len()` mid-field yields
/// `NameListParse::Truncated` containing only intact tokens strictly before the
/// last `,` so a cut-off algorithm name is never emitted. Lists exceeding
/// [`MAX_KEXINIT_ENTRIES`] return `NameListParse::Capped` rather than
/// `Complete`.
fn read_name_list(data: &[u8], pos: &mut usize, allow_truncated: bool) -> NameListParse {
    if *pos >= data.len() {
        return if allow_truncated {
            NameListParse::Truncated(Vec::new())
        } else {
            NameListParse::Malformed
        };
    }
    let Some(len_end) = pos.checked_add(4) else {
        return NameListParse::Malformed;
    };
    let Some(len_bytes) = data.get(*pos..len_end) else {
        return if allow_truncated {
            *pos = data.len();
            NameListParse::Truncated(Vec::new())
        } else {
            NameListParse::Malformed
        };
    };
    let len = u32::from_be_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
    if len > MAX_KEXINIT_LIST_BYTES {
        return NameListParse::Malformed;
    }
    let start = len_end;
    let Some(end) = start.checked_add(len) else {
        return NameListParse::Malformed;
    };

    if let Some(raw) = data.get(start..end) {
        *pos = end;
        if raw.is_empty() {
            return NameListParse::Complete(Vec::new());
        }
        if !raw.iter().all(|&b| b.is_ascii_graphic()) {
            return NameListParse::Malformed;
        }
        let Ok(text) = std::str::from_utf8(raw) else {
            return NameListParse::Malformed;
        };
        let (items, capped) = collect_bounded_names(text);
        if capped {
            NameListParse::Capped(items)
        } else {
            NameListParse::Complete(items)
        }
    } else if allow_truncated {
        let raw = &data[start..];
        *pos = data.len();
        if !raw.iter().all(|&b| b.is_ascii_graphic()) {
            return NameListParse::Malformed;
        }
        // Drop the trailing token because it may be cut mid-identifier at the
        // TCP segment boundary.
        let intact = match raw.iter().rposition(|&b| b == b',') {
            Some(last_comma) => &raw[..last_comma],
            None => &[],
        };
        let Ok(text) = std::str::from_utf8(intact) else {
            return NameListParse::Malformed;
        };
        let (items, _) = collect_bounded_names(text);
        NameListParse::Truncated(items)
    } else {
        NameListParse::Malformed
    }
}

/// Fallback substring scan for synthetic/fragmented payloads without a complete
/// structured `SSH_MSG_KEXINIT` packet.
fn parse_kexinit_algorithms(payload: &[u8]) -> Option<Vec<String>> {
    // Substring scan, not a real KEXINIT parse.
    let text = String::from_utf8_lossy(payload);
    let mut algorithms = Vec::new();

    let common_algos = [
        "diffie-hellman-group14-sha256",
        "ecdh-sha2-nistp256",
        "aes128-ctr",
        "aes256-ctr",
        "aes128-gcm",
        "aes256-gcm",
        "ssh-rsa",
        "ssh-ed25519",
        "ecdsa-sha2-nistp256",
        "hmac-sha2-256",
        "hmac-sha2-512",
    ];

    for algo in &common_algos {
        if text.contains(algo) {
            algorithms.push(algo.to_string());
        }
    }

    if algorithms.is_empty() {
        None
    } else {
        Some(algorithms)
    }
}

/// Helper struct for banner parsing
struct BannerInfo {
    version: SshVersion,
    software: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_openssh_banner() {
        let payload = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n";
        let info = analyze_ssh(payload, false).unwrap();

        assert_eq!(info.version, Some(SshVersion::V2));
        assert_eq!(
            info.server_software.as_deref(),
            Some("OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")
        );
        assert_eq!(info.connection_state, SshConnectionState::Banner);
    }

    #[test]
    fn test_putty_banner() {
        let payload = b"SSH-2.0-PuTTY_Release_0.76\r\n";
        let info = analyze_ssh(payload, false).unwrap();

        assert_eq!(info.version, Some(SshVersion::V2));
        assert_eq!(info.server_software.as_deref(), Some("PuTTY_Release_0.76"));
    }

    #[test]
    fn test_ssh1_banner() {
        let payload = b"SSH-1.99-libssh_0.8.9\r\n";
        let info = analyze_ssh(payload, false).unwrap();

        assert_eq!(info.version, Some(SshVersion::V2)); // 1.99 maps to V2
        assert_eq!(info.server_software.as_deref(), Some("libssh_0.8.9"));
    }

    #[test]
    fn test_partial_ssh_banner() {
        let payload = b"SSH-2.0-Open";
        let info = analyze_ssh(payload, false).unwrap();
        assert_eq!(info.version, Some(SshVersion::V2));
    }

    #[test]
    fn test_ssh_banner_parsing() {
        assert!(parse_ssh_banner("SSH-2.0-OpenSSH_8.9").is_some());
        assert!(parse_ssh_banner("SSH-1.5-oldversion").is_some());
        assert!(parse_ssh_banner("HTTP/1.1 200 OK").is_none());
        assert!(parse_ssh_banner("").is_none());
    }

    #[test]
    fn test_is_likely_ssh() {
        assert!(is_likely_ssh(b"SSH-2.0-OpenSSH"));
        assert!(is_likely_ssh(b"SSH-1.99-libssh"));
        assert!(!is_likely_ssh(b"HTTP/1.1"));
        assert!(!is_likely_ssh(b"GET /"));
        assert!(!is_likely_ssh(b""));
    }

    #[test]
    fn test_ssh_packet_structure() {
        // Valid SSH packet: packet_len=20, padding_len=5, msg_type=50 (USERAUTH_REQUEST)
        let valid_packet = vec![0, 0, 0, 20, 5, 50, 0, 0, 0, 0];
        assert!(is_ssh_packet_structure(&valid_packet));

        // Valid: msg_type=20 (KEXINIT)
        let kexinit_packet = vec![0, 0, 0, 20, 5, 20, 0, 0, 0, 0];
        assert!(is_ssh_packet_structure(&kexinit_packet));

        // Valid: msg_type=90 (channel open)
        let channel_packet = vec![0, 0, 0, 20, 5, 90, 0, 0, 0, 0];
        assert!(is_ssh_packet_structure(&channel_packet));

        // Invalid: padding too small (< 4, RFC 4253 requires min 4)
        let bad_padding = vec![0, 0, 0, 20, 2, 50, 0, 0, 0, 0];
        assert!(!is_ssh_packet_structure(&bad_padding));

        // Invalid: unknown message type (70 is not a known SSH message)
        let bad_msg_type = vec![0, 0, 0, 20, 5, 70, 0, 0, 0, 0];
        assert!(!is_ssh_packet_structure(&bad_msg_type));

        // Invalid: packet too small (< 8)
        let too_small = vec![0, 0, 0, 4, 4, 50, 0, 0, 0, 0];
        assert!(!is_ssh_packet_structure(&too_small));

        // Invalid: padding larger than packet allows
        let bad_ratio = vec![0, 0, 0, 10, 10, 50, 0, 0, 0, 0];
        assert!(!is_ssh_packet_structure(&bad_ratio));

        // Invalid: unrealistic lengths
        let invalid_packet = vec![255, 255, 255, 255, 255, 255];
        assert!(!is_ssh_packet_structure(&invalid_packet));
    }

    #[test]
    fn test_various_ssh_implementations() {
        // Test different SSH software banners
        let test_cases = vec![
            ("SSH-2.0-OpenSSH_7.4", SshVersion::V2, "OpenSSH_7.4"),
            ("SSH-2.0-libssh2_1.9.0", SshVersion::V2, "libssh2_1.9.0"),
            (
                "SSH-2.0-WinSCP_release_5.19.6",
                SshVersion::V2,
                "WinSCP_release_5.19.6",
            ),
            ("SSH-2.0-Paramiko_2.8.0", SshVersion::V2, "Paramiko_2.8.0"),
            ("SSH-1.99-Cisco-1.25", SshVersion::V2, "Cisco-1.25"), // 1.99 maps to V2
            ("SSH-1.5-1.2.27", SshVersion::V1, "1.2.27"),
        ];

        for (banner, expected_version, expected_software) in test_cases {
            let payload = format!("{}\r\n", banner).into_bytes();
            let info = analyze_ssh(&payload, false).unwrap();

            assert_eq!(
                info.version,
                Some(expected_version),
                "Failed for banner: {}",
                banner
            );
            assert_eq!(
                info.server_software.as_deref(),
                Some(expected_software),
                "Failed for banner: {}",
                banner
            );
            assert_eq!(info.connection_state, SshConnectionState::Banner);
        }
    }

    #[test]
    fn test_ssh_connection_states() {
        // Test KEXINIT detection
        let mut kexinit_packet = vec![0, 0, 0, 100, 10, 20]; // packet_len, padding_len, SSH_MSG_KEXINIT
        kexinit_packet.extend(vec![0; 94]); // fill the packet
        let info = analyze_ssh(&kexinit_packet, false).unwrap();
        assert_eq!(info.connection_state, SshConnectionState::KeyExchange);

        // Test USERAUTH_REQUEST
        let mut userauth_packet = vec![0, 0, 0, 50, 8, 50]; // SSH_MSG_USERAUTH_REQUEST
        userauth_packet.extend(vec![0; 44]);
        let info = analyze_ssh(&userauth_packet, false).unwrap();
        assert_eq!(info.connection_state, SshConnectionState::Authentication);

        // Test USERAUTH_SUCCESS
        let mut success_packet = vec![0, 0, 0, 20, 5, 52]; // SSH_MSG_USERAUTH_SUCCESS
        success_packet.extend(vec![0; 14]);
        let info = analyze_ssh(&success_packet, false).unwrap();
        assert_eq!(info.connection_state, SshConnectionState::Established);

        // Test connection protocol message
        let mut conn_packet = vec![0, 0, 0, 30, 6, 95]; // Some connection protocol message
        conn_packet.extend(vec![0; 24]);
        let info = analyze_ssh(&conn_packet, false).unwrap();
        assert_eq!(info.connection_state, SshConnectionState::Established);
    }

    #[test]
    fn test_malformed_ssh_packets() {
        // Empty payload
        assert!(analyze_ssh(&[], false).is_none());

        // Too short payload
        assert!(analyze_ssh(&[1, 2, 3], false).is_none());

        // Invalid SSH banner
        let invalid_banner = b"HTTP/1.1 200 OK\r\n";
        assert!(analyze_ssh(invalid_banner, false).is_none());

        // Malformed SSH banner (missing parts)
        let malformed_banner = b"SSH-\r\n";
        assert!(analyze_ssh(malformed_banner, false).is_none());
    }

    #[test]
    fn test_algorithm_detection() {
        let payload_with_algos =
            b"SSH-2.0-test\r\nsome data aes128-ctr ssh-ed25519 hmac-sha2-256 more data";
        let info = analyze_ssh(payload_with_algos, false).unwrap();

        assert!(!info.algorithms.is_empty());
        // Should contain some of the algorithms we look for
        assert!(info.algorithms.iter().any(|a| a.contains("aes128-ctr")));
    }

    #[test]
    fn test_edge_cases() {
        // Banner with no software info
        let minimal_banner = b"SSH-2.0\r\n";
        let info = analyze_ssh(minimal_banner, false);
        // Should still parse successfully but with minimal info
        assert!(info.is_some());

        // Very long banner (should still work)
        let long_banner = format!("SSH-2.0-{}\r\n", "x".repeat(200)).into_bytes();
        let info = analyze_ssh(&long_banner, false);
        assert!(info.is_some());

        // Banner with special characters
        let special_banner = b"SSH-2.0-OpenSSH_8.9p1-Ubuntu-3~20.04.3\r\n";
        let info = analyze_ssh(special_banner, false).unwrap();
        assert_eq!(info.version, Some(SshVersion::V2));
    }

    #[test]
    fn test_client_server_software_distinction() {
        // Test server banner (incoming packet)
        let server_banner = b"SSH-2.0-OpenSSH_9.9\r\n";
        let server_info = analyze_ssh(server_banner, false).unwrap();
        assert!(server_info.server_software.is_some());
        assert!(server_info.client_software.is_none());
        assert_eq!(server_info.server_software.as_ref().unwrap(), "OpenSSH_9.9");

        // Test client banner (outgoing packet)
        let client_banner = b"SSH-2.0-OpenSSH_9.8\r\n";
        let client_info = analyze_ssh(client_banner, true).unwrap();
        assert!(client_info.client_software.is_some());
        assert!(client_info.server_software.is_none());
        assert_eq!(client_info.client_software.as_ref().unwrap(), "OpenSSH_9.8");
    }

    #[test]
    fn test_mixed_content() {
        // Test payload that has both banner and packet data
        // Banner: "SSH-2.0-OpenSSH_8.9\r\n" (21 bytes)
        // Packet: \x00\x00\x00\x14\x05\x32 (packet_len=20, padding_len=5, msg_type=50/0x32)
        let mixed_payload = b"SSH-2.0-OpenSSH_8.9\r\n\x00\x00\x00\x14\x05\x32additional data here";
        let info = analyze_ssh(mixed_payload, false).unwrap();

        assert_eq!(info.version, Some(SshVersion::V2));
        assert!(info.server_software.is_some());
        // The packet structure starts at offset 21, so message type is at offset 26
        // Should detect the SSH_MSG_USERAUTH_REQUEST (50/0x32) in the packet data
        assert_eq!(info.connection_state, SshConnectionState::Authentication);
    }

    #[test]
    fn test_packet_state_at_last_window() {
        // Banner (14 bytes) followed by a valid KEXINIT packet signature
        // occupying exactly the final 6 bytes of the payload:
        //   packet_len=12 (0x0000000C), padding_len=4 (0x04), msg_type=20 (0x14)
        // Signature sits in the final 6 bytes; the scan must reach it and
        // report KeyExchange.
        let payload = b"SSH-2.0-Test\r\n\x00\x00\x00\x0c\x04\x14";
        assert_eq!(payload.len(), 20);
        let info = analyze_ssh(payload, false).unwrap();
        assert!(info.server_software.is_some());
        assert_eq!(info.connection_state, SshConnectionState::KeyExchange);
    }

    fn build_kexinit_packet(
        kex: &str,
        host_key: &str,
        cipher_c2s: &str,
        cipher_s2c: &str,
        mac_c2s: &str,
        mac_s2c: &str,
    ) -> Vec<u8> {
        let mut body = vec![20u8]; // SSH_MSG_KEXINIT
        body.extend_from_slice(&[0xab; 16]); // cookie
        for list in [
            kex, host_key, cipher_c2s, cipher_s2c, mac_c2s, mac_s2c, "none", "none", "", "",
        ] {
            body.extend_from_slice(&(list.len() as u32).to_be_bytes());
            body.extend_from_slice(list.as_bytes());
        }
        body.push(0); // first_kex_packet_follows
        body.extend_from_slice(&0u32.to_be_bytes()); // reserved
        let padding_len = 8u8;
        let packet_len = (1 + body.len() + usize::from(padding_len)) as u32;
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&packet_len.to_be_bytes());
        pkt.push(padding_len);
        pkt.extend_from_slice(&body);
        pkt.extend(std::iter::repeat_n(0u8, usize::from(padding_len)));
        pkt
    }

    #[test]
    fn structured_kexinit_negotiates_pqc_aead_and_strict_kex() {
        let client_pkt = build_kexinit_packet(
            "mlkem768x25519-sha256,curve25519-sha256,ext-info-c,kex-strict-c-v00@openssh.com",
            "ssh-ed25519,rsa-sha2-256",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "chacha20-poly1305@openssh.com,aes256-gcm@openssh.com",
            "hmac-sha1,hmac-sha2-256-etm@openssh.com",
            "hmac-sha1,hmac-sha2-256-etm@openssh.com",
        );
        let server_pkt = build_kexinit_packet(
            "curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
            "ssh-ed25519",
            "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
            "hmac-sha1",
            "hmac-sha1",
        );

        // Even with is_outgoing=false (inbound sshd), explicit role tags identify client vs server.
        let c_info = analyze_ssh(&client_pkt, false).unwrap();
        let s_info = analyze_ssh(&server_pkt, true).unwrap();
        let client_kex = c_info.incoming_kexinit.as_ref().unwrap();
        let server_kex = s_info.outgoing_kexinit.as_ref().unwrap();
        assert_eq!(client_kex.explicit_is_client, Some(true));
        assert_eq!(server_kex.explicit_is_client, Some(false));
        let neg = negotiate_ssh_kexinit(client_kex, server_kex).expect("compatible offers");

        // Client preference wins (mlkem768x25519-sha256, chacha20-poly1305@openssh.com).
        assert_eq!(neg.kex.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(
            classify_ssh_kex(neg.kex.as_deref().unwrap()).0,
            SshKexKind::PqHybrid
        );
        assert_eq!(neg.host_key.as_deref(), Some("ssh-ed25519"));
        assert_eq!(
            neg.cipher_c2s.as_deref(),
            Some("chacha20-poly1305@openssh.com")
        );
        // AEAD ciphers ignore MAC lists per RFC 5647 / OpenSSH (so hmac-sha1 is NOT selected).
        assert_eq!(neg.mac_c2s, None);
        assert_eq!(neg.mac_s2c, None);
        assert!(neg.strict_kex);
        assert!(!is_ssh_terrapin_vulnerable(&neg));
    }

    #[test]
    fn terrapin_and_weak_ssh_algorithms_are_classified_accurately() {
        // ChaCha20-Poly1305 without kex-strict -> Terrapin vulnerable
        let chacha_no_strict = SshNegotiated {
            kex: Some("curve25519-sha256".into()),
            host_key: Some("ssh-ed25519".into()),
            cipher_c2s: Some("chacha20-poly1305@openssh.com".into()),
            cipher_s2c: Some("chacha20-poly1305@openssh.com".into()),
            mac_c2s: None,
            mac_s2c: None,
            strict_kex: false,
        };
        assert!(is_ssh_terrapin_vulnerable(&chacha_no_strict));

        // CBC + EtM without kex-strict -> Terrapin vulnerable
        let cbc_etm_no_strict = SshNegotiated {
            cipher_c2s: Some("aes256-cbc".into()),
            mac_c2s: Some("hmac-sha2-256-etm@openssh.com".into()),
            strict_kex: false,
            ..SshNegotiated::default()
        };
        assert!(is_ssh_terrapin_vulnerable(&cbc_etm_no_strict));

        // AES-GCM or AES-CTR without kex-strict -> NOT Terrapin vulnerable
        let gcm_no_strict = SshNegotiated {
            cipher_c2s: Some("aes256-gcm@openssh.com".into()),
            cipher_s2c: Some("aes256-gcm@openssh.com".into()),
            strict_kex: false,
            ..SshNegotiated::default()
        };
        assert!(!is_ssh_terrapin_vulnerable(&gcm_no_strict));

        assert_eq!(
            classify_ssh_kex("diffie-hellman-group1-sha1").0,
            SshKexKind::Broken
        );
        assert_eq!(
            classify_ssh_kex("diffie-hellman-group14-sha1").0,
            SshKexKind::Weak
        );
        assert_eq!(classify_ssh_host_key("ssh-dss").0, CryptoGrade::Broken);
        assert_eq!(classify_ssh_host_key("ssh-rsa").0, CryptoGrade::Weak);
        assert_eq!(classify_ssh_cipher("arcfour").0, CryptoGrade::Broken);
        assert_eq!(classify_ssh_cipher("aes128-cbc").0, CryptoGrade::Weak);
        assert_eq!(classify_ssh_mac("hmac-md5").0, CryptoGrade::Broken);
        assert_eq!(classify_ssh_mac("hmac-sha1").0, CryptoGrade::Weak);
    }

    #[test]
    fn default_openssh_10_kexinit_split_across_1448_byte_mss_negotiates_cleanly() {
        // Realistic default unconfigured OpenSSH 10.0 client KEXINIT (> 1,448 B).
        let default_kex = concat!(
            "mlkem768x25519-sha256,sntrup761x25519-sha512,sntrup761x25519-sha512@openssh.com,",
            "curve25519-sha256,curve25519-sha256@libssh.org,",
            "ecdh-sha2-nistp256,ecdh-sha2-nistp384,ecdh-sha2-nistp521,",
            "diffie-hellman-group-exchange-sha256,diffie-hellman-group16-sha512,",
            "diffie-hellman-group18-sha512,diffie-hellman-group14-sha256,",
            "ext-info-c,kex-strict-c-v00@openssh.com"
        );
        let default_host_keys = concat!(
            "ssh-ed25519-cert-v01@openssh.com,ecdsa-sha2-nistp256-cert-v01@openssh.com,",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com,ecdsa-sha2-nistp521-cert-v01@openssh.com,",
            "sk-ssh-ed25519-cert-v01@openssh.com,sk-ecdsa-sha2-nistp256-cert-v01@openssh.com,",
            "rsa-sha2-512-cert-v01@openssh.com,rsa-sha2-256-cert-v01@openssh.com,",
            "ssh-ed25519,ecdsa-sha2-nistp256,ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,",
            "sk-ssh-ed25519@openssh.com,sk-ecdsa-sha2-nistp256@openssh.com,",
            "rsa-sha2-512,rsa-sha2-256"
        );
        let default_ciphers = concat!(
            "chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,",
            "aes128-ctr,aes192-ctr,aes256-ctr"
        );
        let default_macs = concat!(
            "umac-64-etm@openssh.com,umac-128-etm@openssh.com,",
            "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,",
            "hmac-sha1-etm@openssh.com,umac-64@openssh.com,umac-128@openssh.com,",
            "hmac-sha2-256,hmac-sha2-512,hmac-sha1"
        );

        let full_client = build_kexinit_packet(
            default_kex,
            default_host_keys,
            default_ciphers,
            default_ciphers,
            default_macs,
            default_macs,
        );
        assert!(
            full_client.len() > 1448,
            "fixture must exceed 1,448-byte TCP MSS (actual {} B)",
            full_client.len()
        );

        // Slice at 1,448 bytes so `mac_s2c` is split into the next TCP segment.
        let mss_segment = &full_client[..1448];
        let c_info = analyze_ssh(mss_segment, true).expect("split KEXINIT should parse");
        let client_kex = c_info
            .outgoing_kexinit
            .as_ref()
            .expect("structured partial KEXINIT should be populated");
        assert!(client_kex.has_strict_kex_c);
        assert!(!client_kex.is_truncated(SshKexInit::TRUNC_HOST_KEY));
        assert!(!client_kex.is_truncated(SshKexInit::TRUNC_CIPHER_C2S));
        assert!(!client_kex.is_truncated(SshKexInit::TRUNC_CIPHER_S2C));
        assert!(client_kex.is_truncated(SshKexInit::TRUNC_MAC_S2C));
        // No half-cut token should appear in `mac_s2c`.
        assert!(
            client_kex
                .mac_s2c
                .iter()
                .all(|m| default_macs.split(',').any(|valid| valid == m)),
            "unexpected truncated token in mac_s2c: {:?}",
            client_kex.mac_s2c
        );

        // 1. Complete AEAD server: full negotiation succeeds cleanly.
        let aead_server = build_kexinit_packet(
            "curve25519-sha256,mlkem768x25519-sha256,kex-strict-s-v00@openssh.com",
            "rsa-sha2-512,ssh-ed25519",
            "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
            "aes256-gcm@openssh.com,chacha20-poly1305@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
        );
        let s_info = analyze_ssh(&aead_server, false).unwrap();
        let neg = negotiate_ssh_kexinit(client_kex, s_info.incoming_kexinit.as_ref().unwrap())
            .expect("compatible AEAD offers");
        assert_eq!(neg.kex.as_deref(), Some("mlkem768x25519-sha256"));
        assert_eq!(neg.host_key.as_deref(), Some("ssh-ed25519"));
        assert_eq!(
            neg.cipher_c2s.as_deref(),
            Some("chacha20-poly1305@openssh.com")
        );
        assert_eq!(
            neg.cipher_s2c.as_deref(),
            Some("chacha20-poly1305@openssh.com")
        );
        assert_eq!(neg.mac_c2s, None);
        assert_eq!(neg.mac_s2c, None);
        assert!(neg.strict_kex);
        assert!(!is_ssh_terrapin_vulnerable(&neg));

        // 2. Non-AEAD server (AES-CTR + hmac-sha2-256-etm): intact mac prefix resolves too.
        let ctr_server = build_kexinit_packet(
            "curve25519-sha256,kex-strict-s-v00@openssh.com",
            "ssh-ed25519",
            "aes256-ctr",
            "aes256-ctr",
            "hmac-sha2-256-etm@openssh.com",
            "hmac-sha2-256-etm@openssh.com",
        );
        let s_ctr = analyze_ssh(&ctr_server, false).unwrap();
        let neg_ctr = negotiate_ssh_kexinit(client_kex, s_ctr.incoming_kexinit.as_ref().unwrap())
            .expect("compatible CTR offers");
        assert_eq!(neg_ctr.cipher_c2s.as_deref(), Some("aes256-ctr"));
        assert_eq!(
            neg_ctr.mac_c2s.as_deref(),
            Some("hmac-sha2-256-etm@openssh.com")
        );
        // `hmac-sha2-256-etm@openssh.com` sits in the intact prefix of `mac_s2c` before 1,448 B.
        if client_kex
            .mac_s2c
            .iter()
            .any(|m| m == "hmac-sha2-256-etm@openssh.com")
        {
            assert_eq!(
                neg_ctr.mac_s2c.as_deref(),
                Some("hmac-sha2-256-etm@openssh.com")
            );
        }
    }

    #[test]
    fn truncated_server_list_does_not_guess_lower_priority_algorithm_and_truncated_kex_is_rejected()
    {
        // Truncated inside `kex_algorithms` -> rejected so `has_strict_kex` cannot false-positive.
        let full = build_kexinit_packet(
            "mlkem768x25519-sha256,curve25519-sha256,kex-strict-c-v00@openssh.com",
            "ssh-ed25519",
            "chacha20-poly1305@openssh.com",
            "chacha20-poly1305@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
        );
        let cut_in_kex = &full[..50];
        let info = analyze_ssh(cut_in_kex, true).unwrap();
        assert!(info.outgoing_kexinit.is_none());

        // Truncated server `mac_s2c`: client prefers `hmac-sha2-512` over `hmac-sha1`.
        // Even though `hmac-sha1` appears in the server's truncated prefix, `hmac-sha2-512`
        // might sit in the server's truncated tail, so negotiation MUST return `None`.
        let client = SshKexInit {
            kex_algorithms: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["aes256-ctr".into()],
            cipher_s2c: vec!["aes256-ctr".into()],
            mac_c2s: vec!["hmac-sha2-512".into(), "hmac-sha1".into()],
            mac_s2c: vec!["hmac-sha2-512".into(), "hmac-sha1".into()],
            has_strict_kex_c: true,
            has_strict_kex_s: false,
            explicit_is_client: Some(true),
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            truncated_fields: 0,
        };
        let server_trunc_miss = SshKexInit {
            kex_algorithms: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["aes256-ctr".into()],
            cipher_s2c: vec!["aes256-ctr".into()],
            mac_c2s: vec!["hmac-sha1".into()],
            mac_s2c: vec!["hmac-sha1".into()],
            has_strict_kex_c: false,
            has_strict_kex_s: true,
            explicit_is_client: Some(false),
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            truncated_fields: SshKexInit::TRUNC_MAC_S2C,
        };
        let neg = negotiate_ssh_kexinit(&client, &server_trunc_miss).expect("truncated mac_s2c");
        assert_eq!(neg.mac_c2s.as_deref(), Some("hmac-sha1"));
        assert_eq!(neg.mac_s2c, None);

        // Conversely, when client's #1 choice IS present in the server's truncated prefix,
        // it is guaranteed to win regardless of what was truncated.
        let server_trunc_hit = SshKexInit {
            mac_s2c: vec!["hmac-sha2-512".into()],
            ..server_trunc_miss
        };
        let neg_hit = negotiate_ssh_kexinit(&client, &server_trunc_hit).expect("hit");
        assert_eq!(neg_hit.mac_s2c.as_deref(), Some("hmac-sha2-512"));
    }

    #[test]
    fn ungraded_cbc_requires_a_mac_and_matching_compression() {
        let packet = build_kexinit_packet(
            "curve25519-sha256",
            "ssh-ed25519",
            "twofish-cbc",
            "twofish256-cbc",
            "hmac-sha1",
            "hmac-sha1-etm@openssh.com",
        );
        let offer = analyze_ssh(&packet, true)
            .unwrap()
            .outgoing_kexinit
            .unwrap();
        let negotiated = negotiate_ssh_kexinit(&offer, &offer).unwrap();
        assert_eq!(negotiated.mac_c2s.as_deref(), Some("hmac-sha1"));
        assert!(is_ssh_terrapin_vulnerable(&negotiated));
        let mut peer = offer.clone();
        peer.compression_s2c = vec!["zlib".into()];
        assert!(negotiate_ssh_kexinit(&offer, &peer).is_none());
        peer.compression_s2c.clone_from(&offer.compression_s2c);
        peer.mac_c2s = vec!["hmac-sha2-256".into()];
        assert!(negotiate_ssh_kexinit(&offer, &peer).is_none());
    }

    #[test]
    fn rfc5647_requires_matching_cipher_and_mac_in_each_direction() {
        let gcm128 = "AEAD_AES_128_GCM";
        let gcm256 = "AEAD_AES_256_GCM";
        let offer = |mac_c2s, mac_s2c| {
            let packet = build_kexinit_packet(
                "curve25519-sha256",
                "ssh-ed25519",
                gcm128,
                gcm256,
                mac_c2s,
                mac_s2c,
            );
            parse_structured_kexinit(&packet, 0).unwrap()
        };
        let client = offer(gcm128, gcm256);
        let disjoint = offer("hmac-sha2-256", gcm256);
        assert!(negotiate_ssh_kexinit(&client, &disjoint).is_none());
        let wrong_size = offer(gcm128, gcm128);
        assert!(negotiate_ssh_kexinit(&wrong_size, &wrong_size).is_none());
        let wrong_preference = offer("hmac-sha2-256,AEAD_AES_128_GCM", gcm256);
        assert!(negotiate_ssh_kexinit(&wrong_preference, &wrong_preference).is_none());
        let mut ctr = client.clone();
        ctr.cipher_s2c = vec!["aes256-ctr".into()];
        assert!(negotiate_ssh_kexinit(&ctr, &ctr).is_none());
        let negotiated = negotiate_ssh_kexinit(&client, &client).unwrap();
        assert_eq!(negotiated.cipher_c2s.as_deref(), Some(gcm128));
        assert_eq!(negotiated.cipher_s2c.as_deref(), Some(gcm256));
        assert_eq!((negotiated.mac_c2s, negotiated.mac_s2c), (None, None));
        assert!(is_ssh_aead_cipher(gcm128));
        assert!(classify_ssh_cipher(gcm256).1);

        let mut partial = disjoint;
        partial.truncated_fields = SshKexInit::TRUNC_MAC_C2S;
        let unresolved = negotiate_ssh_kexinit(&client, &partial).unwrap();
        assert_eq!(unresolved.mac_c2s, None);
        assert!(negotiate_ssh_kexinit(&offer("hmac-sha1", gcm256), &partial).is_none());
    }

    #[test]
    fn capped_server_cipher_list_cannot_prove_a_mac() {
        let packet = |cipher| {
            build_kexinit_packet(
                "curve25519-sha256",
                "ssh-ed25519",
                cipher,
                "aes128-ctr",
                "hmac-sha1",
                "hmac-sha2-256",
            )
        };
        let aead = "aes128-gcm@openssh.com";
        let client = analyze_ssh(&packet(aead), true)
            .unwrap()
            .outgoing_kexinit
            .unwrap();
        let list = (0..MAX_KEXINIT_ENTRIES)
            .map(|i| format!("algo{i}@example.org"))
            .chain([aead.into()])
            .collect::<Vec<_>>()
            .join(",");
        let server = analyze_ssh(&packet(&list), false)
            .unwrap()
            .incoming_kexinit
            .unwrap();
        assert!(server.is_truncated(SshKexInit::TRUNC_CIPHER_C2S));
        let negotiated = negotiate_ssh_kexinit(&client, &server).unwrap();
        assert_eq!(negotiated.cipher_c2s, None);
        assert_eq!(negotiated.mac_c2s, None);
        assert_eq!(negotiated.mac_s2c.as_deref(), Some("hmac-sha2-256"));
    }

    #[test]
    fn incompatible_ssh_offers_return_none_and_capped_lists_are_marked_incomplete() {
        // 1. Disjoint KEX with shared ChaCha20-Poly1305 and no kex-strict: handshake MUST fail,
        //    so negotiation returns None (preventing false Terrapin findings).
        let client_disjoint_kex = SshKexInit {
            kex_algorithms: vec!["mlkem768x25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
            cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
            mac_c2s: vec!["hmac-sha2-256".into()],
            mac_s2c: vec!["hmac-sha2-256".into()],
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            ..SshKexInit::default()
        };
        let server_disjoint_kex = SshKexInit {
            kex_algorithms: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["chacha20-poly1305@openssh.com".into()],
            cipher_s2c: vec!["chacha20-poly1305@openssh.com".into()],
            mac_c2s: vec!["hmac-sha2-256".into()],
            mac_s2c: vec!["hmac-sha2-256".into()],
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            ..SshKexInit::default()
        };
        assert!(negotiate_ssh_kexinit(&client_disjoint_kex, &server_disjoint_kex).is_none());

        // 2. Disjoint non-AEAD MACs when both sides are complete -> incompatible -> None.
        let client_disjoint_mac = SshKexInit {
            kex_algorithms: vec!["curve25519-sha256".into()],
            host_key_algorithms: vec!["ssh-ed25519".into()],
            cipher_c2s: vec!["aes256-ctr".into()],
            cipher_s2c: vec!["aes256-ctr".into()],
            mac_c2s: vec!["hmac-sha2-512".into()],
            mac_s2c: vec!["hmac-sha2-512".into()],
            compression_c2s: vec!["none".into()],
            compression_s2c: vec!["none".into()],
            ..SshKexInit::default()
        };
        assert!(negotiate_ssh_kexinit(&client_disjoint_mac, &client_disjoint_mac).is_some());
        let server_disjoint_mac = SshKexInit {
            mac_c2s: vec!["hmac-sha2-256".into()],
            mac_s2c: vec!["hmac-sha2-256".into()],
            ..client_disjoint_mac.clone()
        };
        assert!(negotiate_ssh_kexinit(&client_disjoint_mac, &server_disjoint_mac).is_none());

        // 3. Over-cap (> 64 entries) kex_algorithms is rejected (would otherwise hide trailing
        //    `kex-strict`), while over-cap host_key is flagged truncated and subsequent fields
        //    still parse cleanly.
        let big_kex = (0..=MAX_KEXINIT_ENTRIES)
            .map(|i| format!("kex-{i}"))
            .chain(std::iter::once("kex-strict-c-v00@openssh.com".to_string()))
            .collect::<Vec<_>>()
            .join(",");
        let pkt_big_kex = build_kexinit_packet(
            &big_kex,
            "ssh-ed25519",
            "aes256-ctr",
            "aes256-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
        );
        assert!(
            analyze_ssh(&pkt_big_kex, true)
                .unwrap()
                .outgoing_kexinit
                .is_none()
        );

        let big_hk = (0..=MAX_KEXINIT_ENTRIES)
            .map(|i| format!("hk-{i}"))
            .collect::<Vec<_>>()
            .join(",");
        let pkt_big_hk = build_kexinit_packet(
            "curve25519-sha256,kex-strict-s-v00@openssh.com",
            &big_hk,
            "aes256-gcm@openssh.com",
            "aes256-gcm@openssh.com",
            "hmac-sha2-256",
            "hmac-sha2-256",
        );
        let parsed = analyze_ssh(&pkt_big_hk, false)
            .unwrap()
            .incoming_kexinit
            .expect("capped host_key should still parse packet");
        assert!(parsed.is_truncated(SshKexInit::TRUNC_HOST_KEY));
        assert!(!parsed.is_truncated(SshKexInit::TRUNC_CIPHER_C2S));
        assert_eq!(parsed.cipher_c2s, vec!["aes256-gcm@openssh.com"]);
    }
}
