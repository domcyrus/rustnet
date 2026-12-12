//! TLS Cipher Suite and Named Group (Key Exchange) classification.
//!
//! Mappings follow the IANA TLS Cipher Suite and Supported Groups registries,
//! with security grades aligned to:
//! - RFC 9846 (TLS 1.3 revision)
//! - RFC 10015 (July 2026: deprecating static RSA and FFDH/DHE in TLS 1.2)
//! - RFC 10024 (August 2026: PQ/Traditional hybrid key exchange in TLS 1.3)
//! - RFC 9325 (BCP 195) and BSI TR-02102-2 (excluding 64-bit-tag `CCM_8`)

/// Cryptographic strength grade for a TLS cipher suite or key-exchange group.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CryptoGrade {
    /// Modern AEAD with forward secrecy recommended by IETF BCP 195 / BSI TR-02102-2
    /// (TLS 1.3 excl. CCM_8; TLS 1.2 ECDHE + AES-GCM / ChaCha20-Poly1305).
    Recommended,
    /// RFC-standardized ECDHE + AEAD cipher outside the BCP 195 AES/ChaCha20
    /// baseline (e.g., ARIA-GCM RFC 6209, Camellia-GCM RFC 6367): not
    /// cryptographically deprecated, distinct from policy recommendation.
    Acceptable,
    /// Deprecated or weakened (RFC 10015 static RSA / FFDH / DHE / static ECDH,
    /// CBC mode, SHA-1 MAC, truncated 64-bit CCM_8 tag).
    Weak,
    /// Cryptographically broken or unencrypted (NULL, EXPORT, anonymous, RC4,
    /// DES, 3DES, IDEA, MD5).
    Broken,
    /// Unmapped IANA or private-use codepoint.
    Unknown,
}

/// Structured security assessment for a TLS cipher suite codepoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CipherSuiteAssessment {
    pub code: u16,
    pub name: Option<&'static str>,
    pub grade: CryptoGrade,
    /// Whether the cipher suite itself determines forward secrecy:
    /// - `Some(true)`: ephemeral key exchange encoded in suite (TLS 1.2 ECDHE/DHE)
    /// - `Some(false)`: static key transport/exchange encoded in suite (TLS 1.2 RSA/ECDH/PSK)
    /// - `None`: cipher suite does not specify key exchange (TLS 1.3 per RFC 9846 §4.1.1,
    ///   where PFS requires observing a ServerHello `key_share`, or an unknown suite)
    pub forward_secrecy: Option<bool>,
    pub is_aead: bool,
    pub is_cbc: bool,
    pub uses_sha1: bool,
    /// Human-readable reason when `grade` is `Weak` or `Broken`.
    pub reason: Option<&'static str>,
}

impl CipherSuiteAssessment {
    /// RFC 9150 TLS 1.3 suites authenticate records without encrypting them.
    pub const fn is_integrity_only(self) -> bool {
        matches!(self.code, 0xc0b4 | 0xc0b5)
    }
}

const F_NONE: u8 = 0;
const F_PFS: u8 = 1 << 0;
const F_AEAD: u8 = 1 << 1;
const F_CBC: u8 = 1 << 2;
const F_SHA1: u8 = 1 << 3;

const fn entry(
    code: u16,
    name: &'static str,
    grade: CryptoGrade,
    flags: u8,
    reason: Option<&'static str>,
) -> CipherSuiteAssessment {
    CipherSuiteAssessment {
        code,
        name: Some(name),
        grade,
        forward_secrecy: Some((flags & F_PFS) != 0),
        is_aead: (flags & F_AEAD) != 0,
        is_cbc: (flags & F_CBC) != 0,
        uses_sha1: (flags & F_SHA1) != 0,
        reason,
    }
}

/// TLS 1.3 cipher suites specify only AEAD + HKDF hash; forward secrecy is
/// established by a ServerHello `key_share` rather than the cipher suite
/// codepoint alone (RFC 9846 §4.1.1).
const fn tls13_entry(
    code: u16,
    name: &'static str,
    grade: CryptoGrade,
    reason: Option<&'static str>,
) -> CipherSuiteAssessment {
    CipherSuiteAssessment {
        code,
        name: Some(name),
        grade,
        forward_secrecy: None,
        is_aead: true,
        is_cbc: false,
        uses_sha1: false,
        reason,
    }
}

/// Assess a TLS cipher suite codepoint against current IETF / BSI baselines.
pub const fn assess_cipher_suite(code: u16) -> CipherSuiteAssessment {
    use CryptoGrade as G;

    match code {
        // --- TLS 1.3 Cipher Suites (RFC 8446 / RFC 9846) ---
        0x1301 => tls13_entry(code, "TLS_AES_128_GCM_SHA256", G::Recommended, None),
        0x1302 => tls13_entry(code, "TLS_AES_256_GCM_SHA384", G::Recommended, None),
        0x1303 => tls13_entry(code, "TLS_CHACHA20_POLY1305_SHA256", G::Recommended, None),
        0x1304 => tls13_entry(code, "TLS_AES_128_CCM_SHA256", G::Recommended, None),
        0x1305 => tls13_entry(
            code,
            "TLS_AES_128_CCM_8_SHA256",
            G::Weak,
            Some("truncated 64-bit AEAD tag (CCM_8)"),
        ),

        0xc0b4 | 0xc0b5 => CipherSuiteAssessment {
            is_aead: false,
            ..tls13_entry(
                code,
                if code == 0xc0b4 {
                    "TLS_SHA256_SHA256"
                } else {
                    "TLS_SHA384_SHA384"
                },
                G::Broken,
                Some("integrity only, no confidentiality (RFC 9150)"),
            )
        },

        // --- TLS 1.2 ECDHE + AEAD (Recommended) ---
        0xc02b => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xc02c => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xc02f => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xc030 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xcca8 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xcca9 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xc0ac => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CCM",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xc0ad => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CCM",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xccac => entry(
            code,
            "TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xd001 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_128_GCM_SHA256",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),
        0xd002 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_256_GCM_SHA384",
            G::Recommended,
            F_PFS | F_AEAD,
            None,
        ),

        // --- TLS 1.2 ECDHE CCM_8 (Weak: truncated tag) ---
        0xc0ae => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CCM_8",
            G::Weak,
            F_PFS | F_AEAD,
            Some("truncated 64-bit AEAD tag (CCM_8)"),
        ),
        0xc0af => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CCM_8",
            G::Weak,
            F_PFS | F_AEAD,
            Some("truncated 64-bit AEAD tag (CCM_8)"),
        ),

        // --- TLS 1.2 ECDHE + CBC (Weak: CBC / SHA-1) ---
        0xc009 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc00a => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc013 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc014 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc023 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),
        0xc024 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA384",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),
        0xc027 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),
        0xc028 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),

        // --- TLS 1.2 DHE / FFDH (Deprecated by RFC 10015, July 2026) ---
        0x009e => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_PFS | F_AEAD,
            Some("deprecated FFDH/DHE key exchange (RFC 10015)"),
        ),
        0x009f => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_PFS | F_AEAD,
            Some("deprecated FFDH/DHE key exchange (RFC 10015)"),
        ),
        0xccaa => entry(
            code,
            "TLS_DHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            G::Weak,
            F_PFS | F_AEAD,
            Some("deprecated FFDH/DHE key exchange (RFC 10015)"),
        ),
        0x00a2 => entry(
            code,
            "TLS_DHE_DSS_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_PFS | F_AEAD,
            Some("deprecated FFDH/DHE key exchange (RFC 10015)"),
        ),
        0x00a3 => entry(
            code,
            "TLS_DHE_DSS_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_PFS | F_AEAD,
            Some("deprecated FFDH/DHE key exchange (RFC 10015)"),
        ),
        0x0033 => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("deprecated DHE + CBC/SHA-1 (RFC 10015)"),
        ),
        0x0039 => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("deprecated DHE + CBC/SHA-1 (RFC 10015)"),
        ),
        0x0067 => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("deprecated DHE + CBC mode (RFC 10015)"),
        ),
        0x006b => entry(
            code,
            "TLS_DHE_RSA_WITH_AES_256_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("deprecated DHE + CBC mode (RFC 10015)"),
        ),

        // --- TLS 1.2 Static RSA / Static ECDH / Static DH (No PFS, RFC 10015 MUST NOT) ---
        0x009c => entry(
            code,
            "TLS_RSA_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_AEAD,
            Some("static RSA key exchange, no PFS (RFC 10015)"),
        ),
        0x009d => entry(
            code,
            "TLS_RSA_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_AEAD,
            Some("static RSA key exchange, no PFS (RFC 10015)"),
        ),
        0x002f => entry(
            code,
            "TLS_RSA_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("static RSA (no PFS) + CBC/SHA-1 (RFC 10015)"),
        ),
        0x0035 => entry(
            code,
            "TLS_RSA_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("static RSA (no PFS) + CBC/SHA-1 (RFC 10015)"),
        ),
        0x003c => entry(
            code,
            "TLS_RSA_WITH_AES_128_CBC_SHA256",
            G::Weak,
            F_CBC,
            Some("static RSA (no PFS) + CBC mode (RFC 10015)"),
        ),
        0x003d => entry(
            code,
            "TLS_RSA_WITH_AES_256_CBC_SHA256",
            G::Weak,
            F_CBC,
            Some("static RSA (no PFS) + CBC mode (RFC 10015)"),
        ),
        0xc02d => entry(
            code,
            "TLS_ECDH_ECDSA_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_AEAD,
            Some("static ECDH key exchange, no PFS (RFC 10015)"),
        ),
        0xc02e => entry(
            code,
            "TLS_ECDH_ECDSA_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_AEAD,
            Some("static ECDH key exchange, no PFS (RFC 10015)"),
        ),
        0xc031 => entry(
            code,
            "TLS_ECDH_RSA_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_AEAD,
            Some("static ECDH key exchange, no PFS (RFC 10015)"),
        ),
        0xc032 => entry(
            code,
            "TLS_ECDH_RSA_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_AEAD,
            Some("static ECDH key exchange, no PFS (RFC 10015)"),
        ),

        // --- PSK Cipher Suites (RFC 4279, RFC 5487) ---
        0x008c => entry(
            code,
            "TLS_PSK_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("PSK without PFS + CBC/SHA-1"),
        ),
        0x008d => entry(
            code,
            "TLS_PSK_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("PSK without PFS + CBC/SHA-1"),
        ),
        0x00a8 => entry(
            code,
            "TLS_PSK_WITH_AES_128_GCM_SHA256",
            G::Weak,
            F_AEAD,
            Some("static PSK without PFS"),
        ),
        0x00a9 => entry(
            code,
            "TLS_PSK_WITH_AES_256_GCM_SHA384",
            G::Weak,
            F_AEAD,
            Some("static PSK without PFS"),
        ),
        0xc035 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc036 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA",
            G::Weak,
            F_PFS | F_CBC | F_SHA1,
            Some("CBC mode with SHA-1 MAC"),
        ),
        0xc037 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),
        0xc038 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_AES_256_CBC_SHA384",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode cipher"),
        ),

        // --- ARIA / Camellia / SEED (RFC 6209, RFC 6367, RFC 4162) ---
        0xc03c => entry(
            code,
            "TLS_RSA_WITH_ARIA_128_CBC_SHA256",
            G::Weak,
            F_CBC,
            Some("static RSA (no PFS) + CBC mode"),
        ),
        0xc03d => entry(
            code,
            "TLS_RSA_WITH_ARIA_256_CBC_SHA384",
            G::Weak,
            F_CBC,
            Some("static RSA (no PFS) + CBC mode"),
        ),
        0xc05c => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_ARIA_128_GCM_SHA256",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc05d => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_ARIA_256_GCM_SHA384",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc060 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc061 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_ARIA_256_GCM_SHA384",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc072 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode Camellia cipher"),
        ),
        0xc073 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode Camellia cipher"),
        ),
        0xc076 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode Camellia cipher"),
        ),
        0xc077 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384",
            G::Weak,
            F_PFS | F_CBC,
            Some("CBC mode Camellia cipher"),
        ),
        0xc086 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_GCM_SHA256",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc087 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_GCM_SHA384",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc08a => entry(
            code,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_128_GCM_SHA256",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0xc08b => entry(
            code,
            "TLS_ECDHE_RSA_WITH_CAMELLIA_256_GCM_SHA384",
            G::Acceptable,
            F_PFS | F_AEAD,
            None,
        ),
        0x0041 => entry(
            code,
            "TLS_RSA_WITH_CAMELLIA_128_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("static RSA + CBC/SHA-1"),
        ),
        0x0084 => entry(
            code,
            "TLS_RSA_WITH_CAMELLIA_256_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("static RSA + CBC/SHA-1"),
        ),
        0x0096 => entry(
            code,
            "TLS_RSA_WITH_SEED_CBC_SHA",
            G::Weak,
            F_CBC | F_SHA1,
            Some("static RSA + SEED CBC/SHA-1"),
        ),

        // --- BROKEN: 3DES (Sweet32, 64-bit block) ---
        0x000a => entry(
            code,
            "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0x0016 => entry(
            code,
            "TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0xc008 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0xc012 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0x000d => entry(
            code,
            "TLS_DH_DSS_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0x0010 => entry(
            code,
            "TLS_DH_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),
        0x0013 => entry(
            code,
            "TLS_DHE_DSS_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES broken 64-bit block cipher (Sweet32)"),
        ),

        // --- BROKEN: RC4 (RFC 7465) ---
        0x0004 => entry(
            code,
            "TLS_RSA_WITH_RC4_128_MD5",
            G::Broken,
            F_NONE,
            Some("RC4 + MD5 broken cipher (RFC 7465)"),
        ),
        0x0005 => entry(
            code,
            "TLS_RSA_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 broken stream cipher (RFC 7465)"),
        ),
        0xc007 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_RC4_128_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("RC4 broken stream cipher (RFC 7465)"),
        ),
        0xc011 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("RC4 broken stream cipher (RFC 7465)"),
        ),

        // --- BROKEN: DES / IDEA ---
        0x0007 => entry(
            code,
            "TLS_RSA_WITH_IDEA_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("IDEA broken 64-bit block cipher"),
        ),
        0x0009 => entry(
            code,
            "TLS_RSA_WITH_DES_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("DES broken 56-bit cipher"),
        ),
        0x0015 => entry(
            code,
            "TLS_DHE_RSA_WITH_DES_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("DES broken 56-bit cipher"),
        ),

        // --- BROKEN: EXPORT (FREAK / Logjam) ---
        0x0003 => entry(
            code,
            "TLS_RSA_EXPORT_WITH_RC4_40_MD5",
            G::Broken,
            F_NONE,
            Some("EXPORT-grade broken cipher (FREAK)"),
        ),
        0x0006 => entry(
            code,
            "TLS_RSA_EXPORT_WITH_RC2_CBC_40_MD5",
            G::Broken,
            F_CBC,
            Some("EXPORT-grade broken cipher (FREAK)"),
        ),
        0x0008 => entry(
            code,
            "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("EXPORT-grade broken cipher (FREAK)"),
        ),
        0x0014 => entry(
            code,
            "TLS_DHE_RSA_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("EXPORT-grade broken cipher (Logjam)"),
        ),

        // --- BROKEN: Anonymous DH / ECDH (No Authentication) ---
        0x0018 => entry(
            code,
            "TLS_DH_anon_WITH_RC4_128_MD5",
            G::Broken,
            F_NONE,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x001b => entry(
            code,
            "TLS_DH_anon_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x0034 => entry(
            code,
            "TLS_DH_anon_WITH_AES_128_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x003a => entry(
            code,
            "TLS_DH_anon_WITH_AES_256_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x006c => entry(
            code,
            "TLS_DH_anon_WITH_AES_128_CBC_SHA256",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x006d => entry(
            code,
            "TLS_DH_anon_WITH_AES_256_CBC_SHA256",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x00a6 => entry(
            code,
            "TLS_DH_anon_WITH_AES_128_GCM_SHA256",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x00a7 => entry(
            code,
            "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc016 => entry(
            code,
            "TLS_ECDH_anon_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc017 => entry(
            code,
            "TLS_ECDH_anon_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc018 => entry(
            code,
            "TLS_ECDH_anon_WITH_AES_128_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc019 => entry(
            code,
            "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),

        // --- BROKEN: NULL Encryption (Unencrypted) ---
        0x0000 => entry(
            code,
            "TLS_NULL_WITH_NULL_NULL",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0x0001 => entry(
            code,
            "TLS_RSA_WITH_NULL_MD5",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0x0002 => entry(
            code,
            "TLS_RSA_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0x003b => entry(
            code,
            "TLS_RSA_WITH_NULL_SHA256",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc006 => entry(
            code,
            "TLS_ECDHE_ECDSA_WITH_NULL_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc010 => entry(
            code,
            "TLS_ECDHE_RSA_WITH_NULL_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc015 => entry(
            code,
            "TLS_ECDH_anon_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption + anonymous key exchange"),
        ),
        0x002c => entry(
            code,
            "TLS_PSK_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0x002d => entry(
            code,
            "TLS_DHE_PSK_WITH_NULL_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0x002e => entry(
            code,
            "TLS_RSA_PSK_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b0 => entry(
            code,
            "TLS_PSK_WITH_NULL_SHA256",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b1 => entry(
            code,
            "TLS_PSK_WITH_NULL_SHA384",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b4 => entry(
            code,
            "TLS_DHE_PSK_WITH_NULL_SHA256",
            G::Broken,
            F_PFS,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b5 => entry(
            code,
            "TLS_DHE_PSK_WITH_NULL_SHA384",
            G::Broken,
            F_PFS,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b8 => entry(
            code,
            "TLS_RSA_PSK_WITH_NULL_SHA256",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0x00b9 => entry(
            code,
            "TLS_RSA_PSK_WITH_NULL_SHA384",
            G::Broken,
            F_NONE,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc001 => entry(
            code,
            "TLS_ECDH_ECDSA_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc00b => entry(
            code,
            "TLS_ECDH_RSA_WITH_NULL_SHA",
            G::Broken,
            F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc039 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_NULL_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc03a => entry(
            code,
            "TLS_ECDHE_PSK_WITH_NULL_SHA256",
            G::Broken,
            F_PFS,
            Some("NULL encryption (unencrypted)"),
        ),
        0xc03b => entry(
            code,
            "TLS_ECDHE_PSK_WITH_NULL_SHA384",
            G::Broken,
            F_PFS,
            Some("NULL encryption (unencrypted)"),
        ),

        // Additional legacy IANA suites, including PSK, Kerberos, SRP and anonymous DH.
        0x000b => entry(
            code,
            "TLS_DH_DSS_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x000c => entry(
            code,
            "TLS_DH_DSS_WITH_DES_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("single DES"),
        ),
        0x000e => entry(
            code,
            "TLS_DH_RSA_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x000f => entry(
            code,
            "TLS_DH_RSA_WITH_DES_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("single DES"),
        ),
        0x0011 => entry(
            code,
            "TLS_DHE_DSS_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x0012 => entry(
            code,
            "TLS_DHE_DSS_WITH_DES_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("single DES"),
        ),
        0x0017 => entry(
            code,
            "TLS_DH_anon_EXPORT_WITH_RC4_40_MD5",
            G::Broken,
            F_NONE,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x0019 => entry(
            code,
            "TLS_DH_anon_EXPORT_WITH_DES40_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x001a => entry(
            code,
            "TLS_DH_anon_WITH_DES_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x001e => entry(
            code,
            "TLS_KRB5_WITH_DES_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("single DES"),
        ),
        0x001f => entry(
            code,
            "TLS_KRB5_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0x0020 => entry(
            code,
            "TLS_KRB5_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0x0021 => entry(
            code,
            "TLS_KRB5_WITH_IDEA_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("IDEA 64-bit block cipher"),
        ),
        0x0022 => entry(
            code,
            "TLS_KRB5_WITH_DES_CBC_MD5",
            G::Broken,
            F_CBC,
            Some("single DES"),
        ),
        0x0023 => entry(
            code,
            "TLS_KRB5_WITH_3DES_EDE_CBC_MD5",
            G::Broken,
            F_CBC,
            Some("3DES 64-bit block cipher"),
        ),
        0x0024 => entry(
            code,
            "TLS_KRB5_WITH_RC4_128_MD5",
            G::Broken,
            F_NONE,
            Some("RC4 stream cipher"),
        ),
        0x0025 => entry(
            code,
            "TLS_KRB5_WITH_IDEA_CBC_MD5",
            G::Broken,
            F_CBC,
            Some("IDEA 64-bit block cipher"),
        ),
        0x0026 => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x0027 => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x0028 => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_RC4_40_SHA",
            G::Broken,
            F_SHA1,
            Some("EXPORT-grade cipher"),
        ),
        0x0029 => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_DES_CBC_40_MD5",
            G::Broken,
            F_CBC,
            Some("EXPORT-grade cipher"),
        ),
        0x002a => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_RC2_CBC_40_MD5",
            G::Broken,
            F_CBC,
            Some("EXPORT-grade cipher"),
        ),
        0x002b => entry(
            code,
            "TLS_KRB5_EXPORT_WITH_RC4_40_MD5",
            G::Broken,
            F_NONE,
            Some("EXPORT-grade cipher"),
        ),
        0x0046 => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x0089 => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x008a => entry(
            code,
            "TLS_PSK_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0x008b => entry(
            code,
            "TLS_PSK_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0x008e => entry(
            code,
            "TLS_DHE_PSK_WITH_RC4_128_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0x008f => entry(
            code,
            "TLS_DHE_PSK_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0x0092 => entry(
            code,
            "TLS_RSA_PSK_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0x0093 => entry(
            code,
            "TLS_RSA_PSK_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0x009b => entry(
            code,
            "TLS_DH_anon_WITH_SEED_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x00bf => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_128_CBC_SHA256",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0x00c5 => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_256_CBC_SHA256",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc002 => entry(
            code,
            "TLS_ECDH_ECDSA_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0xc003 => entry(
            code,
            "TLS_ECDH_ECDSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc00c => entry(
            code,
            "TLS_ECDH_RSA_WITH_RC4_128_SHA",
            G::Broken,
            F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0xc00d => entry(
            code,
            "TLS_ECDH_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc01a => entry(
            code,
            "TLS_SRP_SHA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc01b => entry(
            code,
            "TLS_SRP_SHA_RSA_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc01c => entry(
            code,
            "TLS_SRP_SHA_DSS_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc033 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_RC4_128_SHA",
            G::Broken,
            F_PFS | F_SHA1,
            Some("RC4 stream cipher"),
        ),
        0xc034 => entry(
            code,
            "TLS_ECDHE_PSK_WITH_3DES_EDE_CBC_SHA",
            G::Broken,
            F_PFS | F_CBC | F_SHA1,
            Some("3DES 64-bit block cipher"),
        ),
        0xc046 => entry(
            code,
            "TLS_DH_anon_WITH_ARIA_128_CBC_SHA256",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc047 => entry(
            code,
            "TLS_DH_anon_WITH_ARIA_256_CBC_SHA384",
            G::Broken,
            F_CBC,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc05a => entry(
            code,
            "TLS_DH_anon_WITH_ARIA_128_GCM_SHA256",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc05b => entry(
            code,
            "TLS_DH_anon_WITH_ARIA_256_GCM_SHA384",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc084 => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_128_GCM_SHA256",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),
        0xc085 => entry(
            code,
            "TLS_DH_anon_WITH_CAMELLIA_256_GCM_SHA384",
            G::Broken,
            F_AEAD,
            Some("anonymous key exchange (no authentication)"),
        ),

        _ => CipherSuiteAssessment {
            code,
            name: None,
            grade: G::Unknown,
            forward_secrecy: None,
            is_aead: false,
            is_cbc: false,
            uses_sha1: false,
            reason: None,
        },
    }
}

/// Get the human-readable name for a cipher suite code
pub(super) const fn get_cipher_suite_name(code: u16) -> Option<&'static str> {
    assess_cipher_suite(code).name
}

/// Format a cipher suite code with its name if known, e.g.
/// "TLS_AES_128_GCM_SHA256 (0x1301)", or just "0x1234" when unknown
pub fn format_cipher_suite(code: u16) -> String {
    match get_cipher_suite_name(code) {
        Some(name) => format!("{} (0x{:04X})", name, code),
        None => format!("0x{:04X}", code),
    }
}

/// Check if a cipher suite is considered recommended by modern standards
pub const fn is_secure_cipher_suite(code: u16) -> bool {
    matches!(assess_cipher_suite(code).grade, CryptoGrade::Recommended)
}

/// Classification of a TLS Named Group (IANA Supported Groups / `key_share`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NamedGroupKind {
    /// Standardized post-quantum/traditional hybrid (RFC 10024).
    PqHybrid,
    /// Standalone pure post-quantum ML-KEM (FIPS 203).
    PqPure,
    /// Obsoleted pre-standard PQ draft (`Kyber768Draft00`, superseded by RFC 10024).
    ObsoletePqDraft,
    /// Modern classical elliptic curve (X25519, X448, P-256, P-384, P-521).
    ClassicalModern,
    /// RFC 7919 named finite-field DH group (`ffdhe2048`..`ffdhe8192`): valid in
    /// TLS 1.3 (RFC 9846) and deprecated in TLS 1.2 (RFC 10015).
    Ffdhe,
    /// Weak or deprecated classical elliptic curve (`secp192r1`, `secp224r1`, `brainpoolP*`).
    ClassicalLegacy,
    /// Unmapped codepoint.
    Unknown,
}

/// Metadata for a TLS Named Group codepoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedGroupInfo {
    pub code: u16,
    pub name: Option<&'static str>,
    pub kind: NamedGroupKind,
}

impl NamedGroupInfo {
    /// Whether this group provides post-quantum key establishment (hybrid or pure).
    pub const fn is_post_quantum(self) -> bool {
        matches!(self.kind, NamedGroupKind::PqHybrid | NamedGroupKind::PqPure)
    }

    /// Short category suffix for UI labels.
    pub const fn kind_label(self) -> Option<&'static str> {
        match self.kind {
            NamedGroupKind::PqHybrid => Some("PQ Hybrid"),
            NamedGroupKind::PqPure => Some("PQ"),
            NamedGroupKind::ObsoletePqDraft => Some("Obsolete PQ Draft"),
            NamedGroupKind::ClassicalModern => Some("Classical"),
            NamedGroupKind::Ffdhe => Some("FFDHE"),
            NamedGroupKind::ClassicalLegacy => Some("Legacy"),
            NamedGroupKind::Unknown => None,
        }
    }
}

/// Whether `code` is an RFC 8701 GREASE placeholder (`0x?a?a` with equal bytes).
pub const fn is_grease_u16(code: u16) -> bool {
    (code & 0x0f0f) == 0x0a0a && (code >> 8) == (code & 0x00ff)
}

/// Classify an IANA TLS Named Group codepoint (`supported_groups` / `key_share`).
pub const fn classify_named_group(code: u16) -> NamedGroupInfo {
    use NamedGroupKind as K;
    let (name, kind) = match code {
        // RFC 10024 PQ/Traditional Hybrids (August 2026)
        0x11ec => (Some("X25519MLKEM768"), K::PqHybrid),
        0x11eb => (Some("SecP256r1MLKEM768"), K::PqHybrid),
        0x11ed => (Some("SecP384r1MLKEM1024"), K::PqHybrid),
        // Pure ML-KEM (FIPS 203)
        0x0200 => (Some("mlkem512"), K::PqPure),
        0x0201 => (Some("mlkem768"), K::PqPure),
        0x0202 => (Some("mlkem1024"), K::PqPure),
        // Obsoleted pre-standard drafts (superseded by RFC 10024)
        0x6399 => (Some("X25519Kyber768Draft00"), K::ObsoletePqDraft),
        0x639a => (Some("SecP256r1Kyber768Draft00"), K::ObsoletePqDraft),
        // Modern classical curves
        0x001d => (Some("x25519"), K::ClassicalModern),
        0x001e => (Some("x448"), K::ClassicalModern),
        0x0017 => (Some("secp256r1"), K::ClassicalModern),
        0x0018 => (Some("secp384r1"), K::ClassicalModern),
        0x0019 => (Some("secp521r1"), K::ClassicalModern),
        // RFC 7919 named FFDHE (valid in TLS 1.3; deprecated in TLS 1.2 per RFC 10015)
        0x0100 => (Some("ffdhe2048"), K::Ffdhe),
        0x0101 => (Some("ffdhe3072"), K::Ffdhe),
        0x0102 => (Some("ffdhe4096"), K::Ffdhe),
        0x0103 => (Some("ffdhe6144"), K::Ffdhe),
        0x0104 => (Some("ffdhe8192"), K::Ffdhe),
        // Deprecated curves
        0x0013 => (Some("secp192r1"), K::ClassicalLegacy),
        0x0015 => (Some("secp224r1"), K::ClassicalLegacy),
        0x001a => (Some("brainpoolP256r1"), K::ClassicalLegacy),
        0x001b => (Some("brainpoolP384r1"), K::ClassicalLegacy),
        0x001c => (Some("brainpoolP512r1"), K::ClassicalLegacy),
        _ => (None, K::Unknown),
    };
    NamedGroupInfo { code, name, kind }
}

/// Format a named group for display (e.g., `"X25519MLKEM768 (PQ Hybrid)"`).
pub fn format_named_group(code: u16, negotiated: bool) -> String {
    let info = classify_named_group(code);
    let base = match (info.name, info.kind_label()) {
        (Some(name), Some(label)) => format!("{name} ({label})"),
        (Some(name), None) => name.to_string(),
        (None, _) => format!("0x{:04X}", code),
    };
    if negotiated {
        base
    } else {
        format!("{base} [offered]")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_registry_entries_are_never_silently_unknown() {
        // Pinned subset of the IANA TLS Cipher Suites registry, 2026-12-12.
        for line in include_str!("testdata/legacy_suites.csv").lines() {
            let (code, name) = line.split_once(',').unwrap();
            let entry = assess_cipher_suite(u16::from_str_radix(code, 16).unwrap());
            assert_eq!(entry.name, Some(name));
            assert_eq!(entry.grade, CryptoGrade::Broken, "{name}");
            assert!(entry.reason.is_some());
            assert_eq!(entry.is_cbc, name.contains("_CBC_"));
            assert_eq!(entry.is_aead, name.contains("_GCM_"));
            assert_eq!(entry.uses_sha1, name.ends_with("_SHA"));
        }
    }

    #[test]
    fn test_tls13_cipher_suites() {
        assert_eq!(
            get_cipher_suite_name(0x1301),
            Some("TLS_AES_128_GCM_SHA256")
        );
        assert_eq!(
            get_cipher_suite_name(0x1302),
            Some("TLS_AES_256_GCM_SHA384")
        );
        assert_eq!(
            get_cipher_suite_name(0x1303),
            Some("TLS_CHACHA20_POLY1305_SHA256")
        );
        // CCM_8 has a truncated 64-bit tag (excluded by BSI TR-02102-2).
        assert_eq!(assess_cipher_suite(0x1305).grade, CryptoGrade::Weak);
        assert!(!is_secure_cipher_suite(0x1305));
    }

    #[test]
    fn test_format_cipher_suite() {
        assert_eq!(
            format_cipher_suite(0x1301),
            "TLS_AES_128_GCM_SHA256 (0x1301)"
        );
        assert_eq!(format_cipher_suite(0x9999), "0x9999");
    }

    #[test]
    fn test_security_classification_rfc10015_and_broken() {
        assert_eq!(assess_cipher_suite(0x1301).grade, CryptoGrade::Recommended);
        assert_eq!(assess_cipher_suite(0xc02f).grade, CryptoGrade::Recommended);
        assert!(is_secure_cipher_suite(0x1301));
        assert!(is_secure_cipher_suite(0xc02f));

        // TLS 1.3 suites do not encode key exchange; PFS requires a ServerHello key_share.
        assert_eq!(assess_cipher_suite(0x1301).forward_secrecy, None);
        assert_eq!(assess_cipher_suite(0xc02f).forward_secrecy, Some(true));

        // RFC 10015 (July 2026) deprecates both static RSA and FFDH/DHE in TLS 1.2.
        assert_eq!(assess_cipher_suite(0x009c).grade, CryptoGrade::Weak);
        assert_eq!(assess_cipher_suite(0x009c).forward_secrecy, Some(false));
        assert_eq!(assess_cipher_suite(0x009e).grade, CryptoGrade::Weak);
        assert_eq!(assess_cipher_suite(0xccaa).grade, CryptoGrade::Weak);
        assert!(!is_secure_cipher_suite(0x009e));

        // Broken suites: RC4, 3DES, NULL, EXPORT, anon.
        for broken in [0x0004, 0x000a, 0x0001, 0x0003, 0x0034] {
            assert_eq!(
                assess_cipher_suite(broken).grade,
                CryptoGrade::Broken,
                "0x{broken:04x}"
            );
            assert!(!is_secure_cipher_suite(broken));
        }

        // Unknown suites remain Unknown so they don't trigger false positives.
        assert_eq!(assess_cipher_suite(0x9999).grade, CryptoGrade::Unknown);
    }

    #[test]
    fn test_unknown_cipher_suite() {
        assert_eq!(get_cipher_suite_name(0xFFFF), None);
        assert_eq!(format_cipher_suite(0xFFFF), "0xFFFF");
    }

    #[test]
    fn test_aria_camellia_iana_names() {
        assert_eq!(
            get_cipher_suite_name(0xc03c),
            Some("TLS_RSA_WITH_ARIA_128_CBC_SHA256")
        );
        assert_eq!(
            get_cipher_suite_name(0xc03d),
            Some("TLS_RSA_WITH_ARIA_256_CBC_SHA384")
        );
        assert_eq!(
            get_cipher_suite_name(0xc060),
            Some("TLS_ECDHE_RSA_WITH_ARIA_128_GCM_SHA256")
        );
        assert_eq!(
            get_cipher_suite_name(0xc072),
            Some("TLS_ECDHE_ECDSA_WITH_CAMELLIA_128_CBC_SHA256")
        );
        assert_eq!(
            get_cipher_suite_name(0xc073),
            Some("TLS_ECDHE_ECDSA_WITH_CAMELLIA_256_CBC_SHA384")
        );
        assert_eq!(
            get_cipher_suite_name(0xc076),
            Some("TLS_ECDHE_RSA_WITH_CAMELLIA_128_CBC_SHA256")
        );
        assert_eq!(
            get_cipher_suite_name(0xc077),
            Some("TLS_ECDHE_RSA_WITH_CAMELLIA_256_CBC_SHA384")
        );
    }

    #[test]
    fn test_named_group_classification_and_grease() {
        assert!(is_grease_u16(0x0a0a));
        assert!(is_grease_u16(0xfafa));
        assert!(!is_grease_u16(0x0a1a));
        assert!(!is_grease_u16(0x11ec));

        let mlkem = classify_named_group(0x11ec);
        assert_eq!(mlkem.name, Some("X25519MLKEM768"));
        assert_eq!(mlkem.kind, NamedGroupKind::PqHybrid);
        assert!(mlkem.is_post_quantum());
        assert_eq!(
            format_named_group(0x11ec, true),
            "X25519MLKEM768 (PQ Hybrid)"
        );
        assert_eq!(
            format_named_group(0x11ec, false),
            "X25519MLKEM768 (PQ Hybrid) [offered]"
        );

        assert_eq!(
            classify_named_group(0x6399).kind,
            NamedGroupKind::ObsoletePqDraft
        );
        assert_eq!(
            classify_named_group(0x001d).kind,
            NamedGroupKind::ClassicalModern
        );
        assert_eq!(classify_named_group(0x0100).kind, NamedGroupKind::Ffdhe);
        assert_eq!(format_named_group(0x0100, true), "ffdhe2048 (FFDHE)");
        assert_eq!(
            classify_named_group(0x0013).kind,
            NamedGroupKind::ClassicalLegacy
        );

        // Policy vs deprecation: ECDHE ARIA-GCM / Camellia-GCM are Acceptable (neither
        // BCP-195-recommended nor cryptographically deprecated).
        assert_eq!(assess_cipher_suite(0xc05c).grade, CryptoGrade::Acceptable);
        assert_eq!(assess_cipher_suite(0xc086).grade, CryptoGrade::Acceptable);
        assert!(!is_secure_cipher_suite(0xc05c));

        // Additional PSK/ECDH NULL-encryption suites are Broken.
        for null_suite in [0x002c, 0x00b0, 0xc001, 0xc03a] {
            assert_eq!(
                assess_cipher_suite(null_suite).grade,
                CryptoGrade::Broken,
                "suite 0x{null_suite:04X} must be Broken"
            );
        }
    }
}
