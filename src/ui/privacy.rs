//! Presentation only. Keep real identities for selection, grouping and filtering.
use std::borrow::Cow;
use std::hash::{BuildHasher, Hash, RandomState};
use std::net::{IpAddr, SocketAddr};
use std::sync::LazyLock;

use crate::network::types::{Connection, ProtocolState};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum PrivacyMode {
    #[default]
    Normal,
    Private,
    ExtraPrivate,
}

// A fresh key per run keeps labels consistent across tabs without retaining
// a growing address book. Short labels can collide and are display-only.
fn alias(kind: &str, value: impl Hash) -> String {
    static KEY: LazyLock<RandomState> = LazyLock::new(RandomState::new);
    let id = KEY.hash_one((kind, value)) as u32;
    format!("{kind}-{id:08x}")
}

impl PrivacyMode {
    pub(super) fn next(self) -> Self {
        match self {
            Self::Normal => Self::Private,
            Self::Private => Self::ExtraPrivate,
            Self::ExtraPrivate => Self::Normal,
        }
    }

    pub(super) fn active(self) -> bool {
        self != Self::Normal
    }

    pub(super) fn extra(self) -> bool {
        self == Self::ExtraPrivate
    }

    pub(super) fn ip(self, addr: IpAddr) -> String {
        if self.active() {
            alias("ip", addr)
        } else {
            addr.to_string()
        }
    }

    pub(super) fn endpoint(self, addr: SocketAddr) -> String {
        if self.active() {
            format!("{}:{}", self.ip(addr.ip()), addr.port())
        } else {
            addr.to_string()
        }
    }

    pub(super) fn hostname(self, name: &str) -> String {
        if self.active() {
            alias("dns", name)
        } else {
            name.to_owned()
        }
    }

    pub(super) fn process(self, name: &str) -> Cow<'_, str> {
        if self.extra() {
            Cow::Owned(alias("proc", name))
        } else {
            Cow::Borrowed(name)
        }
    }

    pub(super) fn interface(self, name: &str) -> Cow<'_, str> {
        if self.extra() {
            Cow::Owned(alias("if", name))
        } else {
            Cow::Borrowed(name)
        }
    }

    // The usual state string embeds a target IP, MAC or multicast group.
    pub(super) fn state(self, conn: &Connection) -> Cow<'_, str> {
        if self.active() {
            match &conn.protocol_state {
                ProtocolState::Arp(_) => return Cow::Borrowed("ARP"),
                ProtocolState::Igmp { .. } => return Cow::Borrowed("IGMP"),
                _ => {}
            }
        }
        conn.state()
    }
}

pub(super) fn safe_metadata(label: &str, value: Option<&str>) -> bool {
    // Malformed status tokens are normally displayed verbatim.
    if label == "HTTP Status" {
        return value.is_some_and(|s| s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit()));
    }
    matches!(
        label,
        "TLS Version"
            | "Cipher Suite"
            | "TLS Security"
            | "SSH Security"
            | "TLS Alert"
            | "HTTP Version"
            | "SSH Version"
            | "DNS Answer"
            | "DNS Type"
            | "Query Type"
            | "QUIC Version"
            | "Connection State"
            | "Packet Type"
            | "Operation"
            | "Sequence"
            | "Transaction ID"
            | "NTP Mode"
            | "NTP Version"
            | "Stratum"
    )
}

#[cfg(test)]
mod tests {
    use super::PrivacyMode::*;

    #[test]
    fn aliases_follow_the_host_across_ports_and_modes() {
        for ip in ["192.0.2.7", "[2001:db8::7]"] {
            let a = format!("{ip}:443").parse().unwrap();
            let b = format!("{ip}:80").parse().unwrap();
            assert_eq!(Normal.endpoint(a), format!("{ip}:443"));
            let host = Private.endpoint(a);
            let host = host.strip_suffix(":443").unwrap();
            assert!(host.starts_with("ip-"));
            assert_eq!(host, Private.ip(a.ip()));
            assert_eq!(ExtraPrivate.endpoint(b), format!("{host}:80"));
        }
    }
}
