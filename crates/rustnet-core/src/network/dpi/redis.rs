//! Bounded RESP command-array inspection. Arguments are validated as borrowed
//! slices and discarded; only HELLO's version and SELECT's index are retained.

use crate::network::types::RedisInfo;

pub(super) fn analyze_redis(payload: &[u8], to_redis_port: bool) -> Option<RedisInfo> {
    // Preserve the first command's display metadata. Inspect only complete, framed
    // commands after it for evidence of AUTH, never scan inside argument values.
    let mut rest = &payload[..payload.len().min(64 * 1024)];
    let (mut first, tail) = parse_command(rest, !to_redis_port)?;
    rest = tail;
    for _ in 1..32 {
        if first.has_cleartext_auth || rest.is_empty() {
            break;
        }
        // The first frame identified Redis. Unlisted commands such as TIME
        // can precede AUTH, but every frame must still parse completely.
        let Some((next, tail)) = parse_command(rest, false) else {
            break;
        };
        first.has_cleartext_auth |= next.has_cleartext_auth;
        rest = tail;
    }
    Some(first)
}

fn parse_command(payload: &[u8], require_known_command: bool) -> Option<(RedisInfo, &[u8])> {
    let mut rest = payload.strip_prefix(b"*")?;
    let count = number(&mut rest)?;
    if !(1..=128).contains(&count) {
        return None;
    }
    let mut command = &[][..];
    let mut argument = &[][..];
    // HELLO <protover> [AUTH <username> <password>] [SETNAME <clientname>]
    // Track option-keyword positions strictly so argument values like
    // `HELLO 3 SETNAME auth` are never mistaken for `AUTH`.
    let mut hello_opt_index = Some(2usize);
    let mut hello_has_auth = false;
    for index in 0..count {
        rest = rest.strip_prefix(b"$")?;
        let length = number(&mut rest)?;
        // Per-message CPU is bounded even with large pipelined captures.
        if length > 16_384 {
            return None;
        }
        let value = rest.get(..length)?;
        rest = rest.get(length..)?.strip_prefix(b"\r\n")?;
        match index {
            0 => command = value,
            1 => argument = value,
            _ if command.eq_ignore_ascii_case(b"HELLO") && hello_opt_index == Some(index) => {
                if value.eq_ignore_ascii_case(b"AUTH") {
                    if index + 2 < count {
                        hello_has_auth = true;
                        hello_opt_index = Some(index + 3);
                    } else {
                        hello_opt_index = None;
                    }
                } else if value.eq_ignore_ascii_case(b"SETNAME") {
                    hello_opt_index = (index + 1 < count).then_some(index + 2);
                } else {
                    hello_opt_index = None;
                }
            }
            _ => {}
        }
    }
    if command.is_empty()
        || command.len() > 32
        || !command
            .iter()
            .all(|b| b.is_ascii_alphabetic() || *b == b'.' || *b == b'_')
    {
        return None;
    }
    let command = std::str::from_utf8(command).ok()?.to_ascii_uppercase();
    if require_known_command
        && !matches!(
            command.as_str(),
            "ACL"
                | "PING"
                | "ECHO"
                | "HELLO"
                | "AUTH"
                | "SELECT"
                | "GET"
                | "SET"
                | "DEL"
                | "MGET"
                | "MSET"
                | "EXISTS"
                | "EXPIRE"
                | "TTL"
                | "INCR"
                | "DECR"
                | "HGET"
                | "HSET"
                | "HGETALL"
                | "LPUSH"
                | "RPUSH"
                | "LPOP"
                | "RPOP"
                | "LRANGE"
                | "SADD"
                | "SMEMBERS"
                | "ZADD"
                | "ZRANGE"
                | "SCAN"
                | "SUBSCRIBE"
                | "PSUBSCRIBE"
                | "PUBLISH"
                | "UNSUBSCRIBE"
                | "MULTI"
                | "EXEC"
                | "DISCARD"
                | "WATCH"
                | "UNWATCH"
                | "INFO"
                | "CLIENT"
                | "COMMAND"
                | "QUIT"
                | "EVAL"
                | "EVALSHA"
                | "XADD"
                | "XREAD"
        )
    {
        return None;
    }
    let requested_version = if command == "HELLO" {
        match argument {
            b"2" => Some(2),
            b"3" => Some(3),
            _ => None,
        }
    } else {
        None
    };
    let requested_database = if command == "SELECT"
        && count == 2
        && !argument.is_empty()
        && argument.iter().all(u8::is_ascii_digit)
    {
        std::str::from_utf8(argument).ok()?.parse().ok()
    } else {
        None
    };
    let has_cleartext_auth =
        (command == "AUTH" && count >= 2) || (command == "HELLO" && hello_has_auth);
    Some((
        RedisInfo {
            command,
            requested_version,
            requested_database,
            has_cleartext_auth,
        },
        rest,
    ))
}

fn number(bytes: &mut &[u8]) -> Option<usize> {
    let end = bytes.iter().take(11).position(|b| *b == b'\r')?;
    let digits = &bytes[..end];
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let result = std::str::from_utf8(digits).ok()?.parse().ok()?;
    *bytes = bytes.get(end..)?.strip_prefix(b"\r\n")?;
    Some(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pipeline_stops_at_bad_frames_and_obeys_command_budget() {
        let ping = b"*1\r\n$4\r\nPING\r\n";
        let auth = b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n";
        for (prefix, expected) in [
            (ping.repeat(31), true),
            (ping.repeat(32), false),
            ([ping.as_slice(), b"broken"].concat(), false),
        ] {
            let payload = [prefix.as_slice(), auth].concat();
            let info = analyze_redis(&payload, true).unwrap();
            assert_eq!(info.command, "PING");
            assert_eq!(info.has_cleartext_auth, expected);
            assert!(!format!("{info:?}").contains("secret"));
        }
    }

    #[test]
    fn detects_cleartext_auth_and_hello_auth_without_retaining_secrets() {
        let auth = b"*2\r\n$4\r\nAUTH\r\n$6\r\nsecret\r\n";
        let info = analyze_redis(auth, true).unwrap();
        assert_eq!(info.command, "AUTH");
        assert!(info.has_cleartext_auth);

        let hello_auth =
            b"*5\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$6\r\nsecret\r\n";
        let info = analyze_redis(hello_auth, true).unwrap();
        assert_eq!(info.command, "HELLO");
        assert_eq!(info.requested_version, Some(3));
        assert!(info.has_cleartext_auth);

        // `SETNAME auth` passes "auth" as a client name value, not an AUTH option.
        let hello_setname_auth = b"*4\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$7\r\nSETNAME\r\n$4\r\nauth\r\n";
        let info = analyze_redis(hello_setname_auth, true).unwrap();
        assert!(!info.has_cleartext_auth);

        // `SETNAME myapp AUTH default secret` puts AUTH in option position after SETNAME's arg.
        let hello_setname_then_auth = b"*7\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$7\r\nSETNAME\r\n$5\r\nmyapp\r\n$4\r\nAUTH\r\n$7\r\ndefault\r\n$6\r\nsecret\r\n";
        let info = analyze_redis(hello_setname_then_auth, true).unwrap();
        assert!(info.has_cleartext_auth);

        // Incomplete `HELLO 3 AUTH` missing <username> <password> is not flagged.
        let hello_incomplete_auth = b"*3\r\n$5\r\nHELLO\r\n$1\r\n3\r\n$4\r\nAUTH\r\n";
        assert!(
            !analyze_redis(hello_incomplete_auth, true)
                .unwrap()
                .has_cleartext_auth
        );

        let ping = b"*1\r\n$4\r\nPING\r\n";
        assert!(!analyze_redis(ping, true).unwrap().has_cleartext_auth);
    }
}
