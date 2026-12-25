//! Reads the server name from a TLS ClientHello.
//!
//! Many hosts share one CDN address. Without this check a caller could open a tunnel to an allowed
//! host and then ask the same address for an OAuth host.

const HANDSHAKE_RECORD: u8 = 0x16;
const CLIENT_HELLO: u8 = 0x01;
const SERVER_NAME_EXTENSION: u16 = 0x0000;
const ENCRYPTED_HELLO_EXTENSION: u16 = 0xfe0d;
const MAX_HELLO_BYTES: usize = 64 * 1024;

/// Result of reading the first bytes of a tunnel.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Hello {
    /// The message is valid so far but not complete.
    Partial,
    ServerName(String),
    Refused(&'static str),
}

/// Incremental TLS ClientHello inspector that accumulates handshake payload bytes once per
/// complete record and parses the ClientHello only after the full message has arrived.
#[derive(Debug, Default)]
pub(super) struct HelloInspector {
    /// Byte offset of the start of the next incomplete TLS record.
    record_offset: usize,
    /// Joined handshake payload from complete TLS records seen so far.
    message: Vec<u8>,
    /// Declared ClientHello body length once the 4-byte handshake header has arrived.
    expected_len: Option<usize>,
}

impl HelloInspector {
    pub(super) fn inspect(&mut self, bytes: &[u8]) -> Hello {
        if bytes.is_empty() {
            return Hello::Partial;
        }
        while self.record_offset < bytes.len() {
            let rest = &bytes[self.record_offset..];
            if rest[0] != HANDSHAKE_RECORD {
                return Hello::Refused("the tunnel does not start with TLS");
            }
            if rest.len() < 5 {
                break;
            }
            let record_len = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            if record_len == 0 {
                return Hello::Refused("empty TLS record");
            }
            let Some(end) = self.record_offset.checked_add(5 + record_len) else {
                return Hello::Refused("ClientHello is too large");
            };
            if bytes.len() < end {
                break;
            }
            self.message.extend_from_slice(&rest[5..5 + record_len]);
            self.record_offset = end;

            if self.expected_len.is_none() && self.message.len() >= 4 {
                if self.message[0] != CLIENT_HELLO {
                    return Hello::Refused("the first TLS message is not a ClientHello");
                }
                let len = usize::from(self.message[1]) << 16
                    | usize::from(self.message[2]) << 8
                    | usize::from(self.message[3]);
                if len > MAX_HELLO_BYTES {
                    return Hello::Refused("ClientHello is too large");
                }
                self.expected_len = Some(len);
            }
            if let Some(len) = self.expected_len {
                if self.message.len() >= 4 + len {
                    return match server_name(&self.message[4..4 + len]) {
                        Some(Ok(name)) => Hello::ServerName(name),
                        Some(Err(reason)) => Hello::Refused(reason),
                        None => Hello::Refused("malformed ClientHello"),
                    };
                }
            }
            if self.message.len() > MAX_HELLO_BYTES {
                return Hello::Refused("ClientHello is too large");
            }
        }
        if bytes.len() >= MAX_HELLO_BYTES {
            return Hello::Refused("ClientHello is too large");
        }
        Hello::Partial
    }
}

#[cfg(test)]
pub(super) fn inspect(bytes: &[u8]) -> Hello {
    HelloInspector::default().inspect(bytes)
}

/// Reads the server name out of a ClientHello body. `None` means the body is malformed.
fn server_name(body: &[u8]) -> Option<Result<String, &'static str>> {
    let mut hello = Reader(body);
    hello.take(2 + 32)?; // version and random
    hello.block8()?; // session id
    hello.block16()?; // cipher suites
    hello.block8()?; // compression methods
    let mut extensions = Reader(hello.block16()?);
    let mut name = None;
    while !extensions.0.is_empty() {
        let kind = extensions.u16()?;
        let data = extensions.block16()?;
        match kind {
            // The real server name is hidden, so the allowlist cannot be checked.
            ENCRYPTED_HELLO_EXTENSION => {
                return Some(Err("encrypted ClientHello is not allowed"));
            }
            SERVER_NAME_EXTENSION if name.is_some() => return None,
            SERVER_NAME_EXTENSION => name = Some(single_host(data)?),
            _ => {}
        }
    }
    Some(name.ok_or("ClientHello has no server name"))
}

fn single_host(data: &[u8]) -> Option<String> {
    let mut outer = Reader(data);
    let mut names = Reader(outer.block16()?);
    let host = (names.take(1)? == [0]).then(|| names.block16())??;
    if !names.0.is_empty() || !outer.0.is_empty() {
        return None;
    }
    String::from_utf8(host.to_vec()).ok()
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(len)?;
        self.0 = tail;
        Some(head)
    }

    fn u16(&mut self) -> Option<u16> {
        let raw = self.take(2)?;
        Some(u16::from_be_bytes([raw[0], raw[1]]))
    }

    fn block8(&mut self) -> Option<&'a [u8]> {
        let len = self.take(1)?[0];
        self.take(usize::from(len))
    }

    fn block16(&mut self) -> Option<&'a [u8]> {
        let len = self.u16()?;
        self.take(usize::from(len))
    }
}

/// Builds a ClientHello for tests, split into records of at most `record_len` bytes.
#[cfg(test)]
pub(super) fn sample_hello(host: Option<&str>, encrypted: bool, record_len: usize) -> Vec<u8> {
    fn block16(data: &[u8]) -> Vec<u8> {
        let len = u16::try_from(data.len()).expect("short test block");
        [&len.to_be_bytes()[..], data].concat()
    }
    let mut extensions = Vec::new();
    if let Some(host) = host {
        let entry = [&[0u8][..], &block16(host.as_bytes())].concat();
        extensions.extend([0, 0]);
        extensions.extend(block16(&block16(&entry)));
    }
    if encrypted {
        extensions.extend(ENCRYPTED_HELLO_EXTENSION.to_be_bytes());
        extensions.extend(block16(&[0; 8]));
    }
    let mut body = vec![3, 3];
    body.extend([7u8; 32]);
    body.push(0);
    body.extend(block16(&[0x13, 0x01]));
    body.extend([1, 0]);
    body.extend(block16(&extensions));
    let len = u32::try_from(body.len())
        .expect("short test hello")
        .to_be_bytes();
    let message = [&[CLIENT_HELLO][..], &len[1..], &body].concat();
    message
        .chunks(record_len)
        .flat_map(|part| [&[HANDSHAKE_RECORD, 3, 1][..], &block16(part)].concat())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "api.openai.com";

    #[test]
    fn reads_the_server_name_from_one_or_many_records() {
        for record_len in [1, 17, 4096] {
            let hello = sample_hello(Some(HOST), false, record_len);
            assert_eq!(inspect(&hello), Hello::ServerName(HOST.to_string()));
        }
    }

    #[test]
    fn every_prefix_is_partial_and_never_panics() {
        let hello = sample_hello(Some(HOST), false, 50);
        for end in 0..hello.len() {
            assert_eq!(inspect(&hello[..end]), Hello::Partial, "prefix {end}");
        }
    }

    #[test]
    fn refuses_hidden_or_missing_names() {
        let hidden = inspect(&sample_hello(Some(HOST), true, 4096));
        assert_eq!(
            hidden,
            Hello::Refused("encrypted ClientHello is not allowed")
        );
        let missing = inspect(&sample_hello(None, false, 4096));
        assert_eq!(missing, Hello::Refused("ClientHello has no server name"));
    }

    #[test]
    fn refuses_plain_http_and_truncated_fields() {
        let http = inspect(b"GET / HTTP/1.1\r\n");
        assert_eq!(http, Hello::Refused("the tunnel does not start with TLS"));
        let mut hello = sample_hello(Some(HOST), false, 4096);
        // The extension block now claims more bytes than the message holds.
        let extensions_len_at = 5 + 4 + 2 + 32 + 1 + 4 + 2;
        hello[extensions_len_at] = 0xff;
        assert_eq!(inspect(&hello), Hello::Refused("malformed ClientHello"));
    }

    #[test]
    fn incremental_inspector_handles_one_byte_trickle_without_reparsing() {
        let hello = sample_hello(Some(HOST), false, 64);
        let mut inspector = HelloInspector::default();
        for end in 1..hello.len() {
            assert_eq!(
                inspector.inspect(&hello[..end]),
                Hello::Partial,
                "prefix {end}"
            );
        }
        assert_eq!(
            inspector.inspect(&hello),
            Hello::ServerName(HOST.to_string())
        );

        let mut http = HelloInspector::default();
        assert_eq!(
            http.inspect(b"G"),
            Hello::Refused("the tunnel does not start with TLS")
        );

        let mut empty = HelloInspector::default();
        assert_eq!(
            empty.inspect(&[HANDSHAKE_RECORD, 3, 1, 0, 0]),
            Hello::Refused("empty TLS record")
        );

        let mut with_early_data = sample_hello(Some(HOST), false, 4096);
        with_early_data.extend_from_slice(b"early data");
        let mut early = HelloInspector::default();
        assert_eq!(
            early.inspect(&with_early_data),
            Hello::ServerName(HOST.to_string())
        );

        // Large ClientHello fed one byte at a time stays linear and completes quickly.
        let mut big_hello = Vec::with_capacity(MAX_HELLO_BYTES);
        let chunk = [0xaa; 1024];
        while big_hello.len() + 5 + chunk.len() < MAX_HELLO_BYTES {
            big_hello.extend_from_slice(&[HANDSHAKE_RECORD, 3, 1, 4, 0]);
            big_hello.extend_from_slice(&chunk);
        }
        let start = std::time::Instant::now();
        let mut big_inspector = HelloInspector::default();
        for end in 1..=big_hello.len() {
            let result = big_inspector.inspect(&big_hello[..end]);
            if matches!(result, Hello::Refused(_)) {
                break;
            }
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn incremental_inspector_parses_thousands_of_one_byte_records_linearly() {
        fn block16(data: &[u8]) -> Vec<u8> {
            let len = u16::try_from(data.len()).expect("short test block");
            [&len.to_be_bytes()[..], data].concat()
        }
        let mut extensions = Vec::new();
        let entry = [&[0u8][..], &block16(HOST.as_bytes())].concat();
        extensions.extend([0, 0]);
        extensions.extend(block16(&block16(&entry)));
        // Add a padding extension so the ClientHello spans more than 4,000 1-byte TLS records.
        extensions.extend([0x00, 0x15]);
        extensions.extend(block16(&vec![0u8; 4096]));

        let mut body = vec![3, 3];
        body.extend([7u8; 32]);
        body.push(0);
        body.extend(block16(&[0x13, 0x01]));
        body.extend([1, 0]);
        body.extend(block16(&extensions));
        let len = u32::try_from(body.len())
            .expect("short test hello")
            .to_be_bytes();
        let message = [&[CLIENT_HELLO][..], &len[1..], &body].concat();
        assert!(message.len() > 4000);

        let wire: Vec<u8> = message
            .chunks(1)
            .flat_map(|part| [&[HANDSHAKE_RECORD, 3, 1][..], &block16(part)].concat())
            .collect();

        let start = std::time::Instant::now();
        let mut inspector = HelloInspector::default();
        let mut got = Hello::Partial;
        for end in 1..=wire.len() {
            let result = inspector.inspect(&wire[..end]);
            if result != Hello::Partial {
                assert_eq!(end, wire.len(), "should only finish on the last byte");
                got = result;
                break;
            }
        }
        assert_eq!(got, Hello::ServerName(HOST.to_string()));
        assert!(
            start.elapsed() < std::time::Duration::from_secs(1),
            "took {:?}",
            start.elapsed()
        );
    }
}
