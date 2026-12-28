//! Zebra network printer discovery over UDP broadcast (port 4201).
//!
//! The wire format was derived from a packet capture of a ZT220 and ZD611d
//! (reply format version 4). Other versions are ignored.

use std::collections::HashSet;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::time::{Duration, Instant};

const DISCOVERY_PORT: u16 = 4201;
const REQUEST: [u8; 13] = [0x2e, 0x2c, 0x3a, 0x01, 0, 0, 0, 0x01, 0xa4, 0xed, 0, 0, 0];
const REPLY_MAGIC: [u8; 3] = [0x3a, 0x2c, 0x2e];
const REPLY_VERSION: u8 = 4;
/// Shortest reply that contains every field read below.
const MIN_REPLY_LEN: usize = 400;

/// A printer that answered the discovery request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiscoveredPrinter {
    pub address: Ipv4Addr,
    pub product_name: String,
    pub serial_number: String,
    pub firmware: String,
    pub print_port: u16,
    pub json_port: u16,
}

/// Parses a single reply packet. Returns `None` for unknown or truncated data.
pub fn parse_reply(data: &[u8]) -> Option<DiscoveredPrinter> {
    if data.len() < MIN_REPLY_LEN || data[..3] != REPLY_MAGIC || data[3] != REPLY_VERSION {
        return None;
    }
    let text = |start: usize, len: usize| {
        let field = &data[start..start + len];
        let end = field.iter().position(|&b| b == 0).unwrap_or(len);
        String::from_utf8_lossy(&field[..end]).trim().to_string()
    };
    let port = |at: usize| u16::from_be_bytes([data[at], data[at + 1]]);

    Some(DiscoveredPrinter {
        address: Ipv4Addr::new(data[332], data[333], data[334], data[335]),
        product_name: text(76, 32),
        firmware: text(108, 16),
        serial_number: text(188, 32),
        print_port: port(344),
        json_port: port(398),
    })
}

/// Broadcasts a discovery request to every target and collects all replies
/// until `timeout` elapses.
///
/// Pass `Ipv4Addr::BROADCAST` for the default interface, or one directed
/// broadcast address per interface on multi-homed hosts.
pub fn discover(targets: &[Ipv4Addr], timeout: Duration) -> io::Result<Vec<DiscoveredPrinter>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_broadcast(true)?;
    for &target in targets {
        socket.send_to(&REQUEST, SocketAddrV4::new(target, DISCOVERY_PORT))?;
    }

    let deadline = Instant::now() + timeout;
    let mut seen = HashSet::new();
    let mut printers = Vec::new();
    let mut buffer = [0u8; 2048];

    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        socket.set_read_timeout(Some(remaining))?;
        match socket.recv_from(&mut buffer) {
            Ok((len, _)) => {
                if let Some(printer) = parse_reply(&buffer[..len]) {
                    if seen.insert(printer.address) {
                        printers.push(printer);
                    }
                }
            }
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            // Windows reports ICMP "port unreachable" as a receive error.
            Err(e) if e.kind() == ErrorKind::ConnectionReset => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(printers)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Synthetic reply with dummy values, laid out like the captured packet.
    fn sample_reply() -> Vec<u8> {
        let mut p = vec![0u8; 428];
        let mut put = |at: usize, v: &[u8]| p[at..at + v.len()].copy_from_slice(v);
        put(0, &[0x3a, 0x2c, 0x2e, 4]);
        put(76, b"ZTC ZT220-203dpi ZPL");
        put(108, b"V72.20.25Z");
        put(188, b"TEST00000001");
        put(332, &[192, 0, 2, 10]);
        put(344, &6101u16.to_be_bytes());
        put(398, &9200u16.to_be_bytes());
        p
    }

    #[test]
    fn parses_reply() {
        let printer = parse_reply(&sample_reply()).unwrap();
        assert_eq!(printer.address, Ipv4Addr::new(192, 0, 2, 10));
        assert_eq!(printer.product_name, "ZTC ZT220-203dpi ZPL");
        assert_eq!(printer.serial_number, "TEST00000001");
        assert_eq!(printer.firmware, "V72.20.25Z");
        assert_eq!((printer.print_port, printer.json_port), (6101, 9200));
    }

    #[test]
    fn rejects_bad_input() {
        let reply = sample_reply();
        assert!(parse_reply(&reply[..399]).is_none());
        assert!(parse_reply(&REQUEST).is_none());
        let mut other = reply.clone();
        other[3] = 3;
        assert!(parse_reply(&other).is_none());
    }
}