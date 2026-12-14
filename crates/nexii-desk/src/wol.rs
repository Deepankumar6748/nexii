use anyhow::{Result, anyhow};
use std::net::UdpSocket;

/// Builds a 102-byte Wake-on-LAN magic packet (`6 x 0xFF` followed by `16 x MAC`).
pub fn build_wol_magic_packet(mac_str: &str) -> Result<[u8; 102]> {
    let cleaned: String = mac_str.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if cleaned.len() != 12 {
        return Err(anyhow!(
            "invalid MAC address '{mac_str}' (expected 12 hex digits)"
        ));
    }
    let mut mac = [0u8; 6];
    for (i, slot) in mac.iter_mut().enumerate() {
        *slot = u8::from_str_radix(&cleaned[i * 2..i * 2 + 2], 16)?;
    }
    let mut pkt = [0xFFu8; 102];
    for chunk in pkt[6..].chunks_exact_mut(6) {
        chunk.copy_from_slice(&mac);
    }
    Ok(pkt)
}

pub fn send_wol_packet(mac_str: &str, target_addr: &str) -> Result<()> {
    let pkt = build_wol_magic_packet(mac_str)?;
    let sock = UdpSocket::bind("0.0.0.0:0")?;
    sock.set_broadcast(true)?;
    sock.send_to(&pkt, target_addr)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wol_magic_packet_format_and_loopback_delivery() {
        let pkt = build_wol_magic_packet("AA:BB:CC:DD:EE:FF").unwrap();
        assert_eq!(&pkt[..6], &[0xFF; 6]);
        for chunk in pkt[6..].chunks_exact(6) {
            assert_eq!(chunk, &[0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);
        }

        let rx = UdpSocket::bind("127.0.0.1:0").unwrap();
        let addr = rx.local_addr().unwrap();
        send_wol_packet("aa-bb-cc-dd-ee-ff", &addr.to_string()).unwrap();
        let mut buf = [0u8; 128];
        let (n, _) = rx.recv_from(&mut buf).unwrap();
        assert_eq!(n, 102);
        assert_eq!(&buf[..102], &pkt);
    }
}
