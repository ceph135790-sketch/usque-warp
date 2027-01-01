//! Small, bounded CONNECT-IP data-plane probe used to validate an Exit Region
//! helper-to-direct handoff. The probe is an ordinary DNS query carried inside
//! the existing WARP CONNECT-IP session; it does not create another tunnel.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicU32, Ordering};
use usque_protocol::PeerNetworkState;

const DNS_SERVER_V4: Ipv4Addr = Ipv4Addr::new(1, 1, 1, 1);
const DNS_SERVER_V6: Ipv6Addr = Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111);
const DNS_PORT: u16 = 53;

static NEXT_PROBE_ID: AtomicU32 = AtomicU32::new(1);

/// One DNS request and the tuple needed to identify its response.
/// The WARP address comes from ADDRESS_ASSIGN when advertised, otherwise
/// from the authenticated MasqueTlsIdentity; no synthetic address is used.
#[derive(Debug, Clone)]
pub(crate) struct Probe {
    packet: Vec<u8>,
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    transaction_id: u16,
}

impl Probe {
    pub(crate) fn new(
        state: &PeerNetworkState,
        assigned_ipv4: Ipv4Addr,
        assigned_ipv6: Ipv6Addr,
    ) -> Option<Self> {
        // ADDRESS_ASSIGN is authoritative when the peer has advertised it,
        // including an explicitly empty assignment. Otherwise use the
        // authenticated addresses retained in MasqueTlsIdentity.
        let source = if state.assignments_advertised {
            state
                .assigned_addresses
                .iter()
                .map(|prefix| prefix.address)
                .find(|address| usable_source(*address))?
        } else {
            [IpAddr::V4(assigned_ipv4), IpAddr::V6(assigned_ipv6)]
                .into_iter()
                .find(|address| usable_source(*address))?
        };

        let sequence = NEXT_PROBE_ID.fetch_add(1, Ordering::Relaxed);
        let transaction_id = (sequence as u16).wrapping_add(
            (std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .subsec_nanos()
                >> 8) as u16,
        );
        let source_port = 49_152 + (transaction_id % 16_384);
        let destination = if source.is_ipv4() {
            IpAddr::V4(DNS_SERVER_V4)
        } else {
            IpAddr::V6(DNS_SERVER_V6)
        };
        let dns = dns_query(transaction_id);
        let packet = build_udp_packet(
            source,
            destination,
            source_port,
            DNS_PORT,
            &dns,
            sequence as u16,
        )?;

        Some(Self {
            packet,
            source,
            destination,
            source_port,
            transaction_id,
        })
    }

    pub(crate) fn packet(&self) -> &[u8] {
        &self.packet
    }

    pub(crate) fn family(&self) -> &'static str {
        if self.source.is_ipv4() {
            "ipv4"
        } else {
            "ipv6"
        }
    }

    /// Accept only a DNS response with the matching network tuple and
    /// transaction ID. An unrelated datagram cannot validate the handoff.
    pub(crate) fn matches_response(&self, packet: &[u8]) -> bool {
        let Some((source, destination, source_port, destination_port, payload)) =
            parse_udp_packet(packet)
        else {
            return false;
        };
        if source != self.destination
            || destination != self.source
            || source_port != DNS_PORT
            || destination_port != self.source_port
            || payload.len() < 12
        {
            return false;
        }
        let id = u16::from_be_bytes([payload[0], payload[1]]);
        let flags = u16::from_be_bytes([payload[2], payload[3]]);
        let questions = u16::from_be_bytes([payload[4], payload[5]]);
        id == self.transaction_id && flags & 0x8000 != 0 && questions == 1
    }
}

fn usable_source(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_broadcast()
                && !address.is_link_local()
        }
        IpAddr::V6(address) => {
            !address.is_unspecified()
                && !address.is_loopback()
                && !address.is_multicast()
                && !address.is_unicast_link_local()
        }
    }
}

fn dns_query(transaction_id: u16) -> Vec<u8> {
    let mut dns = Vec::with_capacity(32);
    dns.extend_from_slice(&transaction_id.to_be_bytes());
    dns.extend_from_slice(&0x0100_u16.to_be_bytes()); // recursion desired
    dns.extend_from_slice(&1_u16.to_be_bytes()); // one question
    dns.extend_from_slice(&[0; 6]); // answer, authority and additional counts
    dns.extend_from_slice(&[
        10, b'c', b'l', b'o', b'u', b'd', b'f', b'l', b'a', b'r', b'e', 3, b'c', b'o', b'm', 0,
    ]);
    dns.extend_from_slice(&1_u16.to_be_bytes()); // A
    dns.extend_from_slice(&1_u16.to_be_bytes()); // IN
    dns
}

fn build_udp_packet(
    source: IpAddr,
    destination: IpAddr,
    source_port: u16,
    destination_port: u16,
    payload: &[u8],
    packet_id: u16,
) -> Option<Vec<u8>> {
    let udp_length = 8_usize.checked_add(payload.len())?;
    let udp_length_u16 = u16::try_from(udp_length).ok()?;
    let mut udp = Vec::with_capacity(udp_length);
    udp.extend_from_slice(&source_port.to_be_bytes());
    udp.extend_from_slice(&destination_port.to_be_bytes());
    udp.extend_from_slice(&udp_length_u16.to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(payload);

    match (source, destination) {
        (IpAddr::V4(source), IpAddr::V4(destination)) => {
            let total_length = 20_usize.checked_add(udp.len())?;
            let total_length_u16 = u16::try_from(total_length).ok()?;
            let mut packet = vec![0_u8; 20];
            packet[0] = 0x45;
            packet[2..4].copy_from_slice(&total_length_u16.to_be_bytes());
            packet[4..6].copy_from_slice(&packet_id.to_be_bytes());
            packet[6..8].copy_from_slice(&0x4000_u16.to_be_bytes()); // don't fragment
            packet[8] = 64;
            packet[9] = 17;
            packet[12..16].copy_from_slice(&source.octets());
            packet[16..20].copy_from_slice(&destination.octets());
            let checksum = checksum(&packet);
            packet[10..12].copy_from_slice(&checksum.to_be_bytes());
            packet.extend_from_slice(&udp);
            Some(packet)
        }
        (IpAddr::V6(source), IpAddr::V6(destination)) => {
            let payload_length = u16::try_from(udp.len()).ok()?;
            let mut packet = vec![0_u8; 40];
            packet[0] = 0x60;
            packet[4..6].copy_from_slice(&payload_length.to_be_bytes());
            packet[6] = 17;
            packet[7] = 64;
            packet[8..24].copy_from_slice(&source.octets());
            packet[24..40].copy_from_slice(&destination.octets());
            let udp_checksum = checksum_ipv6_udp(source, destination, &udp);
            udp[6..8].copy_from_slice(&udp_checksum.to_be_bytes());
            packet.extend_from_slice(&udp);
            Some(packet)
        }
        _ => None,
    }
}

fn parse_udp_packet(packet: &[u8]) -> Option<(IpAddr, IpAddr, u16, u16, &[u8])> {
    match packet.first()? >> 4 {
        4 => {
            if packet.len() < 28 || packet[9] != 17 {
                return None;
            }
            let header_length = usize::from(packet[0] & 0x0f).checked_mul(4)?;
            let total_length = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            if header_length < 20
                || total_length > packet.len()
                || total_length < header_length + 8
                || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
            {
                return None;
            }
            let source = IpAddr::V4(Ipv4Addr::new(
                packet[12], packet[13], packet[14], packet[15],
            ));
            let destination = IpAddr::V4(Ipv4Addr::new(
                packet[16], packet[17], packet[18], packet[19],
            ));
            parse_udp_payload(packet, header_length, total_length, source, destination)
        }
        6 => {
            if packet.len() < 48 || packet[6] != 17 {
                return None;
            }
            let payload_length = usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let total_length = 40_usize.checked_add(payload_length)?;
            if total_length > packet.len() || payload_length < 8 {
                return None;
            }
            let source = IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?));
            let destination =
                IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?));
            parse_udp_payload(packet, 40, total_length, source, destination)
        }
        _ => None,
    }
}

fn parse_udp_payload<'a>(
    packet: &'a [u8],
    offset: usize,
    total_length: usize,
    source: IpAddr,
    destination: IpAddr,
) -> Option<(IpAddr, IpAddr, u16, u16, &'a [u8])> {
    let udp_length = usize::from(u16::from_be_bytes([
        *packet.get(offset + 4)?,
        *packet.get(offset + 5)?,
    ]));
    if udp_length < 8 || offset.checked_add(udp_length)? > total_length {
        return None;
    }
    let source_port = u16::from_be_bytes([*packet.get(offset)?, *packet.get(offset + 1)?]);
    let destination_port = u16::from_be_bytes([*packet.get(offset + 2)?, *packet.get(offset + 3)?]);
    Some((
        source,
        destination,
        source_port,
        destination_port,
        &packet[offset + 8..offset + udp_length],
    ))
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let mut chunks = bytes.chunks_exact(2);
    for chunk in &mut chunks {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes([chunk[0], chunk[1]])));
    }
    if let Some(last) = chunks.remainder().first() {
        sum = sum.wrapping_add(u32::from(*last) << 8);
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn checksum_ipv6_udp(source: Ipv6Addr, destination: Ipv6Addr, udp: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(40 + udp.len());
    pseudo.extend_from_slice(&source.octets());
    pseudo.extend_from_slice(&destination.octets());
    pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 17]);
    pseudo.extend_from_slice(udp);
    match checksum(&pseudo) {
        0 => u16::MAX,
        value => value,
    }
}

/// Test-only DNS responder used by the in-process CONNECT-IP peer. It
/// creates a standards-shaped answer for the handoff query without opening
/// an external DNS socket.
#[cfg(test)]
pub(crate) fn test_dns_response(packet: &[u8]) -> Option<Vec<u8>> {
    let (source, destination, source_port, destination_port, query) = parse_udp_packet(packet)?;
    if destination_port != DNS_PORT || query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    let questions = u16::from_be_bytes([query[4], query[5]]);
    if flags & 0x8000 != 0 || questions != 1 {
        return None;
    }
    let mut response = query.to_vec();
    response[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
    response[6..8].copy_from_slice(&1_u16.to_be_bytes());
    response.extend_from_slice(&[
        0xc0, 0x0c, // compression pointer to the question name
        0, 1, // A
        0, 1, // IN
        0, 0, 0, 60, // TTL
        0, 4, // RDLENGTH
        1, 1, 1, 1, // Cloudflare DNS address
    ]);
    build_udp_packet(
        destination,
        source,
        destination_port,
        source_port,
        &response,
        0,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use usque_protocol::IpPrefix;

    fn state(address: IpAddr) -> PeerNetworkState {
        PeerNetworkState {
            assigned_addresses: vec![IpPrefix {
                request_id: 0,
                address,
                prefix_len: if address.is_ipv4() { 32 } else { 128 },
            }],
            assignments_advertised: true,
            ..Default::default()
        }
    }

    fn dns_response(query: &[u8], transaction_id: u16) -> Vec<u8> {
        let mut dns = query.to_vec();
        // Keep the one-question query and set QR + RA + NOERROR.
        dns[2..4].copy_from_slice(&0x8180_u16.to_be_bytes());
        dns[6..8].copy_from_slice(&1_u16.to_be_bytes());
        dns.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 1, 1, 1]);
        debug_assert_eq!(u16::from_be_bytes([dns[0], dns[1]]), transaction_id);
        dns
    }

    #[test]
    fn ipv4_probe_requires_the_matching_dns_reply_and_tuple() {
        let probe = Probe::new(
            &state(IpAddr::V4("172.16.0.2".parse().unwrap())),
            Ipv4Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
        )
        .unwrap();
        let response = dns_response(&dns_query(probe.transaction_id), probe.transaction_id);
        let packet = build_udp_packet(
            probe.destination,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &response,
            0,
        )
        .unwrap();
        assert!(probe.matches_response(&packet));

        let mut wrong_id = packet.clone();
        let dns_offset = 28;
        wrong_id[dns_offset] ^= 0xff;
        assert!(!probe.matches_response(&wrong_id));

        let wrong_tuple = build_udp_packet(
            probe.destination,
            probe.source,
            DNS_PORT,
            probe.source_port.wrapping_add(1),
            &response,
            0,
        )
        .unwrap();
        assert!(!probe.matches_response(&wrong_tuple));
    }

    #[test]
    fn ipv6_probe_has_a_valid_udp_checksum_and_matches_reply() {
        let probe = Probe::new(
            &state(IpAddr::V6("2606:4700:110:8::2".parse().unwrap())),
            Ipv4Addr::LOCALHOST,
            Ipv6Addr::LOCALHOST,
        )
        .unwrap();
        assert_eq!(probe.family(), "ipv6");
        let response = dns_response(&dns_query(probe.transaction_id), probe.transaction_id);
        let packet = build_udp_packet(
            probe.destination,
            probe.source,
            DNS_PORT,
            probe.source_port,
            &response,
            0,
        )
        .unwrap();
        assert!(probe.matches_response(&packet));
        let udp = &probe.packet[40..];
        let mut pseudo = Vec::new();
        pseudo.extend_from_slice(&match probe.source {
            IpAddr::V6(ip) => ip.octets(),
            _ => unreachable!(),
        });
        pseudo.extend_from_slice(&match probe.destination {
            IpAddr::V6(ip) => ip.octets(),
            _ => unreachable!(),
        });
        pseudo.extend_from_slice(&(udp.len() as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(udp);
        assert_eq!(checksum(&pseudo), 0);
    }

    #[test]
    fn missing_or_non_unicast_assignments_do_not_create_a_probe() {
        assert!(
            Probe::new(
                &PeerNetworkState::default(),
                Ipv4Addr::UNSPECIFIED,
                Ipv6Addr::UNSPECIFIED,
            )
            .is_none()
        );
        assert!(
            Probe::new(
                &state(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                Ipv4Addr::LOCALHOST,
                Ipv6Addr::LOCALHOST,
            )
            .is_none()
        );
        assert!(
            Probe::new(
                &state(IpAddr::V6(Ipv6Addr::LOCALHOST)),
                Ipv4Addr::LOCALHOST,
                Ipv6Addr::LOCALHOST,
            )
            .is_none()
        );
    }

    #[test]
    fn identity_addresses_are_used_only_when_no_address_assign_was_advertised() {
        let fallback = Probe::new(
            &PeerNetworkState::default(),
            "172.16.0.2".parse().unwrap(),
            "2606:4700:110:8::2".parse().unwrap(),
        )
        .unwrap();
        assert_eq!(fallback.source, IpAddr::V4("172.16.0.2".parse().unwrap()));

        let explicit_empty = PeerNetworkState {
            assignments_advertised: true,
            ..Default::default()
        };
        assert!(
            Probe::new(
                &explicit_empty,
                "172.16.0.2".parse().unwrap(),
                "2606:4700:110:8::2".parse().unwrap(),
            )
            .is_none()
        );
    }
}
