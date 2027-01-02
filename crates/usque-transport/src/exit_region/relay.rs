//! Temporary HTTP/2 packet carrier for the initial QUIC path.
/// The original, authorized UDP socket remains bound for the later handoff.
use super::*;
use crate::proxy_exit::ProxyDialer;
use crate::tcp::{DialError, FlowClass, TcpDialer, TcpStream, TcpTarget};
use bytes::Bytes;
use std::io;
use std::net::{IpAddr, SocketAddr};
use tokio::sync::{Mutex, RwLock};
use tokio_util::sync::CancellationToken;

/// WireGuard helper routes must cover the concrete WARP peer before the
/// first TCP carrier connection. This check also covers DNS-derived endpoints.
type AllowsPeer = Box<dyn Fn(std::net::IpAddr) -> bool + Send + Sync>;

pub(crate) enum Helper {
    Tunnel(Box<InternalNetwork>, Option<AllowsPeer>),
    Proxy(Arc<ProxyDialer>),
}

impl Helper {
    pub(super) fn tunnel(network: InternalNetwork, prepared: &PreparedProfile) -> Self {
        let filter = match prepared.custom.as_deref() {
            Some(usque_core::chain_exit::ValidatedProfile::WireGuard(wg)) => {
                let ranges = wg.allowed_ips.clone();
                Some(Box::new(move |ip: std::net::IpAddr| {
                    ranges.iter().any(|net| net.contains(&ip))
                }) as AllowsPeer)
            }
            _ => None,
        };
        Self::Tunnel(Box::new(network), filter)
    }
}

/// Shared by endpoint candidates of one helper. The observation must go
/// through this helper before any accepted path is switched to local UDP.
pub(crate) struct Setup {
    helper: Helper,
    observation: Option<Arc<ManualObservation>>,
    protector: Arc<dyn SocketProtector>,
    started_at: Instant,
    log_metadata: crate::socket::SharedRegionHandoffLogMetadata,
}

#[derive(Default)]
struct ManualObservation {
    accepted: tokio::sync::Notify,
    measured: CancellationToken,
}

impl Setup {
    pub(super) fn new(
        helper: Helper,
        manual: bool,
        protector: Arc<dyn SocketProtector>,
    ) -> Self {
        let started_at = Instant::now();
        let log_metadata = Arc::new(std::sync::Mutex::new(Default::default()));
        Self::new_with_metadata(helper, manual, protector, started_at, log_metadata)
    }

    pub(super) fn new_with_metadata(
        helper: Helper,
        manual: bool,
        protector: Arc<dyn SocketProtector>,
        started_at: Instant,
        log_metadata: crate::socket::SharedRegionHandoffLogMetadata,
    ) -> Self {
        Self {
            helper,
            observation: manual.then(Arc::default),
            protector,
            started_at,
            log_metadata,
        }
    }

    fn update_log_metadata(
        &self,
        update: impl FnOnce(&mut crate::socket::RegionHandoffLogMetadata),
    ) {
        if let Ok(mut metadata) = self.log_metadata.lock() {
            update(&mut metadata);
        }
    }

    fn record_phase(&self, phase: crate::socket::RegionHandoffLogPhase) {
        match phase {
            crate::socket::RegionHandoffLogPhase::HelperConnectStarted => {
                self.update_log_metadata(|metadata| {
                    metadata.helper_tunnel_result = Some("connecting".to_owned());
                });
            }
            crate::socket::RegionHandoffLogPhase::HelperTcpConnected => {
                self.update_log_metadata(|metadata| {
                    metadata.helper_tunnel_result = Some("tcp_connected".to_owned());
                });
            }
            crate::socket::RegionHandoffLogPhase::HelperH2Started => {
                self.update_log_metadata(|metadata| {
                    metadata.helper_tunnel_result = Some("h2_connecting".to_owned());
                });
            }
            crate::socket::RegionHandoffLogPhase::HelperH2Accepted => {
                self.update_log_metadata(|metadata| {
                    metadata.helper_tunnel_result = Some("connected".to_owned());
                });
            }
            crate::socket::RegionHandoffLogPhase::HelperH2Failed
            | crate::socket::RegionHandoffLogPhase::HelperConnectFailed => {
                self.update_log_metadata(|metadata| {
                    metadata.helper_tunnel_result = Some("failed".to_owned());
                });
            }
            _ => {}
        }
        let metadata = self
            .log_metadata
            .lock()
            .map(|metadata| metadata.clone())
            .unwrap_or_default();
        self.protector
            .record_region_handoff(crate::socket::RegionHandoffLogRecord {
                phase,
                elapsed_ms: self.started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
                timeout_ms: 12_000,
                direct_udp_datagrams: 0,
                direct_quic_packets: 0,
                direct_quic_rejected: 0,
                helper_quic_packets: 0,
                probe_packets_queued: 0,
                direct_ack_bytes: 0,
                direct_ack_updates: 0,
                direct_pto_count: 0,
                direct_probe_responses: 0,
                metadata,
            });
    }

    /// Keep the lookup in the dial task, even when several H3 actors
    /// authenticate at once. One measurement releases all accepted paths.
    pub(super) async fn observe(
        &self,
        deadline: Instant,
        cancel: &CancellationToken,
    ) -> Option<String> {
        let check = self.observation.as_ref()?;
        check.accepted.notified().await;
        let budget = deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(Duration::from_secs(8))
            .min(Duration::from_secs(3));
        self.record_phase(crate::socket::RegionHandoffLogPhase::HelperGeoProbeStarted);
        let country = tokio::time::timeout(
            budget,
            Box::pin(probe::helper_country(&self.helper, cancel)),
        )
        .await
        .ok()
        .flatten()
        .unwrap_or_default();
        if !country.is_empty() {
            let country = country.clone();
            self.update_log_metadata(|metadata| metadata.helper_region = Some(country));
        }
        self.record_phase(if country.is_empty() {
            crate::socket::RegionHandoffLogPhase::HelperGeoProbeFailed
        } else {
            crate::socket::RegionHandoffLogPhase::HelperGeoProbeCompleted
        });
        check.measured.cancel();
        Some(country)
    }

    pub(crate) fn permits(&self, peer: SocketAddr) -> bool {
        let Helper::Tunnel(network, allowed) = &self.helper else {
            return true;
        };
        if allowed.as_ref().is_some_and(|check| !check(peer.ip())) {
            return false;
        }
        let crate::netstack::RuntimeHealth::Connected { path, .. } = network.health_snapshot()
        else {
            return false;
        };
        if peer.is_ipv4() {
            path.ipv4_available
        } else {
            path.ipv6_available
        }
    }

    pub(crate) async fn open(
        &self,
        peer: SocketAddr,
        sni: &str,
        identity: &MasqueTlsIdentity,
        cancel: &CancellationToken,
    ) -> Result<Arc<Relay>, TransportError> {
        let deadline = Instant::now() + Duration::from_secs(12);
        self.record_phase(crate::socket::RegionHandoffLogPhase::HelperConnectStarted);
        let work = async {
            let tcp: TcpStream = match &self.helper {
                Helper::Tunnel(network, _) => {
                    if !self.permits(peer) {
                        return Err(RegionError::HelperUnavailable.into());
                    }
                    network
                        .connect_carrier(peer, cancel, deadline)
                        .await
                        .map_err(|_| TransportError::from(RegionError::HelperUnavailable))?
                }
                Helper::Proxy(proxy) => match proxy
                    .connect(
                        TcpTarget::address(peer),
                        deadline,
                        cancel,
                        FlowClass::TunnelCarrier,
                    )
                    .await
                {
                    Ok(stream) => stream,
                    Err(DialError::Rejected(407)) => {
                        return Err(RegionError::HelperRejected.into());
                    }
                    Err(_) => return Err(RegionError::HelperUnavailable.into()),
                },
            };
            self.record_phase(crate::socket::RegionHandoffLogPhase::HelperTcpConnected);
            self.record_phase(crate::socket::RegionHandoffLogPhase::HelperH2Started);
            let tunnel =
                match crate::h2::connect_h2_over_helper(peer, sni, identity, tcp, cancel).await {
                    Ok(tunnel) => {
                        self.record_phase(crate::socket::RegionHandoffLogPhase::HelperH2Accepted);
                        tunnel
                    }
                    Err(error) => {
                        self.record_phase(crate::socket::RegionHandoffLogPhase::HelperH2Failed);
                        return Err(error);
                    }
                };
            let local_ip = if peer.is_ipv4() {
                IpAddr::V4(identity.assigned_ipv4)
            } else {
                IpAddr::V6(identity.assigned_ipv6)
            };
            if local_ip.is_unspecified() {
                let _ = tunnel.shutdown().await;
                return Err(RegionError::HelperUnavailable.into());
            }
            let local = SocketAddr::new(local_ip, crate::port_allocator::next_udp_port());
            tunnel.activate_network_quality();
            let (send, receive, driver, _control) = tunnel.into_parts();
            let carrier = H2Carrier {
                send: Mutex::new(send),
                receive: Mutex::new(receive),
                driver: Some(driver),
                local,
                peer,
            };
            Ok::<_, TransportError>(Arc::new(Relay {
                peer,
                channel: RwLock::new(Some(Channel { carrier })),
                observation: self.observation.clone(),
                direct_started: CancellationToken::new(),
                switched: CancellationToken::new(),
                log_metadata: Arc::clone(&self.log_metadata),
            }))
        };
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(TransportError::TunnelClosed),
            result = tokio::time::timeout_at(deadline, work) => match result {
                Err(_) => Err(RegionError::HelperUnavailable.into()),
                Ok(result) => result,
            },
        };
        if result.is_err() {
            self.record_phase(crate::socket::RegionHandoffLogPhase::HelperConnectFailed);
        }
        result
    }
}

struct Channel {
    carrier: H2Carrier,
}

impl Channel {
    async fn send(&self, payload: &[u8]) -> Result<(), DialError> {
        let packet = encode_udp_ip_packet(self.carrier.local, self.carrier.peer, payload)?;
        self.carrier
            .send
            .lock()
            .await
            .send_packet(&packet)
            .await
            .map_err(|_| DialError::Closed)
    }

    async fn receive(&self) -> Result<Bytes, DialError> {
        loop {
            let packet = self
                .carrier
                .receive
                .lock()
                .await
                .receive_packet()
                .await
                .map_err(|_| DialError::Closed)?;
            if let Some(payload) =
                decode_udp_ip_packet(&packet, self.carrier.local, self.carrier.peer)
            {
                return Ok(payload);
            }
        }
    }

    async fn shutdown(&mut self) {
        if let Some(driver) = self.carrier.driver.take() {
            driver.abort();
            let _ = driver.wait().await;
        }
    }
}

struct H2Carrier {
    send: Mutex<crate::h2::H2SendHalf>,
    receive: Mutex<crate::h2::H2ReceiveHalf>,
    driver: Option<crate::h2::H2Driver>,
    local: SocketAddr,
    peer: SocketAddr,
}

/// Minimal IPv4/IPv6 + UDP packet wrapper for the CONNECT-IP carrier.
fn encode_udp_ip_packet(
    local: SocketAddr,
    peer: SocketAddr,
    payload: &[u8],
) -> Result<Bytes, DialError> {
    if local.is_ipv4() != peer.is_ipv4() || payload.len() > u16::MAX as usize - 48 {
        return Err(DialError::InvalidTarget);
    }
    let udp_len = 8 + payload.len();
    let mut udp = vec![0u8; udp_len];
    udp[0..2].copy_from_slice(&local.port().to_be_bytes());
    udp[2..4].copy_from_slice(&peer.port().to_be_bytes());
    udp[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
    udp[8..].copy_from_slice(payload);

    if local.is_ipv4() {
        let (IpAddr::V4(source), IpAddr::V4(destination)) = (local.ip(), peer.ip()) else {
            return Err(DialError::InvalidTarget);
        };
        let mut pseudo = Vec::with_capacity(12 + udp_len);
        pseudo.extend_from_slice(&source.octets());
        pseudo.extend_from_slice(&destination.octets());
        pseudo.extend_from_slice(&[0, 17]);
        pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
        pseudo.extend_from_slice(&udp);
        let checksum = internet_checksum(&pseudo);
        udp[6..8].copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());

        let total_len = 20 + udp_len;
        let mut packet = vec![0u8; total_len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
        packet[8] = 64;
        packet[9] = 17;
        packet[12..16].copy_from_slice(&source.octets());
        packet[16..20].copy_from_slice(&destination.octets());
        let header_checksum = internet_checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&header_checksum.to_be_bytes());
        packet[20..].copy_from_slice(&udp);
        Ok(Bytes::from(packet))
    } else {
        let (IpAddr::V6(source), IpAddr::V6(destination)) = (local.ip(), peer.ip()) else {
            return Err(DialError::InvalidTarget);
        };
        let mut pseudo = Vec::with_capacity(40 + udp_len);
        pseudo.extend_from_slice(&source.octets());
        pseudo.extend_from_slice(&destination.octets());
        pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 17]);
        pseudo.extend_from_slice(&udp);
        let checksum = internet_checksum(&pseudo);
        udp[6..8].copy_from_slice(&(if checksum == 0 { 0xffff } else { checksum }).to_be_bytes());

        let mut packet = vec![0u8; 40 + udp_len];
        packet[0] = 0x60;
        packet[4..6].copy_from_slice(&(udp_len as u16).to_be_bytes());
        packet[6] = 17;
        packet[7] = 64;
        packet[8..24].copy_from_slice(&source.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        packet[40..].copy_from_slice(&udp);
        Ok(Bytes::from(packet))
    }
}

fn decode_udp_ip_packet(packet: &[u8], local: SocketAddr, peer: SocketAddr) -> Option<Bytes> {
    if local.is_ipv4() != peer.is_ipv4() || packet.is_empty() {
        return None;
    }
    let (ip_offset, udp_len) = match packet[0] >> 4 {
        4 => {
            if !local.is_ipv4() || packet.len() < 28 {
                return None;
            }
            let ihl = usize::from(packet[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([packet[2], packet[3]]));
            let (IpAddr::V4(source), IpAddr::V4(destination)) = (peer.ip(), local.ip()) else {
                return None;
            };
            if ihl != 20
                || total != packet.len()
                || packet[9] != 17
                || u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0
                || packet[12..16] != source.octets()
                || packet[16..20] != destination.octets()
                || internet_checksum(&packet[..20]) != 0
            {
                return None;
            }
            (20, total - 20)
        }
        6 => {
            if local.is_ipv4() || packet.len() < 48 {
                return None;
            }
            let total = 40 + usize::from(u16::from_be_bytes([packet[4], packet[5]]));
            let (IpAddr::V6(source), IpAddr::V6(destination)) = (peer.ip(), local.ip()) else {
                return None;
            };
            if total != packet.len()
                || packet[6] != 17
                || packet[8..24] != source.octets()
                || packet[24..40] != destination.octets()
            {
                return None;
            }
            (40, total - 40)
        }
        _ => return None,
    };
    if udp_len < 8 {
        return None;
    }
    let udp = &packet[ip_offset..ip_offset + udp_len];
    let length = usize::from(u16::from_be_bytes([udp[4], udp[5]]));
    if length != udp_len
        || u16::from_be_bytes([udp[0], udp[1]]) != peer.port()
        || u16::from_be_bytes([udp[2], udp[3]]) != local.port()
    {
        return None;
    }
    let checksum = u16::from_be_bytes([udp[6], udp[7]]);
    if local.is_ipv6() && checksum == 0 {
        return None;
    }
    if checksum != 0 {
        let mut pseudo = Vec::with_capacity(if local.is_ipv4() { 12 } else { 40 } + udp_len);
        match (peer.ip(), local.ip()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&[0, 17]);
                pseudo.extend_from_slice(&(udp_len as u16).to_be_bytes());
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                pseudo.extend_from_slice(&source.octets());
                pseudo.extend_from_slice(&destination.octets());
                pseudo.extend_from_slice(&(udp_len as u32).to_be_bytes());
                pseudo.extend_from_slice(&[0, 0, 0, 17]);
            }
            _ => return None,
        }
        pseudo.extend_from_slice(udp);
        if internet_checksum(&pseudo) != 0 {
            return None;
        }
    }
    Some(Bytes::copy_from_slice(&udp[8..]))
}

fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = data.chunks_exact(2);
    for chunk in &mut chunks {
        sum += u32::from(u16::from_be_bytes([chunk[0], chunk[1]]));
    }
    if let Some(byte) = chunks.remainder().first() {
        sum += u32::from(*byte) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

pub(crate) struct Relay {
    pub(crate) peer: SocketAddr,
    channel: RwLock<Option<Channel>>,
    observation: Option<Arc<ManualObservation>>,
    log_metadata: crate::socket::SharedRegionHandoffLogMetadata,
    /// Cancelled when main-session QUIC packets begin using the real socket.
    /// The helper receive path deliberately remains alive until validation.
    direct_started: CancellationToken,
    switched: CancellationToken,
}

impl Relay {
    pub(crate) fn log_metadata_handle(&self) -> crate::socket::SharedRegionHandoffLogMetadata {
        Arc::clone(&self.log_metadata)
    }

    pub(crate) fn switched(&self) -> bool {
        self.switched.is_cancelled()
    }

    pub(crate) fn direct_started(&self) -> bool {
        self.direct_started.is_cancelled()
    }

    pub(crate) async fn wait_for_direct_start(&self) {
        self.direct_started.cancelled().await;
    }

    /// Start transmitting the existing QUIC connection through the already
    /// protected physical UDP socket. The H2 carrier remains active for ingress
    /// until Direct path validation has completed.
    pub(crate) fn begin_direct(&self) {
        if !self.direct_started.is_cancelled() && !self.switched.is_cancelled() {
            tracing::info!(
                peer_family = if self.peer.is_ipv4() { "ipv4" } else { "ipv6" },
                peer_port = self.peer.port(),
                "Exit Region handoff: switching main QUIC sends to the direct UDP socket; H2 helper carrier remains active"
            );
            self.direct_started.cancel();
        }
    }

    pub(crate) async fn switch_to_local(
        &self,
        cancel: &CancellationToken,
    ) -> Result<(), TransportError> {
        if let Some(check) = &self.observation {
            check.accepted.notify_one();
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(TransportError::TunnelClosed),
                _ = check.measured.cancelled() => {}
            }
        }
        self.begin_direct();
        self.switched.cancel();
        let mut guard = self.channel.write().await;
        if let Some(mut old) = guard.take() {
            old.shutdown().await;
        }
        tracing::info!(
            peer_family = if self.peer.is_ipv4() { "ipv4" } else { "ipv6" },
            "Exit Region handoff: temporary HTTP/2 helper carrier closed after direct data-plane validation"
        );
        Ok(())
    }

    pub(crate) async fn send(
        &self,
        peer: SocketAddr,
        payload: &[u8],
        cancel: &CancellationToken,
    ) -> io::Result<bool> {
        if peer != self.peer {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.direct_started.is_cancelled() || self.switched.is_cancelled() {
            return Ok(false);
        }
        let channel = self.channel.read().await;
        let Some(channel) = channel.as_ref() else {
            return Ok(false);
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            _ = self.direct_started.cancelled() => Ok(false),
            result = channel.send(payload) =>
                result.map(|_| true).map_err(|_| io::ErrorKind::BrokenPipe.into()),
        }
    }

    pub(crate) async fn receive(&self, cancel: &CancellationToken) -> io::Result<Option<Bytes>> {
        if self.switched.is_cancelled() {
            return Ok(None);
        }
        let channel = self.channel.read().await;
        let Some(channel) = channel.as_ref() else {
            return Ok(None);
        };
        tokio::select! {
            biased;
            _ = cancel.cancelled() => Err(io::ErrorKind::Interrupted.into()),
            _ = self.switched.cancelled() => Ok(None),
            result = channel.receive() =>
                result.map(Some).map_err(|_| io::ErrorKind::BrokenPipe.into()),
        }
    }
}

#[cfg(test)]
mod h2_packet_tests {
    use super::*;

    #[test]
    fn ipv4_udp_packet_roundtrips_with_checksums() {
        let local = SocketAddr::from(([10, 64, 0, 2], 51000));
        let peer = SocketAddr::from(([162, 159, 192, 1], 443));
        let payload = b"quic packet v4";
        let packet = encode_udp_ip_packet(peer, local, payload).unwrap();
        assert_eq!(
            decode_udp_ip_packet(&packet, local, peer).unwrap(),
            &payload[..]
        );
        let mut corrupt = packet.to_vec();
        *corrupt.last_mut().unwrap() ^= 1;
        assert!(decode_udp_ip_packet(&corrupt, local, peer).is_none());
    }

    #[test]
    fn ipv6_udp_packet_roundtrips_with_mandatory_checksum() {
        let local = SocketAddr::new("2606:4700:110:8::1".parse::<IpAddr>().unwrap(), 51001);
        let peer = SocketAddr::new("2606:4700:4700::1111".parse::<IpAddr>().unwrap(), 443);
        let payload = b"quic packet v6";
        let packet = encode_udp_ip_packet(peer, local, payload).unwrap();
        assert_ne!(packet[46..48], [0, 0]);
        assert_eq!(
            decode_udp_ip_packet(&packet, local, peer).unwrap(),
            &payload[..]
        );
    }

    #[test]
    fn wrong_udp_tuple_is_never_delivered_to_quiche() {
        let local = SocketAddr::from(([10, 64, 0, 2], 51000));
        let peer = SocketAddr::from(([162, 159, 192, 1], 443));
        let other = SocketAddr::from(([162, 159, 192, 2], 443));
        let packet = encode_udp_ip_packet(local, peer, b"quic").unwrap();
        assert!(decode_udp_ip_packet(&packet, local, other).is_none());
    }
}
