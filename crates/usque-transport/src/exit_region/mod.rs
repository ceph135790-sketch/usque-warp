//! Exit-region admission for one H3 CONNECT-IP carrier. A is a private
//! underlay for a helper. Only B is ever returned to the application's stack.
pub(crate) mod check;
pub(crate) mod direct;
pub(crate) mod handoff;
mod preset;
mod probe;
mod race;
mod relay;
mod smart;
pub(crate) use race::terminal as terminal_failure;
pub(crate) use smart::Endpoints;
#[cfg(test)]
mod tests;
use relay::Helper;
pub(crate) use relay::Relay;

use crate::endpoint_race::RaceConnection;
use crate::geo_direct::GeoDirectPolicy;
use crate::tunnel::MasqueTunnel;
use crate::{
    ConnectionTelemetry, InternalNetwork, MasqueRuntime, MasqueTlsIdentity, SocketProtector,
    TransportError,
};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use usque_core::exit_region::{ExitRegionSettings, MAX_NODES, ROUND_LIMIT};
use usque_core::vpngate::{
    CatalogueHttp, CatalogueStore, DirectoryDownloader, DirectoryError, GateFailure,
    PreparedProfile, ServerSummary, WarpCatalogueSource,
};
use usque_core::{AddressFamily, DataPlaneMode, Profile, TransportPolicy};

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegionError {
    #[error("exit_region_missing_helper")]
    MissingHelper,
    #[error("exit_region_directory_unavailable")]
    DirectoryUnavailable,
    #[error("exit_region_no_verified_nodes")]
    NoNodes,
    #[error("exit_region_helper_unavailable")]
    HelperUnavailable,
    #[error("exit_region_helper_unavailable")]
    HelperRejected,
    #[error("exit_region_wrong_country")]
    WrongCountry,
    #[error("exit_region_timeout")]
    Timeout,
    #[error("exit_region_cleanup")]
    Cleanup,
}

/// A credential-bearing selection never enters telemetry or a persisted
/// profile. During a target dial it is replaced by a UDP-only capability.
pub(crate) struct RegionSelection {
    settings: ExitRegionSettings,
    store: CatalogueStore,
    manual: Option<Box<PreparedProfile>>,
    manual_summary: Option<ServerSummary>,
    #[cfg(feature = "wireguard")]
    accounts: Option<crate::proton_vpn::regions::Accounts>,
    check: check::ExitCheck,
}

pub(crate) enum RegionRoute {
    Selection(Box<RegionSelection>),
    Relay(Arc<relay::Setup>),
}

impl MasqueTlsIdentity {
    /// Bind the already authenticated account to an immutable manual selection
    /// or to the public directory. Complete recovery reuses exactly this intent.
    pub fn bind_exit_region(
        &mut self,
        profile: &Profile,
        cache_dir: &Path,
        manual: Option<(ServerSummary, PreparedProfile)>,
    ) -> Result<(), RegionError> {
        let Some(settings) = profile.active_region() else {
            self.region = None;
            return Ok(());
        };
        settings
            .validate()
            .map_err(|_| RegionError::MissingHelper)?;
        let (manual, manual_summary) = match (manual, &settings.node, &settings.custom) {
            (None, None, None) => (None, None),
            (Some((s, p)), Some(node), None)
                if s.id == node.server_id
                    && s.config_sha256 == node.config_sha256
                    && p.custom.is_none() =>
            {
                (Some(Box::new(p)), Some(s))
            }
            (Some((s, mut p)), None, Some(custom))
                if p.summary.as_ref().is_some_and(|s| {
                    Some(s.id) == custom.profile_id
                        && Some(s.revision) == custom.revision
                        && s.source == custom.source
                }) && p.proton_server_id == custom.proton_server_id
                    && p.custom.is_some() =>
            {
                // Keep retries pinned within this regional session, independently
                // of a previous or future long-lived Proton chain.
                p.proton_selection = Default::default();
                (Some(Box::new(p)), Some(s))
            }
            _ => return Err(RegionError::MissingHelper),
        };
        if let Some(p) = manual.as_deref() {
            crate::vpngate::GateDriver::validate_provider(p)
                .map_err(|_| RegionError::MissingHelper)?;
        }
        if let Some(p) = &manual
            && settings.custom.is_some()
        {
            for endpoint in direct::helper_endpoints(p)? {
                let local = endpoint.host == "localhost";
                if local
                    && (!settings.direct
                        || p.protocol != usque_core::chain_exit::ChainProtocol::Socks5)
                    || endpoint
                        .address()
                        .is_some_and(|a| a.ip().to_canonical().is_loopback())
                {
                    return Err(RegionError::MissingHelper);
                }
            }
        }
        self.region = Some(Arc::new(RegionRoute::Selection(Box::new(
            RegionSelection {
                settings: settings.clone(),
                store: CatalogueStore::new(cache_dir),
                manual,
                manual_summary,
                #[cfg(feature = "wireguard")]
                accounts: None,
                check: Default::default(),
            },
        ))));
        Ok(())
    }

    /// Only the outer Smart intent carries the local account store. Neither
    /// the temporary underlay nor the migrated carrier inherits this grant.
    #[cfg(feature = "wireguard")]
    pub fn bind_smart_proton(
        &mut self,
        root: &Path,
        cipher: Arc<dyn usque_core::chain_exit::store::ProfileCipher>,
    ) {
        if let Some(RegionRoute::Selection(selection)) = self.region.as_mut().and_then(Arc::get_mut)
            && selection.settings.automatic()
        {
            selection.accounts = Some(crate::proton_vpn::regions::Accounts {
                root: root.into(),
                cipher,
            });
        }
    }

    fn on_route(&self, route: Option<RegionRoute>) -> Self {
        let mut identity = self.clone();
        identity.region = route.map(Arc::new);
        identity
    }
}

struct Catalogue(InternalNetwork);
#[async_trait::async_trait]
impl WarpCatalogueSource for Catalogue {
    async fn open(&self, _: &CancellationToken) -> Result<Arc<dyn CatalogueHttp>, DirectoryError> {
        Ok(Arc::new(self.0.clone()))
    }
}

struct Selection<'a> {
    settings: &'a ExitRegionSettings,
    store: &'a CatalogueStore,
    manual: Option<&'a PreparedProfile>,
    manual_summary: Option<&'a ServerSummary>,
    selected_server: Option<ServerSummary>,
    candidates: Option<std::vec::IntoIter<ServerSummary>>,
    /// Nodes that led to another country.
    wrong: std::collections::HashSet<String>,
}

impl Selection<'_> {
    async fn prepare(
        &mut self,
        network: &InternalNetwork,
        cancel: &CancellationToken,
    ) -> Result<PreparedProfile, RegionError> {
        if let Some(profile) = self.manual {
            self.selected_server = self.manual_summary.cloned();
            return Ok(profile.clone());
        }
        let downloader = DirectoryDownloader::new(self.store.clone());
        let primary: Arc<dyn CatalogueHttp> = Arc::new(network.clone());
        let mirror = Catalogue(network.clone());
        if self.candidates.is_none() {
            if !self.settings.automatic() {
                return Err(RegionError::MissingHelper);
            }
            // Smart reaches this only after confirming a prior manual
            // download. All refresh traffic, including mirrors, stays on A.
            downloader
                .refresh(primary.clone(), &mirror, cancel)
                .await
                .map_err(|_| RegionError::DirectoryUnavailable)?;
            let nodes = self
                .store
                .region_candidates(&self.settings.country, &self.wrong)
                .map_err(|_| RegionError::DirectoryUnavailable)?;
            if nodes.is_empty() {
                return Err(RegionError::NoNodes);
            }
            self.candidates = Some(nodes.into_iter());
        }
        // The scheduler consumes this slot even if A could not be opened.
        let node = self
            .candidates
            .as_ref()
            .and_then(|nodes| nodes.as_slice().first())
            .cloned()
            .ok_or(RegionError::NoNodes)?;
        let prepared = downloader
            .prepare_region_node(&node, &self.settings.country, primary, &mirror, cancel)
            .await
            .map_err(|_| RegionError::HelperUnavailable)?;
        self.selected_server = Some(node);
        Ok(prepared)
    }
}

/// Construct once per complete recovery. Deadlines include all work done on A,
/// the helper, B and teardown, including between attempts.
struct Round {
    expires: Instant,
    remaining: usize,
    slice: Duration,
}

impl Round {
    /// `used` slots went to helpers that led to another country.
    fn new(automatic: bool, used: usize) -> Self {
        Self {
            expires: Instant::now() + ROUND_LIMIT,
            remaining: if automatic {
                MAX_NODES.saturating_sub(used)
            } else {
                2
            },
            // H3 startup allows 8 seconds for connection establishment,
            // 30 seconds for Direct-path validation, and 3 seconds of margin.
            // Keep the existing 75/85-second attempt slices so VPN Gate,
            // Proton/WireGuard and Helper setup retain time before H3 starts.
            slice: Duration::from_secs(if automatic { 75 } else { 85 }),
        }
    }

    fn next_deadline(&mut self) -> Result<Option<Instant>, RegionError> {
        let now = Instant::now();
        if now >= self.expires {
            return Err(RegionError::Timeout);
        }
        if self.remaining == 0 {
            return Ok(None);
        }
        self.remaining -= 1;
        Ok(Some(self.expires.min(now + self.slice)))
    }
}

struct Attempt<'a> {
    profile: &'a Profile,
    identity: &'a MasqueTlsIdentity,
    protector: Arc<dyn SocketProtector>,
    telemetry: &'a ConnectionTelemetry,
    generation: Option<u64>,
    cancel: CancellationToken,
    deadline: Instant,
    /// Source kind reported to the local UI after admission.
    source: &'static str,
}

type Connection = (MasqueTunnel, AddressFamily);
type DialResult = Result<Connection, TransportError>;

/// A carrier on the local network, ready for traffic. Its helper has stopped.
pub(crate) struct Admitted {
    connection: Connection,
    source: &'static str,
    /// Identifies the helper to [`check::ExitCheck`].
    helper: Option<String>,
}

#[async_trait::async_trait]
impl crate::endpoint_race::RaceConnection for Admitted {
    async fn shutdown(self) {
        crate::endpoint_race::RaceConnection::shutdown(self.connection).await;
    }
    fn is_alive(&self) -> bool {
        crate::endpoint_race::RaceConnection::is_alive(&self.connection)
    }
}

type Admission = Result<Admitted, TransportError>;

/// Kinds only. Never an address, name, identifier or account.
fn manual_source(settings: &ExitRegionSettings) -> &'static str {
    use usque_core::chain_exit::ChainSource;
    match settings.custom.as_ref().map(|custom| custom.source) {
        None => "vpngate",
        Some(ChainSource::ProtonVpn) => "proton",
        Some(ChainSource::OpenvpnCustom) => "openvpn",
        Some(ChainSource::WireguardCustom) => "wireguard",
        Some(ChainSource::HttpProxy) => "http",
        Some(ChainSource::Socks5Proxy) => "socks5",
        Some(_) => "",
    }
}

/// Break the recursion through the headless A stack. It has no regional
/// settings or route, so only the outer dial can start another runtime.
pub(crate) fn connect<'a>(
    profile: &'a Profile,
    identity: &'a MasqueTlsIdentity,
    protector: Arc<dyn SocketProtector>,
    telemetry: &'a ConnectionTelemetry,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = DialResult> + Send + 'a>> {
    Box::pin(async move {
        let result = connect_round(profile, identity, protector, telemetry).await;
        match result {
            Ok(admitted) => {
                if let Some(check) = identity.region.as_deref().and_then(RegionRoute::check) {
                    check.admitted(admitted.helper);
                }
                telemetry.finish_region_round(Some(admitted.source));
                Ok(admitted.connection)
            }
            Err(error) => {
                telemetry.finish_region_round(None);
                Err(error)
            }
        }
    })
}

async fn connect_round(
    profile: &Profile,
    identity: &MasqueTlsIdentity,
    protector: Arc<dyn SocketProtector>,
    telemetry: &ConnectionTelemetry,
) -> Admission {
    {
        telemetry.set_helper_country(None);
        let Some(RegionRoute::Selection(intent)) = identity.region.as_deref() else {
            return Err(RegionError::MissingHelper.into());
        };
        let RegionSelection {
            settings,
            store,
            manual,
            manual_summary,
            ..
        } = intent.as_ref();
        if profile.active_region() != Some(settings)
            || profile.chain_enabled()
            || profile.transport != TransportPolicy::Http3
            || profile.masque_connections != 1
            || profile.data_plane != DataPlaneMode::ConnectIp
        {
            return Err(RegionError::MissingHelper.into());
        }
        if settings.automatic() {
            return Box::pin(smart::connect(
                profile, identity, protector, telemetry, intent,
            ))
            .await;
        }
        let mut selection = Selection {
            settings,
            store,
            manual: manual.as_deref(),
            manual_summary: manual_summary.as_ref(),
            selected_server: None,
            candidates: None,
            wrong: Default::default(),
        };
        let mut round = Round::new(false, 0);
        let source = manual_source(settings);
        telemetry.begin_region_round(None, 0, round.remaining, round.expires, vec![source]);
        let mut last = RegionError::HelperUnavailable;
        while let Some(deadline) = round.next_deadline()? {
            if telemetry.startup_is_cancelled() {
                return Err(TransportError::TunnelClosed);
            }
            telemetry.region_attempt_started();
            let generation = protector.network_generation();
            let cancel = CancellationToken::new();
            let _cancel_on_drop = cancel.clone().drop_guard();
            let attempt = Attempt {
                profile,
                identity,
                protector: protector.clone(),
                telemetry,
                generation,
                cancel: cancel.clone(),
                deadline,
                source,
            };
            let mut work = Box::pin(attempt.run(&mut selection));
            let result = tokio::select! {
                biased;
                _ = telemetry.startup_cancelled() => None,
                _ = tokio::time::sleep_until(attempt.deadline) => None,
                _ = crate::netstack::wait_for_network_change(&protector, generation) => None,
                result = &mut work => Some(result),
            };
            // A cancellation is a request to stop, not permission to detach the
            // helper, start another node or publish a late successful carrier.
            let result = if let Some(result) = result {
                result
            } else {
                cancel.cancel();
                work.await
            };
            let interrupted = cancel.is_cancelled()
                || protector.network_generation() != generation
                || Instant::now() >= attempt.deadline
                || telemetry.startup_is_cancelled();
            match result {
                Ok(admitted) if !interrupted => return Ok(admitted),
                Ok(Admitted {
                    connection: (tunnel, _),
                    ..
                }) => tunnel.shutdown().await,
                Err(TransportError::ExitRegion(
                    e @ (RegionError::NoNodes
                    | RegionError::DirectoryUnavailable
                    | RegionError::MissingHelper
                    | RegionError::Cleanup),
                )) => return Err(e.into()),
                Err(TransportError::ExitRegion(e)) => last = e,
                Err(TransportError::VpnGate(GateFailure::Proton(failure)))
                    if !failure.retryable() =>
                {
                    return Err(TransportError::VpnGate(GateFailure::Proton(failure)));
                }
                Err(TransportError::VpnGate(GateFailure::Cleanup)) => {
                    return Err(RegionError::Cleanup.into());
                }
                Err(
                    error @ (TransportError::InvalidIdentity
                    | TransportError::InvalidPrivateKey
                    | TransportError::InvalidEndpointPin
                    | TransportError::SocketProtection(_)
                    | TransportError::EndpointPinMismatch),
                ) => return Err(error),
                Err(_) => last = RegionError::HelperUnavailable,
            }
            if telemetry.startup_is_cancelled() {
                return Err(TransportError::TunnelClosed);
            }
            // The next physical path needs its own underlay and selection
            // budget. A superseded attempt says nothing about this helper.
            if generation != protector.network_generation() {
                return Err(TransportError::UnderlyingNetworkChanged);
            }
            if Instant::now() >= attempt.deadline {
                last = RegionError::Timeout;
            }
        }
        Err(last.into())
    }
}

fn helper_log_metadata(
    prepared: &PreparedProfile,
    server: Option<&ServerSummary>,
    target_country: Option<&str>,
) -> crate::socket::RegionHandoffLogMetadata {
    use usque_core::chain_exit::{ChainProtocol, ChainSource};

    let source = prepared
        .summary
        .as_deref()
        .map(|summary| summary.source)
        .unwrap_or_else(|| prepared.protocol.source());
    let helper_name = match prepared.protocol {
        ChainProtocol::Socks5 => "SOCKS5 proxy",
        ChainProtocol::HttpConnect => "HTTP CONNECT proxy",
        _ => match source {
            ChainSource::ProtonVpn => "Proton VPN",
            ChainSource::VpnGate => "VPN Gate OpenVPN",
            ChainSource::WarpWireguard => "WG Relay WARP",
            ChainSource::WireguardCustom => "WireGuard",
            ChainSource::OpenvpnCustom => "OpenVPN",
            ChainSource::HttpProxy => "HTTP CONNECT proxy",
            ChainSource::Socks5Proxy => "SOCKS5 proxy",
        },
    };
    let helper_protocol = match prepared.protocol {
        ChainProtocol::OpenvpnTcp => "openvpn_tcp",
        ChainProtocol::OpenvpnUdp => "openvpn_udp",
        ChainProtocol::Wireguard => "wireguard",
        ChainProtocol::Socks5 => "socks5_tcp_connect",
        ChainProtocol::HttpConnect => "http_connect_tcp",
    };
    let server_name = prepared
        .summary
        .as_deref()
        .map(|summary| summary.endpoint.host.as_str())
        .filter(|name| !name.is_empty())
        .or_else(|| {
            server
                .map(|server| server.hostname.as_str())
                .filter(|name| !name.is_empty())
        });
    let helper_region = server
        .and_then(|server| {
            match (
                server.country_name.as_deref(),
                server.country_code.as_deref(),
            ) {
                (Some(name), Some(code)) => Some(format!("{name} ({code})")),
                (Some(name), None) => Some(name.to_owned()),
                (None, Some(code)) => Some(code.to_owned()),
                (None, None) => None,
            }
        })
        .or_else(|| target_country.map(str::to_owned));
    crate::socket::RegionHandoffLogMetadata {
        helper_name: Some(helper_name.to_owned()),
        helper_protocol: Some(helper_protocol.to_owned()),
        helper_server_name: server_name.map(str::to_owned),
        helper_endpoint: Some(prepared.remote.to_string()),
        helper_region,
        helper_underlay_result: Some("pending".to_owned()),
        helper_tunnel_result: Some("pending".to_owned()),
        ..Default::default()
    }
}

fn update_helper_underlay_result(
    metadata: &crate::socket::SharedRegionHandoffLogMetadata,
    result: &'static str,
) {
    if let Ok(mut current) = metadata.lock() {
        current.helper_underlay_result = Some(result.to_owned());
    }
}

fn record_helper_phase(
    protector: &dyn SocketProtector,
    started_at: Instant,
    timeout: Duration,
    metadata: &crate::socket::SharedRegionHandoffLogMetadata,
    phase: crate::socket::RegionHandoffLogPhase,
) {
    let metadata = metadata
        .lock()
        .map(|metadata| metadata.clone())
        .unwrap_or_default();
    protector.record_region_handoff(crate::socket::RegionHandoffLogRecord {
        phase,
        elapsed_ms: started_at.elapsed().as_millis().min(u64::MAX as u128) as u64,
        timeout_ms: timeout.as_millis().min(u64::MAX as u128) as u64,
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

impl Attempt<'_> {
    fn private_profile(&self) -> Profile {
        let mut private = crate::DataPlaneRuntime::headless_profile(self.profile);
        private.exit_region = None;
        // This private carrier reaches a helper, not the application exit.
        private.warp_ipv4_only = false;
        private.mesh_inbound = false;
        private.private_network = Default::default();
        private.mtu = crate::chain_mss::WARP_MTU;
        private.proxy.dns_mode = usque_core::ProxyDnsMode::Remote;
        private
    }

    async fn run(&self, selection: &mut Selection<'_>) -> Admission {
        let private = self.private_profile();
        let mut underlay = None;
        let network = if selection.settings.direct {
            direct::network(
                self.profile,
                selection.manual.ok_or(RegionError::MissingHelper)?,
                self.protector.clone(),
                self.cancel.clone(),
            )?
        } else {
            let runtime = Box::pin(MasqueRuntime::start_with_geo_policy_and_telemetry(
                &private,
                self.identity.on_route(None),
                self.protector.clone(),
                None,
                Arc::new(GeoDirectPolicy::disabled()),
                self.telemetry.for_region_underlay(self.cancel.clone()),
            ))
            .await?;
            let network = runtime.internal_network();
            underlay = Some(runtime);
            network
        };
        let permission = network.direct_helper.as_ref().map(|a| a.permission.clone());
        let result = self.dial_via_helper(selection, &private, network).await;
        if let Some(mut underlay) = underlay {
            underlay.shutdown().await;
        }
        if permission.is_some_and(|permission| permission.denied()) {
            if let Ok((tunnel, _)) = result {
                tunnel.shutdown().await;
            }
            return Err(TransportError::SocketProtection(
                "region helper authorization denied".into(),
            ));
        }
        Ok(self.admit(result?))
    }

    fn admit(&self, connection: Connection) -> Admitted {
        Admitted {
            connection,
            source: self.source,
            helper: None,
        }
    }

    async fn dial_via_helper(
        &self,
        selection: &mut Selection<'_>,
        private: &Profile,
        network: InternalNetwork,
    ) -> DialResult {
        let mut prepared = Box::pin(selection.prepare(&network, &self.cancel)).await?;
        if self.cancel.is_cancelled() {
            return Err(TransportError::TunnelClosed);
        }
        let helper_started_at = Instant::now();
        let helper_timeout = self.deadline.saturating_duration_since(helper_started_at);
        let target_country = self
            .profile
            .active_region()
            .and_then(|region| region.target_country());
        let metadata = Arc::new(std::sync::Mutex::new(helper_log_metadata(
            &prepared,
            selection.selected_server.as_ref(),
            target_country,
        )));
        record_helper_phase(
            self.protector.as_ref(),
            helper_started_at,
            helper_timeout,
            &metadata,
            crate::socket::RegionHandoffLogPhase::HelperSelected,
        );
        record_helper_phase(
            self.protector.as_ref(),
            helper_started_at,
            helper_timeout,
            &metadata,
            crate::socket::RegionHandoffLogPhase::HelperUnderlayStarted,
        );
        if let Some(usque_core::chain_exit::ValidatedProfile::Proxy(_)) = prepared.custom.as_deref()
        {
            let proxy = match crate::proxy_exit::ProxyDialer::prepare(
                &prepared,
                network,
                None,
                self.cancel.child_token(),
                Arc::new(crate::l4::BufferBudget::new(
                    4 << 20,
                    Arc::default(),
                    Arc::default(),
                )),
                Arc::default(),
            ) {
                Ok(proxy) => proxy,
                Err(_) => {
                    update_helper_underlay_result(&metadata, "failed");
                    record_helper_phase(
                        self.protector.as_ref(),
                        helper_started_at,
                        helper_timeout,
                        &metadata,
                        crate::socket::RegionHandoffLogPhase::HelperUnderlayFailed,
                    );
                    return Err(RegionError::HelperUnavailable.into());
                }
            };
            if let Err(error) = proxy.verify(self.deadline).await {
                update_helper_underlay_result(&metadata, "failed");
                record_helper_phase(
                    self.protector.as_ref(),
                    helper_started_at,
                    helper_timeout,
                    &metadata,
                    crate::socket::RegionHandoffLogPhase::HelperUnderlayFailed,
                );
                return Err(match error {
                    crate::tcp::DialError::Rejected(407) => RegionError::HelperRejected,
                    _ => RegionError::HelperUnavailable,
                }
                .into());
            }
            update_helper_underlay_result(&metadata, "connected");
            record_helper_phase(
                self.protector.as_ref(),
                helper_started_at,
                helper_timeout,
                &metadata,
                crate::socket::RegionHandoffLogPhase::HelperUnderlayConnected,
            );
            return self
                .dial_target(Helper::Proxy(proxy), metadata, helper_started_at)
                .await;
        }
        let gate_start = Box::pin(crate::vpngate::GateDriver::start(
            &mut prepared,
            network,
            crate::NetworkQualityTelemetry::default(),
            crate::vpngate::GatePurpose::Region(&selection.settings.country),
            &self.cancel,
            self.deadline,
        ))
        .await;
        let (mut driver, tunnel, params) = match gate_start {
            Ok(started) => started,
            Err(error) => {
                update_helper_underlay_result(&metadata, "failed");
                record_helper_phase(
                    self.protector.as_ref(),
                    helper_started_at,
                    helper_timeout,
                    &metadata,
                    crate::socket::RegionHandoffLogPhase::HelperUnderlayFailed,
                );
                return Err(error);
            }
        };
        let mut profile = crate::data_plane::final_profile(private, &params);
        profile.mtu = params.mtu.clamp(1280, 1500);
        let runtime = Box::pin(MasqueRuntime::start_over_bound_tunnel(
            &profile,
            tunnel,
            (
                params.ipv4.unwrap_or(std::net::Ipv4Addr::UNSPECIFIED),
                params.ipv6.unwrap_or(std::net::Ipv6Addr::UNSPECIFIED),
            ),
            self.protector.clone(),
            Arc::new(GeoDirectPolicy::disabled()),
            None,
        ))
        .await;
        let result = match runtime {
            Ok(mut runtime) => {
                // Admission is a watch notification. Wait until the driver has
                // enabled packet delivery before opening the target UDP socket.
                let helper_network = runtime.internal_network();
                driver.admit();
                let ready = tokio::select! {
                    biased;
                    _ = self.cancel.cancelled() => Err(TransportError::TunnelClosed),
                    _ = tokio::time::sleep_until(self.deadline) => Err(RegionError::Timeout.into()),
                    readiness = helper_network.wait_until_ready() =>
                        readiness.map_err(|_| TransportError::from(RegionError::HelperUnavailable)),
                };
                let result = match ready {
                    Ok(()) => {
                        update_helper_underlay_result(&metadata, "connected");
                        record_helper_phase(
                            self.protector.as_ref(),
                            helper_started_at,
                            helper_timeout,
                            &metadata,
                            crate::socket::RegionHandoffLogPhase::HelperUnderlayConnected,
                        );
                        self.dial_target(
                            Helper::tunnel(helper_network, &prepared),
                            Arc::clone(&metadata),
                            helper_started_at,
                        )
                        .await
                    }
                    Err(error) => {
                        update_helper_underlay_result(&metadata, "failed");
                        record_helper_phase(
                            self.protector.as_ref(),
                            helper_started_at,
                            helper_timeout,
                            &metadata,
                            crate::socket::RegionHandoffLogPhase::HelperUnderlayFailed,
                        );
                        Err(error)
                    }
                };
                runtime.shutdown().await;
                result
            }
            Err(error) => {
                update_helper_underlay_result(&metadata, "failed");
                record_helper_phase(
                    self.protector.as_ref(),
                    helper_started_at,
                    helper_timeout,
                    &metadata,
                    crate::socket::RegionHandoffLogPhase::HelperUnderlayFailed,
                );
                Err(error)
            }
        };
        if !driver.shutdown().await {
            if let Ok((tunnel, _)) = result {
                tunnel.shutdown().await;
            }
            return Err(RegionError::Cleanup.into());
        }
        result
    }

    async fn dial_target(
        &self,
        helper: Helper,
        metadata: crate::socket::SharedRegionHandoffLogMetadata,
        helper_started_at: Instant,
    ) -> DialResult {
        let manual = self
            .profile
            .active_region()
            .is_some_and(|region| !region.automatic());
        let setup = Arc::new(relay::Setup::new(
            helper,
            manual,
            self.protector.clone(),
            helper_started_at,
            metadata,
        ));
        let identity = self
            .identity
            .on_route(Some(RegionRoute::Relay(setup.clone())));
        let telemetry = self
            .telemetry
            .clone()
            .with_startup_cancellation(self.cancel.clone());
        let mut dial = Box::pin(crate::netstack::connect_single_with_policy(
            self.profile,
            &identity,
            self.protector.clone(),
            &telemetry,
        ));
        let mut observed = None;
        let (tunnel, family) = tokio::select! {
            result = &mut dial => result,
            country = Box::pin(setup.observe(self.deadline, &self.cancel)), if manual => {
                observed = country;
                dial.await
            }
        }?;
        // The peer has acknowledged a full-sized packet from the local socket.
        if let MasqueTunnel::Http3(h3) = &tunnel
            && h3.region_switched()
        {
            self.telemetry.set_helper_country(observed);
            return Ok((tunnel, family));
        }
        tunnel.shutdown().await;
        Err(RegionError::MissingHelper.into())
    }
}
#[cfg(test)]
mod round_tests {
    use super::*;

    #[test]
    fn exit_region_attempt_budget_covers_h3_direct_stability_validation() {
        let automatic = Round::new(true, 0);
        let manual = Round::new(false, 0);
        assert_eq!(automatic.slice, Duration::from_secs(75));
        assert_eq!(manual.slice, Duration::from_secs(85));
        assert!(automatic.slice > Duration::from_secs(41));
        assert!(manual.slice > Duration::from_secs(41));
    }
}
