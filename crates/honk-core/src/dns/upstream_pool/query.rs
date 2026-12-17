use anyhow::Context;
use std::net::SocketAddr;
use std::sync::Arc;

use honk_config::types::DnsProtocol;
use tracing::debug;

use super::UpstreamPool;
use super::addr_cache::{ResolvedAddrs, ResolvedCandidates};
use super::admission::AdmissionPermit;
use super::entries::{UdpFamily, UpstreamEntry};
use super::routing::DnsDialRoute;
use crate::dns::ecs::EcsQuery;
use crate::dns::forwarder::DnsUpstreamPool;
use crate::dns::transport::{IdlePressureRelease, RouteFailures, UdpPool, UdpPoolCapacity};

struct UdpRetirementDrain<'a>(&'a UpstreamPool);

impl Drop for UdpRetirementDrain<'_> {
    fn drop(&mut self) {
        self.0.drain_retired_transports(false);
        self.0.socket_budget.reclaim_idle_if_waiting();
    }
}

fn udp_attempt_addresses(
    addresses: &[SocketAddr],
    current: Option<SocketAddr>,
) -> Option<[SocketAddr; 2]> {
    let first = current
        .filter(|address| addresses.contains(address))
        .or_else(|| addresses.first().copied())?;
    let retry = addresses
        .iter()
        .copied()
        .find(|address| address.is_ipv4() != first.is_ipv4())
        .or_else(|| addresses.iter().copied().find(|address| *address != first))
        .unwrap_or(first);
    Some([first, retry])
}

fn retryable_error(error: anyhow::Error) -> anyhow::Result<anyhow::Error> {
    if honk_outbound::proxy::is_packet_rejection(&error) {
        Err(error)
    } else {
        Ok(error)
    }
}

fn admit_score_attempt(
    feedback: Option<&honk_outbound::group::ScoreAttempt>,
    original: &mut Option<honk_outbound::group::ScoreContinuation>,
) -> anyhow::Result<Option<honk_outbound::group::ScoreBusinessGuard>> {
    feedback
        .map(|feedback| {
            let business = feedback.begin()?;
            original.get_or_insert_with(|| business.continuation());
            Ok(business)
        })
        .transpose()
}

impl UpstreamPool {
    pub(super) async fn udp_pool(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
    ) -> anyhow::Result<Arc<UdpPool>> {
        self.select_udp_pool(entry, address, &[], false).await
    }

    pub(super) async fn select_udp_pool(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        attempted: &[Option<Arc<UdpPool>>],
        expand: bool,
    ) -> anyhow::Result<Arc<UdpPool>> {
        let family = usize::from(address.is_ipv6());
        let choose = || {
            let state = entry.udp.lock();
            let Some(pools) = state.pools[family]
                .as_ref()
                .filter(|pools| pools.address == address)
            else {
                return (None, Some(0));
            };
            let best = pools
                .shards
                .iter()
                .flatten()
                .filter(|pool| !pool.is_stopped())
                .filter(|pool| {
                    !attempted
                        .iter()
                        .flatten()
                        .any(|previous| Arc::ptr_eq(previous, pool))
                })
                .map(|pool| (pool, pool.pending_count()))
                .min_by_key(|(_, pending)| *pending);
            let vacant = pools
                .shards
                .iter()
                .position(|pool| pool.as_ref().is_none_or(|pool| pool.is_stopped()));
            let primary_missing = pools.shards[0]
                .as_ref()
                .is_none_or(|pool| pool.is_stopped());
            let grow = primary_missing
                || expand
                || best
                    .as_ref()
                    .is_none_or(|(_, pending)| *pending > super::UDP_SHARD_EXPANSION_PENDING);
            (
                best.map(|(pool, _)| Arc::clone(pool)),
                vacant.filter(|_| grow),
            )
        };
        let (pool, reused) = async {
            let (cached, slot) = choose();
            if slot.is_none() {
                return cached
                    .map(|pool| (pool, true))
                    .ok_or_else(|| anyhow::Error::new(UdpPoolCapacity::SHARDS));
            }
            let deadline = tokio::time::Instant::now() + self.dns_dial_timeout;
            let _creation = tokio::time::timeout_at(deadline, entry.udp_creation[family].lock())
                .await
                .map_err(|_| {
                    anyhow::Error::new(honk_outbound::proxy::PacketRejection::Capacity)
                        .context("UDP DNS shard creation timed out")
                })?;
            let (cached, slot) = choose();
            let Some(slot) = slot else {
                return cached
                    .map(|pool| (pool, true))
                    .ok_or_else(|| anyhow::Error::new(UdpPoolCapacity::SHARDS));
            };
            let (retired_family, retired_shard) = {
                let mut state = entry.udp.lock();
                let retired_family = if state.pools[family]
                    .as_ref()
                    .is_some_and(|pools| pools.address != address)
                {
                    state.current = state
                        .current
                        .filter(|current| current.is_ipv6() != address.is_ipv6());
                    state.pools[family].take()
                } else {
                    None
                };
                let pools = state.pools[family].get_or_insert_with(|| UdpFamily {
                    address,
                    shards: std::array::from_fn(|_| None),
                });
                (retired_family, pools.shards[slot].take())
            };
            let mut replaced = retired_family
                .into_iter()
                .flat_map(|family| family.shards.into_iter().flatten())
                .collect::<Vec<_>>();
            replaced.extend(retired_shard);
            self.retire_udp_pools(replaced);
            let extra = if slot == 0 {
                None
            } else {
                let Some(extra) = self.socket_budget.try_extra_udp() else {
                    return cached
                        .map(|pool| (pool, true))
                        .ok_or_else(|| anyhow::Error::new(UdpPoolCapacity::SHARDS));
                };
                Some(extra)
            };
            let permit = if slot == 0 {
                match self.socket_budget.acquire_until(deadline).await {
                    Ok(permit) => permit,
                    Err(error) => return cached.map(|pool| (pool, true)).ok_or(error),
                }
            } else {
                let Some(permit) = self.socket_budget.try_acquire() else {
                    return cached
                        .map(|pool| (pool, true))
                        .ok_or_else(|| anyhow::Error::new(UdpPoolCapacity::SHARDS));
                };
                permit
            };
            let candidate = UdpPool::new_budgeted(
                address,
                self.dns_query_timeout,
                deadline.saturating_duration_since(tokio::time::Instant::now()),
                permit,
                extra,
                &self.socket_budget,
                Arc::clone(&self.active_transport_tasks),
            )
            .await;
            let candidate = match candidate {
                Ok(candidate) => candidate,
                Err(error) => return cached.map(|pool| (pool, true)).ok_or(error),
            };
            entry.udp.lock().pools[family]
                .as_mut()
                .expect("UDP family remains reserved during creation")
                .shards[slot] = Some(Arc::clone(&candidate));
            Ok((candidate, false))
        }
        .await?;
        if reused && let Some(observer) = honk_outbound::runtime::flow_observation::current() {
            observer.publish(
                honk_outbound::runtime::flow_observation::FlowEvent::TransportAttached {
                    server_addr: Some(address),
                    resolution_location:
                        honk_outbound::runtime::flow_observation::ResolutionLocation::Local,
                },
            );
        }
        Ok(pool)
    }

    async fn exchange_udp_shards(
        &self,
        entry: &UpstreamEntry,
        address: SocketAddr,
        query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        // Drop all exchange/attempt pool references before checking retired owners.
        let _retirement = UdpRetirementDrain(self);
        let mut attempted: [Option<Arc<UdpPool>>; super::MAX_UDP_SHARDS] =
            std::array::from_fn(|_| None);
        let mut last_capacity = None;
        for attempt in 0..super::MAX_UDP_SHARDS {
            let selected = if attempt == 0 {
                self.udp_pool(entry, address).await
            } else {
                self.select_udp_pool(entry, address, &attempted[..attempt], true)
                    .await
            };
            let pool = match selected {
                Ok(pool) => pool,
                Err(error) if error.is::<UdpPoolCapacity>() => {
                    return Err(last_capacity.unwrap_or(error));
                }
                Err(error) => return Err(error),
            };
            match pool.exchange(query, None).await {
                Ok(response) => return Ok(response),
                Err(error) if error.is::<UdpPoolCapacity>() => {
                    attempted[attempt] = Some(pool);
                    last_capacity = Some(error);
                }
                Err(error) => return Err(error),
            }
        }
        Err(last_capacity.expect("every UDP shard rejected registration"))
    }

    fn ensure_open(&self) -> anyhow::Result<()> {
        if self.admission.is_open() {
            Ok(())
        } else {
            Err(super::pool_closed_error().into())
        }
    }

    fn admit_pool(&self) -> anyhow::Result<AdmissionPermit<'_>> {
        self.admission
            .admit()
            .ok_or_else(|| super::pool_closed_error().into())
    }

    async fn admit_query(&self) -> anyhow::Result<AdmissionPermit<'_>> {
        let admission = self.admit_pool()?;
        #[cfg(test)]
        self.pause_after_admission_for_test().await;
        Ok(admission)
    }

    fn prepare_generated_ecs(&self, raw_query: &[u8]) -> Option<EcsQuery> {
        let subnet = self.client_subnet?;
        match EcsQuery::prepare(raw_query, subnet) {
            Ok(injected) => injected,
            Err(error) => {
                debug!(%error, "DNS query is not eligible for configured ECS injection");
                None
            }
        }
    }

    async fn exchange_direct_udp<'a>(
        &'a self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: &[u8],
        admission: AdmissionPermit<'a>,
        affinity_epoch: u64,
    ) -> anyhow::Result<(Vec<u8>, AdmissionPermit<'a>, Option<EcsQuery>)> {
        let exchange = async {
            let address = route.target;
            let injected = self.prepare_generated_ecs(raw_query);
            let effective_query = injected.as_ref().map_or(raw_query, EcsQuery::wire);
            crate::observe::flows::dns::transport("udp", "udp");
            let response = {
                let query = async {
                    self.exchange_udp_shards(entry, address, effective_query)
                        .await
                };
                crate::observe::scope_pin!(query);
                let query =
                    crate::observe::flows::dns::transport_exchange_scope(effective_query, query);
                query.await?
            };
            entry.udp.lock().mark_current(address, affinity_epoch);
            Ok((response, admission, injected))
        };
        crate::observe::scope_pin!(exchange);
        let exchange =
            crate::observe::flows::dns::outbound_scope(route.observation.as_ref(), exchange);
        exchange.await
    }

    /// Fast-paths literal IPs and fresh/cooldown cache hits synchronously without
    /// acquiring an `AdmissionPermit`. Only the boxed cold/expired miss path holds
    /// admission across resolution (never across leaf routing) so `close()` waits
    /// for in-flight bootstrap and its socket credits to drain.
    pub(super) async fn resolve_observed_addrs_until(
        &self,
        entry: &UpstreamEntry,
        deadline: tokio::time::Instant,
    ) -> (
        anyhow::Result<ResolvedCandidates>,
        Option<honk_outbound::runtime::flow_observation::LookupSelection>,
    ) {
        if let Err(error) = self.ensure_open() {
            return (Err(error), None);
        }
        if let Err(error) = entry.check_explicit_block() {
            return (Err(error), None);
        }
        if let Some(static_result) = entry.endpoint.try_resolve_static() {
            return (
                static_result.map(|address| ResolvedCandidates {
                    addresses: ResolvedAddrs::Single(address),
                    cache_generation: None,
                    invalidation_epoch: 0,
                }),
                None,
            );
        }
        if let Some(hit) = entry.try_hit_addr(tokio::time::Instant::now()) {
            return (Ok(hit), None);
        }
        Box::pin(async {
            let _admission = match self.admit_pool() {
                Ok(admission) => admission,
                Err(error) => return (Err(error), None),
            };
            entry
                .resolve_or_wait_addr(
                    deadline,
                    || self.admission.is_open(),
                    |deadline| async move {
                        let resolve = honk_outbound::runtime::flow_observation::observe_resolution(
                            entry
                                .endpoint
                                .resolve_records_budgeted(&self.socket_budget, deadline),
                        );
                        crate::observe::scope_pin!(resolve);
                        crate::observe::flows::dns::scope_purpose("proxy_server", resolve).await
                    },
                )
                .await
        })
        .await
    }

    async fn resolve_observed_addrs(
        &self,
        entry: &UpstreamEntry,
    ) -> (
        anyhow::Result<ResolvedCandidates>,
        Option<honk_outbound::runtime::flow_observation::LookupSelection>,
    ) {
        self.resolve_observed_addrs_until(
            entry,
            tokio::time::Instant::now() + self.dns_dial_timeout,
        )
        .await
    }

    #[cfg(test)]
    pub(super) async fn resolve_upstream_addr(
        &self,
        entry: &UpstreamEntry,
    ) -> anyhow::Result<SocketAddr> {
        self.resolve_observed_addrs(entry)
            .await
            .0?
            .addresses
            .first()
            .copied()
            .ok_or_else(|| anyhow::anyhow!("DNS upstream resolved to no addresses"))
    }

    /// Boxed so a direct UDP query, which takes this path only for a TC
    /// fallback, does not reserve transport dial state in its future.
    async fn exchange_routed(
        &self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: &[u8],
        business: Option<honk_outbound::group::ScoreBusinessGuard>,
        route_failures: &mut RouteFailures,
    ) -> anyhow::Result<Vec<u8>> {
        Box::pin(async move {
            let _release = IdlePressureRelease(&self.socket_budget);
            match self
                .get_transport(entry, route.node.as_ref(), route.target)
                .await
            {
                Ok(transport) => {
                    transport
                        .exchange(
                            raw_query,
                            business,
                            route.route_exchange(entry.protocol, route_failures),
                        )
                        .await
                }
                Err(error) => {
                    if let Some(business) = business {
                        let outcome = honk_outbound::group::ScoreOutcome::from_error(&error);
                        let outcome = route
                            .node
                            .as_ref()
                            .filter(|target| target.uses_route_evidence())
                            .map_or(outcome, |target| {
                                target.score_failure(outcome, error.as_ref())
                            });
                        business.finish(outcome);
                    }
                    Err(error)
                }
            }
        })
        .await
    }

    async fn query_udp_via_proxy(
        &self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: &[u8],
        original: &mut Option<honk_outbound::group::ScoreContinuation>,
        route_failures: &mut RouteFailures,
    ) -> anyhow::Result<Vec<u8>> {
        let exchange = async {
            let node = route
                .node
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("proxied DNS route has no node"))?;
            let _admission = self.admit_query().await?;
            let business = admit_score_attempt(route.feedback.as_ref(), original)?;
            let response = self
                .exchange_routed(entry, route, raw_query, business, route_failures)
                .await?;
            let response = if crate::dns::response::is_truncated(&response) {
                crate::observe::flows::dns::tcp_fallback();
                let tcp_feedback = self.tcp_feedback_for_route(entry, route)?;
                let business = admit_score_attempt(tcp_feedback.as_ref(), original)?;
                debug!(
                    "DNS upstream '{}' proxied UDP answer has TC set — retrying over proxied TCP",
                    entry.name
                );
                self.exchange_routed(entry, route, raw_query, business, route_failures)
                    .await?
            } else {
                response
            };
            debug!(
                "DNS upstream '{}' (udp via proxy {}) returned {} bytes",
                entry.name,
                node.node.name,
                response.len()
            );
            entry.record_preferred(route.target);
            Ok(response)
        };
        crate::observe::scope_pin!(exchange);
        let exchange =
            crate::observe::flows::dns::outbound_scope(route.observation.as_ref(), exchange);
        exchange.await
    }

    async fn finish_direct_udp_query(
        &self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: &[u8],
        exchange: (Vec<u8>, AdmissionPermit<'_>, Option<EcsQuery>),
    ) -> anyhow::Result<Vec<u8>> {
        let (response, _admission, injected) = exchange;
        let effective_query = injected.as_ref().map_or(raw_query, EcsQuery::wire);
        let response = if crate::dns::response::is_truncated(&response) {
            debug!(
                "DNS upstream '{}' UDP answer has TC set — retrying over TCP",
                entry.name
            );
            let exchange = async {
                crate::observe::flows::dns::tcp_fallback();
                self.exchange_routed(
                    entry,
                    route,
                    effective_query,
                    None,
                    &mut RouteFailures::default(),
                )
                .await
            };
            crate::observe::scope_pin!(exchange);
            let exchange =
                crate::observe::flows::dns::outbound_scope(route.observation.as_ref(), exchange);
            exchange.await?
        } else {
            debug!(
                "DNS upstream '{}' (udp) returned {} bytes",
                entry.name,
                response.len()
            );
            response
        };
        let response = match injected {
            Some(injected) => injected
                .restore_response(response)
                .context("invalid ECS response from DNS upstream")?,
            None => response,
        };
        entry.record_preferred(route.target);
        Ok(response)
    }

    async fn exchange_udp_attempt(
        &self,
        entry: &UpstreamEntry,
        route: &DnsDialRoute,
        raw_query: &[u8],
        affinity_epoch: u64,
        original: &mut Option<honk_outbound::group::ScoreContinuation>,
        route_failures: &mut RouteFailures,
    ) -> anyhow::Result<Vec<u8>> {
        if route.node.is_some() {
            self.query_udp_via_proxy(entry, route, raw_query, original, route_failures)
                .await
        } else {
            let admission = self.admit_query().await?;
            let exchange = self
                .exchange_direct_udp(entry, route, raw_query, admission, affinity_epoch)
                .await?;
            self.finish_direct_udp_query(entry, route, raw_query, exchange)
                .await
        }
    }

    async fn query_datagram(
        &self,
        entry: &UpstreamEntry,
        raw_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        self.ensure_open()?;
        let mut original_business = None;
        let mut route_failures = RouteFailures::default();
        let current = { entry.udp.lock().current_address() };
        let failed = if let Some((address, affinity_epoch)) = current {
            let route = self
                .resolve_dial_route_for_address(entry, address, original_business.as_ref())
                .await?;
            match self
                .exchange_udp_attempt(
                    entry,
                    &route,
                    raw_query,
                    affinity_epoch,
                    &mut original_business,
                    &mut route_failures,
                )
                .await
            {
                Ok(response) => return Ok(response),
                Err(error) => Some((address, retryable_error(error)?)),
            }
        } else {
            None
        };

        let (resolved, witness) = self.resolve_observed_addrs(entry).await;
        let resolved = resolved?;
        let (first, first_error, retry) = if let Some((failed_address, first_error)) = failed {
            let [first, retry] =
                udp_attempt_addresses(&resolved.addresses, Some(failed_address))
                    .ok_or_else(|| anyhow::anyhow!("DNS upstream resolved to no addresses"))?;
            let retry = if first == failed_address {
                retry
            } else {
                first
            };
            (failed_address, first_error, retry)
        } else {
            let [first, retry] = udp_attempt_addresses(&resolved.addresses, None)
                .ok_or_else(|| anyhow::anyhow!("DNS upstream resolved to no addresses"))?;
            if let Some(witness) = &witness {
                witness.selected_ip(first.ip());
            }
            let route = self
                .resolve_dial_route_for_address(entry, first, original_business.as_ref())
                .await?;
            match self
                .exchange_udp_attempt(
                    entry,
                    &route,
                    raw_query,
                    resolved.invalidation_epoch,
                    &mut original_business,
                    &mut route_failures,
                )
                .await
            {
                Ok(response) => return Ok(response),
                Err(first_error) => (first, retryable_error(first_error)?, retry),
            }
        };

        debug!(
            address = %first,
            retry_address = %retry,
            error_kind = "exchange_failed",
            "UDP DNS query candidate failed; retrying"
        );
        if let Some(witness) = &witness {
            witness.selected_ip(retry.ip());
        }
        let route = self
            .resolve_dial_route_for_address(entry, retry, original_business.as_ref())
            .await?;
        match self
            .exchange_udp_attempt(
                entry,
                &route,
                raw_query,
                resolved.invalidation_epoch,
                &mut original_business,
                &mut route_failures,
            )
            .await
        {
            Ok(response) => Ok(response),
            Err(error) => {
                if !honk_outbound::proxy::is_packet_rejection(&error) {
                    entry.mark_dirty_on_all_failed(
                        resolved.cache_generation,
                        tokio::time::Instant::now(),
                    );
                    if entry.endpoint.is_domain() {
                        let mut udp = entry.udp.lock();
                        if udp.current == Some(first) || udp.current == Some(retry) {
                            udp.clear_current();
                        }
                    }
                }
                Err(error).with_context(|| {
                    format!("UDP DNS failed via {retry} (first {first}: {first_error})")
                })
            }
        }
    }
}

impl UpstreamPool {
    async fn query_group(
        &self,
        entry: &UpstreamEntry,
        raw_query: &[u8],
        depth: u8,
    ) -> anyhow::Result<Vec<u8>> {
        const MAX_GROUP_DEPTH: u8 = 4;
        if depth >= MAX_GROUP_DEPTH {
            anyhow::bail!("DNS group '{}' exceeded max recursion depth", entry.name);
        }
        let (strategy, raw_members) = match entry.raw_address.split_once(':') {
            Some((s, m)) => (s.trim(), m),
            None => ("fallback", entry.raw_address.as_str()),
        };
        let members: Vec<&str> = raw_members
            .split(',')
            .map(str::trim)
            .filter(|m| !m.is_empty())
            .collect();
        if members.is_empty() {
            anyhow::bail!("DNS group '{}' has no member servers", entry.name);
        }
        match strategy {
            "parallel" => {
                let mut futs: Vec<_> = members
                    .into_iter()
                    .map(|m| Box::pin(self.query_inner_depth(m, raw_query, depth + 1)))
                    .collect();
                let mut last_err = None;
                std::future::poll_fn(|cx| {
                    let mut i = 0;
                    while i < futs.len() {
                        match futs[i].as_mut().poll(cx) {
                            std::task::Poll::Ready(Ok(resp)) => {
                                return std::task::Poll::Ready(Ok(resp));
                            }
                            std::task::Poll::Ready(Err(err)) => {
                                last_err = Some(err);
                                let _ = futs.swap_remove(i);
                            }
                            std::task::Poll::Pending => i += 1,
                        }
                    }
                    if futs.is_empty() {
                        std::task::Poll::Ready(Err(last_err.take().unwrap_or_else(|| {
                            anyhow::anyhow!("DNS group '{}' failed", entry.name)
                        })))
                    } else {
                        std::task::Poll::Pending
                    }
                })
                .await
            }
            "round_robin" => {
                let start = entry
                    .group_cursor
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    % members.len();
                let mut last_err = None;
                for offset in 0..members.len() {
                    let member = members[(start + offset) % members.len()];
                    match Box::pin(self.query_inner_depth(member, raw_query, depth + 1)).await {
                        Ok(resp) => return Ok(resp),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err
                    .unwrap_or_else(|| anyhow::anyhow!("DNS group '{}' failed", entry.name)))
            }
            _ => {
                let mut last_err = None;
                for member in members {
                    match Box::pin(self.query_inner_depth(member, raw_query, depth + 1)).await {
                        Ok(resp) => return Ok(resp),
                        Err(err) => last_err = Some(err),
                    }
                }
                Err(last_err
                    .unwrap_or_else(|| anyhow::anyhow!("DNS group '{}' failed", entry.name)))
            }
        }
    }

    async fn query_inner(&self, upstream_name: &str, raw_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        self.query_inner_depth(upstream_name, raw_query, 0).await
    }

    async fn query_inner_depth(
        &self,
        upstream_name: &str,
        raw_query: &[u8],
        depth: u8,
    ) -> anyhow::Result<Vec<u8>> {
        debug!(
            "UpstreamPool::query called for '{}' ({} bytes)",
            upstream_name,
            raw_query.len()
        );
        let entry = self
            .entries
            .get(upstream_name)
            .ok_or_else(|| anyhow::anyhow!("unknown upstream: {upstream_name}"))?;
        #[cfg(feature = "tailscale")]
        if entry.protocol == DnsProtocol::Tailscale {
            return self.query_tailscale(entry, raw_query).await;
        }
        // The instance name is not a host; never hand it to bootstrap DNS.
        #[cfg(not(feature = "tailscale"))]
        if entry.protocol == DnsProtocol::Tailscale {
            anyhow::bail!("upstream '{upstream_name}' needs honk built with the tailscale feature");
        }
        match entry.protocol {
            DnsProtocol::Local => {
                return crate::dns::transport::special::query_local(
                    raw_query,
                    self.dns_query_timeout,
                )
                .await;
            }
            DnsProtocol::Resolved => {
                return crate::dns::transport::special::query_resolved(
                    raw_query,
                    self.dns_query_timeout,
                )
                .await;
            }
            DnsProtocol::Dhcp => {
                return crate::dns::transport::special::query_dhcp(
                    &entry.raw_address,
                    raw_query,
                    self.dns_query_timeout,
                )
                .await;
            }
            DnsProtocol::Mdns => {
                return crate::dns::transport::special::query_mdns(
                    raw_query,
                    self.dns_query_timeout,
                )
                .await;
            }
            DnsProtocol::Group => {
                return self.query_group(entry, raw_query, depth).await;
            }
            DnsProtocol::Udp => {
                return self.query_datagram(entry, raw_query).await;
            }
            _ => {}
        }

        let (resolved, witness) = self.resolve_observed_addrs(entry).await;
        let resolved = resolved?;
        let mut last_error = None;
        let mut first_error = None;
        let mut original_business = None;
        let mut route_failures = RouteFailures::default();
        for &target in resolved.addresses.iter() {
            let route = self
                .resolve_dial_route_for_address(entry, target, original_business.as_ref())
                .await?;
            let _admission = self.admit_query().await?;
            let business = admit_score_attempt(route.feedback.as_ref(), &mut original_business)?;
            if let Some(witness) = &witness {
                witness.selected_ip(route.target.ip());
            }
            debug!(
                "DNS upstream '{}' dial leaf={:?} (forced={})",
                upstream_name,
                route.node.as_ref().map(|target| target.node.name.as_str()),
                entry.outbound.is_some()
            );
            let injected = if route.node.is_none() {
                self.prepare_generated_ecs(raw_query)
            } else {
                None
            };
            let effective_query = injected.as_ref().map_or(raw_query, EcsQuery::wire);
            let response = {
                let exchange = self.exchange_routed(
                    entry,
                    &route,
                    effective_query,
                    business,
                    &mut route_failures,
                );
                crate::observe::scope_pin!(exchange);
                let exchange = crate::observe::flows::dns::outbound_scope(
                    route.observation.as_ref(),
                    exchange,
                );
                exchange.await
            };
            match response {
                Ok(response) => {
                    debug!(
                        "DNS upstream '{}' ({:?} {} via {:?}) returned {} bytes",
                        upstream_name,
                        entry.protocol,
                        entry.endpoint.host,
                        route
                            .node
                            .as_ref()
                            .map(|target| target.node.name.as_str())
                            .unwrap_or("direct"),
                        response.len()
                    );
                    let response = match injected {
                        Some(injected) => injected
                            .restore_response(response)
                            .context("invalid ECS response from DNS upstream")?,
                        None => response,
                    };
                    entry.record_preferred(route.target);
                    return Ok(response);
                }
                Err(error) => {
                    let error = retryable_error(error)?;
                    debug!(
                        target: "honk_core::dns::upstream_pool::failure",
                        upstream = upstream_name,
                        protocol = ?entry.protocol,
                        server = %route.target,
                        leaf = ?route.node.as_ref().map(|target| target.node.name.as_str()),
                        error = %error,
                        "DNS upstream route failed"
                    );
                    first_error.get_or_insert_with(|| (route.target, error.to_string()));
                    last_error = Some((route.target, error));
                }
            }
        }
        let (target, error) =
            last_error.ok_or_else(|| anyhow::anyhow!("DNS upstream resolved to no addresses"))?;
        entry.mark_dirty_on_all_failed(resolved.cache_generation, tokio::time::Instant::now());
        let context = match first_error.filter(|(first, _)| *first != target) {
            Some((first, first_error)) => format!(
                "DNS upstream '{upstream_name}' failed via {target} (first {first}: {first_error})"
            ),
            None => format!("DNS upstream '{upstream_name}' failed via {target}"),
        };
        Err(error).context(context)
    }

    #[cfg(feature = "tailscale")]
    async fn query_tailscale(
        &self,
        entry: &UpstreamEntry,
        raw_query: &[u8],
    ) -> anyhow::Result<Vec<u8>> {
        use crate::dns::forwarder::response::{
            append_edns, make_address_response, make_empty_response, response_prefix,
        };
        use crate::dns::query::QueryContext;
        use crate::dns::response::build_dns_error_response;
        use honk_tailscale::engine::MagicDnsAnswer;

        let query = QueryContext::parse(raw_query)?;
        let (Some(qname), Some(qtype)) = (
            query.qname().and_then(|name| name.to_domain_name()),
            query.qtype().map(|qt| qt.get()),
        ) else {
            return Ok(build_dns_error_response(raw_query, 1));
        };
        let handle = self
            .tailscale_handles
            .read()
            .get(&entry.endpoint.host)
            .cloned();
        let Some(handle) = handle else {
            anyhow::bail!(
                "tailscale instance '{}' is not registered",
                entry.endpoint.host
            );
        };
        match handle.resolve_magic_dns(&qname, qtype) {
            Some(MagicDnsAnswer::Unready) => {
                anyhow::bail!("tailscale instance '{}' is not ready", entry.endpoint.host);
            }
            Some(MagicDnsAnswer::NoData) => Ok(make_empty_response(raw_query, &query)),
            None => anyhow::bail!("name is outside tailnet '{}' MagicDNS", entry.endpoint.host),
            Some(MagicDnsAnswer::NxDomain) => {
                let (mut response, _) = response_prefix(raw_query, &query, 3, 0);
                append_edns(&mut response, &query, 3);
                Ok(response)
            }
            Some(MagicDnsAnswer::Records { ips, ptr_names }) => {
                if qtype == 12 {
                    Ok(build_ptr_response(raw_query, &query, &ptr_names))
                } else {
                    Ok(make_address_response(raw_query, &query, &ips, 60))
                }
            }
        }
    }
}

#[cfg(feature = "tailscale")]
fn build_ptr_response(
    raw_query: &[u8],
    query: &crate::dns::query::QueryContext,
    ptr_names: &[String],
) -> Vec<u8> {
    use crate::dns::forwarder::response::{append_edns, response_prefix};

    let (mut response, name_pointer) =
        response_prefix(raw_query, query, 0, ptr_names.len().saturating_mul(64));
    let mut answer_count = 0u16;
    for target in ptr_names {
        let Some(wire_name) = encode_wire_domain(target) else {
            continue;
        };
        let Ok(rdlength) = u16::try_from(wire_name.len()) else {
            continue;
        };
        response.extend_from_slice(&name_pointer);
        response.extend_from_slice(&12u16.to_be_bytes());
        response.extend_from_slice(&1u16.to_be_bytes());
        response.extend_from_slice(&60u32.to_be_bytes());
        response.extend_from_slice(&rdlength.to_be_bytes());
        response.extend_from_slice(&wire_name);
        answer_count = answer_count.saturating_add(1);
    }
    response[6..8].copy_from_slice(&answer_count.to_be_bytes());
    append_edns(&mut response, query, 0);
    response
}

#[cfg(feature = "tailscale")]
fn encode_wire_domain(domain: &str) -> Option<Vec<u8>> {
    let trimmed = domain.trim_end_matches('.');
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    if !trimmed.is_empty() {
        for label in trimmed.split('.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
    }
    out.push(0);
    (out.len() <= 255).then_some(out)
}

#[async_trait::async_trait]
impl DnsUpstreamPool for UpstreamPool {
    async fn query(&self, upstream_name: &str, raw_query: &[u8]) -> anyhow::Result<Vec<u8>> {
        let query = self.query_inner(upstream_name, raw_query);
        crate::observe::scope_pin!(query);
        let query = crate::observe::flows::dns::exchange_scope(raw_query, upstream_name, query);
        query.await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_retry_uses_other_family_before_same_family() {
        let ipv6_first = [
            "[2001:db8::1]:53".parse().unwrap(),
            "[2001:db8::2]:53".parse().unwrap(),
            "192.0.2.1:53".parse().unwrap(),
        ];

        assert_eq!(
            udp_attempt_addresses(&ipv6_first, None).unwrap(),
            [ipv6_first[0], ipv6_first[2]]
        );
        assert_eq!(
            udp_attempt_addresses(&ipv6_first, Some(ipv6_first[2])).unwrap(),
            [ipv6_first[2], ipv6_first[0]]
        );
    }
}
