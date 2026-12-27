// SPDX-FileCopyrightText: Copyright Logically Magic Inc. <hello@logicallymagic.com>
// SPDX-FileCopyrightText: Copyright Hamid Jahanzad <Hamid@Jahanzad.com>
// SPDX-FileCopyrightText: Copyright Contributors to the Sentin8:Proxy
// SPDX-License-Identifier: Apache-2.0

//! Domain resolver - constructs hostname → service mappings on the fly
//! from sys's domain model (orgs, envs, app instances, vertical services).
//!
//! /2 ( - membus → bus → owner API):
//! cache invalidation rides **MemBus** (`mchan:{SYSTEM_ENV_ID}:sys-domain`
//! pub/sub notifications published by sys post-commit); the initial seed +
//! any cache-miss fallback queries ride sys's owner API
//! (`GET /v1/resolve/hostname`, M2M `sentin8:sys:instances:read`) - the
//! proxy holds **no SELECT grants** on sys's tables. The former
//! LISTEN/NOTIFY channel (`sentin8_domain_changed`) is retired together
//! with sys's notify triggers; a 30s safety poll remains as the outage
//! backstop.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use parking_lot::RwLock;
use sqlx::PgPool;
use uuid::Uuid;

/// Re-export the DomainMapping type from mapping_cache so all code uses
/// the same type.
pub use crate::mapping_cache::DomainMapping;

/// Resolve a service label to its full service name using the subdomain map
/// loaded from `sentin8_vertical_services.subdomain`. Falls back to
/// `sentin8-web` for unknown labels (app instances served by web).
fn resolve_service_name(
    label: &str,
    known_services: &HashSet<String>,
    subdomain_map: &HashMap<String, String>,
) -> String {
    // Check the subdomain map first - this is the authoritative path.
    // e.g. `auth` → `sentin8-auth`, `func` → `sentin8-func`,
    // `example-ledger` → `example-ledger`.
    if let Some(service_type) = subdomain_map.get(label) {
        return service_type.clone();
    }
    // Fall back to known_services (for labels that match service_type directly).
    if known_services.contains(label) {
        return label.to_string();
    }
    // Unknown label → app instance, route to web.
    "sentin8:web".to_string()
}

/// Resolve a PLATFORM-plane SNI hostname (`{label}.ops.sys.{domain}`) to
/// its mapping in-process - no cache, no sys call, no SQL.
///
/// Well-known system constants (sentin8-config) supply the org/env ids;
/// the label→service_type identity comes from `SENTIN8_TLS_PLATFORM_LABELS`
/// (captain propagates it from the runtime registry, covering vertical
/// subdomains) with the built-in core-platform table as the fallback.
/// Returns `None` for anything that is not exactly that shape - tenant
/// hostnames go through the Sys owner API (`GET /v1/resolve/hostname`).
/// Parity with `sentin8-tls` `static_platform_mapping`; two
/// implementations because the proxy's mapping type is its own.
fn static_platform_mapping(hostname: &str) -> Option<DomainMapping> {
    let cfg = sentin8::config::Sentin8Config::from_env();
    let expected_suffix = format!("ops.sys.{}", cfg.sentin8_domain);
    let host = hostname.trim().trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = host.split('.').collect();
    // Exactly `{label}.ops.sys.{domain}` - no more, no fewer (tenant
    // hostnames carry an env label and go via Sys).
    if labels.len() != 3 + cfg.sentin8_domain.split('.').count() {
        return None;
    }
    let suffix = labels[1..].join(".");
    if suffix != expected_suffix {
        return None;
    }
    let service = platform_service_for_label(labels[0])?;
    Some(DomainMapping {
        hostname: hostname.to_string(),
        service,
        org_id: sentin8::config::SYSTEM_ORG_ID,
        env_id: sentin8::config::SYSTEM_ENV_ID,
        application_id: None,
        backend_url: None,
    })
}

/// Resolve a platform subdomain label to its full service identity.
/// Order: `SENTIN8_TLS_PLATFORM_LABELS` (comma-separated `label:service`
/// pairs) → the built-in core-platform table (label == the platform leaf).
fn platform_service_for_label(label: &str) -> Option<String> {
    if label.is_empty() {
        return None;
    }
    if let Ok(pairs) = std::env::var("SENTIN8_TLS_PLATFORM_LABELS") {
        for pair in pairs.split(',').map(str::trim) {
            if let Some((lbl, svc)) = pair.split_once(':') {
                if lbl.eq_ignore_ascii_case(label) && !svc.is_empty() {
                    return Some(svc.to_string());
                }
            }
        }
    }
    // Built-in core-platform fallback: label == the service leaf name.
    const PLATFORM_LEAVES: &[(&str, &str)] = &[
        ("acme", "sentin8:acme"),
        ("auth", "sentin8:auth"),
        ("proxy", "sentin8:proxy"),
        ("bus", "sentin8:bus"),
        ("db", "sentin8:db"),
        ("storage", "sentin8:storage"),
        ("post", "sentin8:post"),
        ("stat", "sentin8:stat"),
        ("secrets", "sentin8:secrets"),
        ("sign", "sentin8:sign"),
        ("func", "sentin8:func"),
        ("cron", "sentin8:cron"),
        ("flow", "sentin8:flow"),
        ("ai", "sentin8:ai"),
        ("sys", "sentin8:sys"),
        ("app", "sentin8:app"),
        ("bff", "sentin8:bff"),
        ("web", "sentin8:web"),
    ];
    PLATFORM_LEAVES
        .iter()
        .find(|(l, _)| *l == label)
        .map(|(_, s)| s.to_string())
}

/// In-memory cache of app instances and known service types.
/// Used to resolve hostnames to mappings without DB queries on every request.
/// PLATFORM-plane hostnames never touch this (static, §3) and tenant
/// hostnames resolve via the Sys owner API on cache miss.
#[derive(Clone)]
/// The domainresolver type.
pub struct DomainResolver {
    /// hostname → app instance mapping
    apps: Arc<RwLock<HashMap<String, AppRow>>>,
    /// Known service types from sentin8_vertical_services + platform services.
    /// e.g. {"sentin8:auth", "sentin8:storage", "example:ledger", "example:ca", ...}
    known_services: Arc<RwLock<HashSet<String>>>,
    /// Map from subdomain label → full service_type.
    /// e.g. {"auth" → "sentin8:auth", "func" → "sentin8:func",
    /// "example-ledger" → "example:ledger"}.
    /// Built from `sentin8_vertical_services.subdomain` at load time.
    /// Used to resolve the first hostname label to a service without
    /// ad-hoc `sentin8-` prefix prepending.
    subdomain_map: Arc<RwLock<HashMap<String, String>>>,
    /// Owner-API client used on an app-hostname cache miss.
    sys: Arc<SysHostResolver>,
    /// Negative cache for owner-API misses: hostname → the instant it was
    /// answered "not resolvable". The SNI is client-controlled and the
    /// ownership gate (DESIGN §8 invariant 9) resolves every SNI before the
    /// handshake, so without a negative cache a scanner spraying unique
    /// names would send one owner-API call per connection. Entries older
    /// than `NEGATIVE_TTL` are ignored and pruned on insert, keeping the
    /// map bounded (the SNI key space is client-controlled).
    negative: Arc<RwLock<HashMap<String, std::time::Instant>>>,
}

/// How long an owner-API "not resolvable" answer is trusted (DESIGN §8
/// invariant 9). Long enough to absorb a spray, short enough that a newly
/// installed app instance or org domain resolves promptly.
const NEGATIVE_TTL: std::time::Duration = std::time::Duration::from_secs(30);

/// Maximum negative-cache entries before pruning (bounded: the SNI key
/// space is client-controlled).
const NEGATIVE_CAP: usize = 4096;

#[derive(Debug, Clone)]
struct AppRow {
    bff_hostname: String,
    org_id: Uuid,
    env_id: Uuid,
    app_id: Uuid,
}

/// `bff.`-prefixed hostnames are the BFF form of an app instance; everything
/// else that resolves to an app instance is the SPA hostname.
fn looks_like_app_bff(hostname: &str) -> bool {
    hostname
        .split('.')
        .next()
        .is_some_and(|label| label.eq_ignore_ascii_case("bff"))
}

/// The backend for a hostname the owner API reports as an APP INSTANCE.
///
/// The identity (`app_id`, `org_id`, `env_id`) comes from Sys, but the
/// routing decision is made here: the `bff.` form of an instance hostname
/// reaches the BFF, every other form is the SPA served by `sentin8:web`.
///
/// This is deliberately NOT `resolved.service`: Sys classifies every
/// app-instance hostname as `sentin8:web` (including the `bff.` form),
/// so adopting its `service` would send BFF traffic to the SPA.
fn app_instance_service(hostname: &str) -> &'static str {
    if looks_like_app_bff(hostname) {
        "sentin8:bff"
    } else {
        "sentin8:web"
    }
}

/// Owner-API client for `GET /v1/resolve/hostname`.
///
/// This is the documented replacement for the retired `app_instances`
/// SELECT: sys owns the authoritative `hostname -> (org, env, app)` map, and
/// answers for BOTH the frontend and the `bff.` form of an instance
/// hostname. Rather than re-implement the resolve contract here (M2M
/// certificate, static platform rules, positive/negative caching), the proxy
/// reuses `sentin8-tls`'s `HostContextResolver` - the same component every
/// backend already uses on its cache-miss path, and the one this module's
/// own comments nominate as the owner-API client.
pub use sentin8::tls::context::HostContextResolver as SysHostResolver;

impl DomainResolver {
    /// Handle new.
    pub fn new() -> Self {
        Self {
            apps: Arc::new(RwLock::new(HashMap::new())),
            known_services: Arc::new(RwLock::new(HashSet::new())),
            subdomain_map: Arc::new(RwLock::new(HashMap::new())),
            sys: Arc::new(SysHostResolver::new(
                sentin8::tls::cache::MappingCache::new(),
                "sentin8:proxy",
            )),
            negative: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Resolve a hostname to a domain mapping.
    /// Resolve it.
    pub fn resolve(&self, hostname: &str) -> Option<DomainMapping> {
        // 0. Platform-plane SNIs resolve STATICALLY - no cache, no sys
        // call, no SQL (parity with every service's embedded
        // sentin8-tls resolver; proxy DESIGN §3). `auth.ops.sys.<domain>`
        // → well-known SYSTEM_ORG_ID/SYSTEM_ENV_ID + the label→service map
        // captain propagates via `SENTIN8_TLS_PLATFORM_LABELS`.
        if let Some(m) = static_platform_mapping(hostname) {
            return Some(m);
        }

        // One domain per fleet (PXYSUFFIX-1, DESIGN §8 invariant 8): the
        // tenant-shape path must reject a hostname outside the configured
        // `SENTIN8_DOMAIN` root (or a built-in local form) BEFORE any
        // suffix split. Otherwise the fallback would absorb any foreign
        // suffix (`{service}.{env}.{org_domain}` with `org_domain` being
        // whatever the client sent), serving stale or unrelated hostnames.
        let fleet_domain = sentin8::config::Sentin8Config::from_env()
            .domain()
            .to_string();
        if !sentin8::config::is_fleet_hostname(hostname, &fleet_domain) {
            return None;
        }

        let labels: Vec<&str> = hostname.split('.').collect();
        if labels.len() < 3 {
            return None;
        }

        // 1. Check app instance domains (exact match in apps cache).
        {
            let apps = self.apps.read();
            if let Some(app) = apps.get(hostname) {
                return Some(DomainMapping {
                    hostname: hostname.to_string(),
                    service: "sentin8:web".to_string(),
                    org_id: app.org_id,
                    env_id: app.env_id,
                    application_id: Some(app.app_id),
                    backend_url: None,
                });
            }
            // Check BFF hostname.
            if let Some(app) = apps.values().find(|a| a.bff_hostname == hostname) {
                return Some(DomainMapping {
                    hostname: hostname.to_string(),
                    service: "sentin8:bff".to_string(),
                    org_id: app.org_id,
                    env_id: app.env_id,
                    application_id: Some(app.app_id),
                    backend_url: None,
                });
            }
        }

        // 2. Tenant hostname shape: {service}.{env_slug}.{org_domain}? The
        // org/env caches are GONE (D7-PXY - the RLS-blind SELECTs are retired):
        // a tenant hostname's SERVICE label still resolves locally via the
        // subdomain map; org/env IDs for the mapping ride the Sys owner API
        // via sentin8-tls's HostContextResolver when the mapping needs them.
        // In the L4 SNI path only `service` drives backend picking - the
        // system constants fill the placeholder fields.
        let known_services = self.known_services.read();
        let subdomain_map = self.subdomain_map.read();

        for suffix_len in (2..=labels.len() - 1).rev() {
            let org_domain = labels[labels.len() - suffix_len..].join(".");
            let prefix_labels = &labels[..labels.len() - suffix_len];

            if prefix_labels.is_empty() || org_domain.is_empty() {
                continue;
            }

            let service_label = prefix_labels[0];
            let env_slug = if prefix_labels.len() >= 2 {
                prefix_labels[1]
            } else {
                sentin8::config::SYSTEM_ENV_SLUG
            };
            if service_label.is_empty() || env_slug.is_empty() {
                continue;
            }
            let service = resolve_service_name(service_label, &known_services, &subdomain_map);
            let env_id = if env_slug == sentin8::config::SYSTEM_ENV_SLUG {
                sentin8::config::SYSTEM_ENV_ID
            } else {
                // Tenant envs: without the org/env caches the exact env_id
                // is resolved by the caller-side owner API path; default to
                // the system env placeholder (L4 routing ignores it).
                sentin8::config::SYSTEM_ENV_ID
            };
            return Some(DomainMapping {
                hostname: hostname.to_string(),
                service,
                org_id: sentin8::config::SYSTEM_ORG_ID,
                env_id,
                application_id: None,
                backend_url: None,
            });
        }

        None
    }

    /// The live SNI path: resolve a hostname to the backend that must serve it.
    ///
    /// Ordering (proxy DESIGN §8 invariant 11):
    ///
    /// 1. An APP INSTANCE that the owner API reports claims the hostname. An
    ///    installed instance is the more specific claim, so it wins - even
    ///    when the hostname's first label also names a platform service.
    /// 2. Everything else keeps the local rules: the static platform plane,
    ///    then the `{label}.{env}.{org_domain}` tenant shape, where the
    ///    first label is a SERVICE label.
    ///
    /// Step 1 is why this method exists. Without it, an app installed under a
    /// slug that matches a platform service label (`app`, `auth`, `bff`,
    /// `web` ...) is routed to that PLATFORM SERVICE and its own page 404s:
    /// `app.demo.<org>` resolved to `sentin8:app` because the local tenant
    /// branch read the first label as a service name, and the owner API was
    /// never consulted on the live path.
    ///
    /// The owner-API lookup is skipped for the platform plane and for
    /// labels the local rules already resolve to a real service, so the
    /// steady-state cost is one cached lookup for platform and service
    /// hostnames, and one owner-API call per TTL for app instances.
    pub async fn resolve_for_routing(&self, hostname: &str) -> Option<DomainMapping> {
        // Platform plane, statically: never an app instance.
        if static_platform_mapping(hostname).is_some() {
            return self.resolve(hostname);
        }

        // Ownership gate (SNIGATE-1 + PXYSUFFIX-1, DESIGN §8 invariants 8-9):
        // a name inside the fleet namespace is eligible for the local rules;
        // a custom org domain outside it is eligible ONLY through the Sys
        // owner API. The SNI is client-controlled, so a name the owner API
        // already answered "not resolvable" skips the call entirely for the
        // negative TTL (see `negative`).
        let fleet_domain = sentin8::config::Sentin8Config::from_env()
            .domain()
            .to_string();
        let in_fleet = sentin8::config::is_fleet_hostname(hostname, &fleet_domain);
        if self.negative_recent(hostname) {
            // A cached miss: the local rules are the only answer left.
            return if in_fleet {
                self.resolve(hostname)
            } else {
                None
            };
        }

        // An app instance the local cache already knows about (positive
        // owner-API results are cached in `apps` under the SPA hostname).
        // Both forms are answered here: the exact frontend key, and the
        // `bff_hostname` the same row carries.
        {
            let apps = self.apps.read();
            if let Some(app) = apps.get(hostname) {
                return Some(DomainMapping {
                    hostname: hostname.to_string(),
                    service: "sentin8:web".to_string(),
                    org_id: app.org_id,
                    env_id: app.env_id,
                    application_id: Some(app.app_id),
                    backend_url: None,
                });
            }
            if let Some(app) = apps.values().find(|a| a.bff_hostname == hostname) {
                return Some(DomainMapping {
                    hostname: hostname.to_string(),
                    service: "sentin8:bff".to_string(),
                    org_id: app.org_id,
                    env_id: app.env_id,
                    application_id: Some(app.app_id),
                    backend_url: None,
                });
            }
        }

        // Ask the owner API. Sys answers authoritatively for app instances
        // AND for platform/service hostnames, so its `app_id` is the
        // discriminator: present means an instance claims this hostname.
        match self.sys.resolve(hostname).await {
            Some(resolved) => {
                if let Some(app_id) = resolved.application_id {
                    // Cache under the SPA form ONLY. `resolve()`'s exact-key
                    // branch labels every hit `sentin8:web`, so keying the
                    // `bff.` form here would send the next BFF request to the
                    // SPA - and, because this map has no TTL, that wrong
                    // answer would be permanent. One row per instance:
                    // keyed by the SPA hostname, carrying the BFF hostname.
                    let spa_hostname = hostname
                        .strip_prefix("bff.")
                        .unwrap_or(hostname)
                        .to_string();
                    let bff_hostname = format!("bff.{spa_hostname}");
                    let app = AppRow {
                        bff_hostname,
                        org_id: resolved.org_id,
                        env_id: resolved.env_id,
                        app_id,
                    };
                    self.apps.write().insert(spa_hostname, app);
                    Some(DomainMapping {
                        hostname: hostname.to_string(),
                        service: app_instance_service(hostname).to_string(),
                        org_id: resolved.org_id,
                        env_id: resolved.env_id,
                        application_id: Some(app_id),
                        backend_url: None,
                    })
                } else {
                    // Resolves, but carries no instance: a service or org
                    // hostname. Sys is the owner API - it only answers for a
                    // name the fleet actually has (an org domain suffix or
                    // the configured root), so its `service` IS the routing
                    // decision. This is what keeps a CUSTOM org domain
                    // routable: the local suffix split is gated to the
                    // configured root (PXYSUFFIX-1), and a hand-rolled split
                    // over an owner-API answer would re-open the foreign
                    // suffix path.
                    let service = resolved.service.clone();
                    tracing::debug!(
                        hostname,
                        service = %service,
                        "domain resolver: owner API resolved a non-instance hostname"
                    );
                    self.resolve(hostname).or(Some(DomainMapping {
                        hostname: hostname.to_string(),
                        service,
                        org_id: resolved.org_id,
                        env_id: resolved.env_id,
                        application_id: None,
                        backend_url: None,
                    }))
                }
            }
            None => {
                // Not resolvable by the owner API. Record the miss so a
                // spray of unique names does not repeat the call (the SNI
                // is client-controlled), then keep the local rules so a
                // platform-service hostname still reaches its service.
                self.note_negative(hostname);
                if in_fleet {
                    self.resolve(hostname)
                } else {
                    None
                }
            }
        }
    }

    /// Whether `hostname` was recently answered "not resolvable" by the
    /// owner API (within [`NEGATIVE_TTL`]).
    fn negative_recent(&self, hostname: &str) -> bool {
        let guard = self.negative.read();
        guard
            .get(hostname)
            .is_some_and(|at| at.elapsed() < NEGATIVE_TTL)
    }

    /// Record an owner-API miss for `hostname`, pruning aged entries so the
    /// map stays bounded (the SNI key space is client-controlled).
    fn note_negative(&self, hostname: &str) {
        let mut guard = self.negative.write();
        guard.retain(|_, at| at.elapsed() < NEGATIVE_TTL);
        if guard.len() >= NEGATIVE_CAP {
            guard.clear();
        }
        guard.insert(hostname.to_string(), std::time::Instant::now());
    }

    /// Load known service types + subdomain mappings into the caches.
    /// ONLY the `sys.vertical_services` SELECT remains (the one DECLARED
    /// cross-schema read - registration.rs); the orgs/envs/app instances
    /// SQL loads are RETIRED (D7-PXY): platform SNIs resolve statically,
    /// tenant SNIs resolve via Sys's owner API.
    pub async fn reload(&self, pool: &PgPool) -> Result<(), sqlx::Error> {
        let cfg = sentin8::config::Sentin8Config::from_env();
        let subdomain_map = cfg.load_subdomain_map(pool).await;
        let known_services: HashSet<String> = subdomain_map.values().cloned().collect();

        let svc_count = known_services.len();

        *self.known_services.write() = known_services;
        *self.subdomain_map.write() = subdomain_map;

        tracing::info!(services = svc_count, "domain resolver: cache loaded");

        Ok(())
    }
}

impl Default for DomainResolver {
    fn default() -> Self {
        Self::new()
    }
}

/// Spawn the background sync task: seed the cache, then subscribe to sys's
/// MemBus domain-changed notifications on
/// `mchan:{SYSTEM_ENV_ID}:sys-domain`.
///
/// The former LISTEN/NOTIFY path (sys's `sentin8_notify_domain_changed`
/// triggers) is RETIRED - the proxy holds no sys.* grants anymore
/// . A 30s safety poll remains as the outage backstop.
/// Spawn sync.
pub fn spawn_sync(pool: PgPool, resolver: DomainResolver) {
    tokio::spawn(async move {
        // 1. Seed: retry until non-empty (up to 10 × 3s).
        for attempt in 0..10u32 {
            match resolver.reload(&pool).await {
                Ok(_) => break,
                Err(e) => {
                    tracing::error!(error = ?e, attempt, "domain resolver: seed failed");
                }
            }
            tokio::time::sleep(std::time::Duration::from_secs(3)).await;
        }

        // 2. MemBus subscription (mchan pub/sub, ephemeral class) + safety
        // poll backstop. A failed subscribe keeps the poll-only mode -
        // refresh degrades to 30s, never blocks routing.
        let safety = std::time::Duration::from_secs(30);
        let cfg = sentin8::membus::MemBusConfig::from_env("sentin8:proxy");
        match sentin8::membus::MemBus::connect(cfg).await {
            Ok(bus) => match bus.for_env(&sentin8::config::SYSTEM_ENV_ID.to_string()) {
                Ok(env_bus) => match env_bus
                    .subscribe_pubsub(crate::sys_events::DOMAIN_FAMILY)
                    .await
                {
                    Ok(mut sub) => {
                        tracing::info!(
                            family = crate::sys_events::DOMAIN_FAMILY,
                            "domain resolver: MemBus domain-changed subscription active"
                        );
                        // Reader task + safety poll.
                        loop {
                            tokio::select! {
                                                           frame = sub.next_frame() => {
                                                               match frame {
                                                                   Ok(Some(_env)) => {
                                                                       tracing::info!(
                                                                           "domain resolver: domain-changed notification - reloading cache"
                                                                       );
                                                                       if let Err(e) = resolver.reload(&pool).await {
                                                                           tracing::error!(error = ?e, "domain resolver: reload failed");
                                                                       }
                                                                   }
                                                                   Ok(None) | Err(_) => {
                                                                       tracing::warn!("domain resolver: membus subscription ended - reconnecting");
                                                                       break;
                                                                   }
                                                               }
                                                           }
                                                           _ = tokio::time::sleep(safety) => {
                            // Safety poll: also catches missed
                            // notifications while Valkey was down.
                                                               if let Err(e) = resolver.reload(&pool).await {
                                                                   tracing::error!(error = ?e, "domain resolver: safety poll failed");
                                                               }
                                                           }
                                                       }
                        }
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "domain resolver: membus subscribe failed - safety poll only");
                    }
                },
                Err(e) => {
                    tracing::warn!(error = %e, "domain resolver: membus for_env failed - safety poll only")
                }
            },
            Err(e) => {
                tracing::warn!(error = %e, "domain resolver: membus connect failed - safety poll only");
            }
        }

        // Safety polling loop (runs if the subscription is unavailable).
        loop {
            tokio::time::sleep(safety).await;
            if let Err(e) = resolver.reload(&pool).await {
                tracing::error!(error = ?e, "domain resolver: safety poll failed");
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> DomainResolver {
        let resolver = DomainResolver::new();
        *resolver.known_services.write() = HashSet::from([
            "sentin8:auth".to_string(),
            "sentin8:proxy".to_string(),
            "sentin8:web".to_string(),
            "bank8:ledger".to_string(),
        ]);
        *resolver.subdomain_map.write() = HashMap::from([
            ("auth".to_string(), "sentin8:auth".to_string()),
            ("proxy".to_string(), "sentin8:proxy".to_string()),
            ("ledger".to_string(), "bank8:ledger".to_string()),
        ]);
        resolver
    }

    #[test]
    fn platform_service_host_resolves_statically() {
        // auth.ops.sys.local.sentin8.dev - the EXACT platform-plane shape:
        // static resolution; the sentin8_domain default must end with the
        // built-in default for this test to hold.
        let f = fixture();
        let m = f.resolve("auth.ops.sys.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:auth");
        assert_eq!(m.org_id, sentin8::config::SYSTEM_ORG_ID);
        assert_eq!(m.env_id, sentin8::config::SYSTEM_ENV_ID);
        assert_eq!(m.application_id, None);
        assert_eq!(m.hostname, "auth.ops.sys.local.sentin8.dev");
    }

    #[test]
    fn platform_service_host_proxy_label() {
        let f = fixture();
        let m = f.resolve("proxy.ops.sys.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:proxy");
        assert_eq!(m.env_id, sentin8::config::SYSTEM_ENV_ID);
    }

    #[test]
    fn tenant_host_shape_resolves_service_label() {
        // ledger.prod.local.sentin8.dev - tenant shape: the service label
        // resolves via the subdomain map; org/env ids carry the system
        // placeholders (L4 path routes on `service` only).
        let f = fixture();
        let m = f.resolve("ledger.prod.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "bank8:ledger");
    }

    #[test]
    fn tenant_host_bff_label_prefers_bff_domain() {
        // bff-portal.prod.local.sentin8.dev - hostname matching the app's
        // BFF hostname resolves to the BFF service.
        let f = fixture();
        let app_id = Uuid::new_v4();
        *f.apps.write() = HashMap::from([(
            "portal.prod.local.sentin8.dev".to_string(),
            AppRow {
                bff_hostname: "bff-portal.prod.local.sentin8.dev".to_string(),
                org_id: sentin8::config::SYSTEM_ORG_ID,
                env_id: sentin8::config::SYSTEM_ENV_ID,
                app_id,
            },
        )]);
        let m = f.resolve("bff-portal.prod.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:bff");
        assert_eq!(m.application_id, Some(app_id));
    }

    #[test]
    fn app_instance_hostname_routes_to_web_with_app_id() {
        let f = fixture();
        let app_id = Uuid::new_v4();
        *f.apps.write() = HashMap::from([(
            "portal.prod.local.sentin8.dev".to_string(),
            AppRow {
                bff_hostname: "bff-portal.prod.local.sentin8.dev".to_string(),
                org_id: sentin8::config::SYSTEM_ORG_ID,
                env_id: sentin8::config::SYSTEM_ENV_ID,
                app_id,
            },
        )]);
        let m = f.resolve("portal.prod.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:web");
        assert_eq!(m.application_id, Some(app_id));
    }

    #[test]
    fn cached_owner_api_row_serves_both_hostname_forms() {
        // The shape `resolve_with_sys` caches after an owner-API hit: ONE
        // row, keyed by the FRONTEND hostname, carrying the BFF hostname.
        // Both forms must resolve to an app id - and critically the `bff.`
        // form must still route to the BFF, not the SPA. Keying the row by
        // the `bff.` hostname instead would hit `resolve()`'s exact-key
        // branch, which labels every hit `sentin8:web`, and send all BFF
        // API traffic to the SPA (404s).
        let f = fixture();
        let app_id = Uuid::new_v4();
        *f.apps.write() = HashMap::from([(
            "portal.prod.local.sentin8.dev".to_string(),
            AppRow {
                bff_hostname: "bff.portal.prod.local.sentin8.dev".to_string(),
                org_id: sentin8::config::SYSTEM_ORG_ID,
                env_id: sentin8::config::SYSTEM_ENV_ID,
                app_id,
            },
        )]);

        let web = f.resolve("portal.prod.local.sentin8.dev").unwrap();
        assert_eq!(web.service, "sentin8:web");
        assert_eq!(web.application_id, Some(app_id));

        let bff = f.resolve("bff.portal.prod.local.sentin8.dev").unwrap();
        assert_eq!(bff.service, "sentin8:bff");
        assert_eq!(bff.application_id, Some(app_id));
    }

    #[test]
    fn unknown_service_prefix_routes_to_web() {
        // Not in the subdomain map and not a known service type → an app
        // instance served by web.
        let f = fixture();
        let m = f.resolve("portal.prod.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:web");
        assert_eq!(m.application_id, None);
    }

    #[test]
    fn ops_org_domain_hostname_routes_to_web() {
        // ops.sys.local.sentin8.dev - 4 labels, NOT the 3+domain platform
        // shape → falls to the tenant walk → service label "ops"... the
        // subdomain map does not know it → web.
        let f = fixture();
        let m = f.resolve("ops.sys.local.sentin8.dev").unwrap();
        assert_eq!(m.service, "sentin8:web");
    }

    #[test]
    fn app_slug_matching_a_service_label_is_ambiguous_locally() {
        // Pins the reason `resolve_for_routing` exists. An app installed
        // under the slug `auth` lives at `auth.demo.local.sentin8.dev`, and
        // the LOCAL rules read the first label as a SERVICE label:
        //
        //     auth.demo.local.sentin8.dev → sentin8:auth   (WRONG backend)
        //
        // The local resolver has no way to tell the two apart - only the
        // owner API knows an instance claims the address. Routing on this
        // answer sent every request for the app to the platform auth service,
        // which 404s the app's page.
        let f = fixture();
        let m = f.resolve("auth.demo.local.sentin8.dev").unwrap();
        assert_eq!(
            m.service, "sentin8:auth",
            "local rules must keep reading the first label as a service label"
        );
    }

    #[tokio::test]
    async fn installed_instance_beats_a_service_label_on_the_same_host() {
        // The routing guarantee (DESIGN §8 invariant 11): an app instance
        // that the owner API reports CLAIMS the hostname ahead of any
        // service label. The cached row stands in for the owner-API answer
        // here - the discriminator is `application_id`, which a service
        // hostname never carries.
        let f = fixture();
        let app_id = Uuid::new_v4();
        let org_id = Uuid::new_v4();
        let env_id = Uuid::new_v4();
        *f.apps.write() = HashMap::from([(
            "auth.demo.local.sentin8.dev".to_string(),
            AppRow {
                bff_hostname: "bff.auth.demo.local.sentin8.dev".to_string(),
                org_id,
                env_id,
                app_id,
            },
        )]);

        let m = f
            .resolve_for_routing("auth.demo.local.sentin8.dev")
            .await
            .expect("an installed instance claims the hostname");
        assert_eq!(m.service, "sentin8:web", "the SPA serves the app");
        assert_eq!(m.application_id, Some(app_id));
        assert_eq!(m.org_id, org_id);
        assert_eq!(m.env_id, env_id);

        // The BFF form of the same instance still reaches the BFF.
        let bff = f
            .resolve_for_routing("bff.auth.demo.local.sentin8.dev")
            .await
            .expect("the BFF form of the same instance resolves");
        assert_eq!(bff.service, "sentin8:bff");
        assert_eq!(bff.application_id, Some(app_id));
    }

    #[test]
    fn app_instance_service_picks_the_bff_only_for_the_bff_form() {
        assert_eq!(
            app_instance_service("portal.demo.local.sentin8.dev"),
            "sentin8:web"
        );
        assert_eq!(
            app_instance_service("bff.portal.demo.local.sentin8.dev"),
            "sentin8:bff"
        );
    }

    #[test]
    fn caching_the_bff_form_must_not_route_it_to_the_spa() {
        // Regression: the owner-API row is cached under the SPA hostname, so
        // the `bff.` form keeps routing to the BFF on the next request. Keyed
        // by the `bff.` hostname instead, `resolve()`'s exact-key branch
        // labels the hit `sentin8:web` and every BFF call goes to the SPA
        // ("no app found for hostname bff...") - permanently, since this map
        // has no TTL.
        let f = fixture();
        let app_id = Uuid::new_v4();
        *f.apps.write() = HashMap::from([(
            "portal.demo.local.sentin8.dev".to_string(),
            AppRow {
                bff_hostname: "bff.portal.demo.local.sentin8.dev".to_string(),
                org_id: sentin8::config::SYSTEM_ORG_ID,
                env_id: sentin8::config::SYSTEM_ENV_ID,
                app_id,
            },
        )]);
        // No key exists under the `bff.` hostname itself.
        assert!(!f
            .apps
            .read()
            .contains_key("bff.portal.demo.local.sentin8.dev"));
        let bff = f.resolve("bff.portal.demo.local.sentin8.dev").unwrap();
        assert_eq!(bff.service, "sentin8:bff");
        assert_eq!(bff.application_id, Some(app_id));
    }

    /// PXYSUFFIX-1 (DESIGN §8 invariant 8): the tenant-shape path serves one
    /// domain per fleet. A hostname outside the configured root must be
    /// refused BEFORE the suffix split - otherwise the
    /// `{service}.{env}.{org_domain}` fallback absorbs any foreign suffix,
    /// and a stale SNI from an earlier campaign keeps being served.
    #[test]
    fn foreign_suffix_is_refused() {
        let f = fixture();
        // The live incident: fleet on local.sentin8.dev, a stale campaign
        // SNI carrying an old root's tail.
        assert!(
            f.resolve("auth.ops.sys.oidf.sentin8.dev").is_none(),
            "a hostname outside the configured root must not resolve"
        );
        assert!(
            f.resolve("ledger.prod.acme.example.com").is_none(),
            "an arbitrary foreign suffix must not resolve"
        );
        assert!(
            f.resolve("auth.demo.acme.example.com").is_none(),
            "an app-looking foreign hostname must not resolve"
        );
    }

    /// The configured root still resolves through the tenant shape, and the
    /// platform plane is unchanged (static, exact `{label}.ops.sys.{domain}`).
    #[test]
    fn configured_root_and_platform_plane_still_resolve() {
        let f = fixture();
        let tenant = f
            .resolve("ledger.prod.local.sentin8.dev")
            .expect("the configured root resolves");
        assert_eq!(tenant.service, "bank8:ledger");

        let platform = f
            .resolve("auth.ops.sys.local.sentin8.dev")
            .expect("the platform plane resolves statically");
        assert_eq!(platform.service, "sentin8:auth");
        assert_eq!(platform.org_id, sentin8::config::SYSTEM_ORG_ID);
        assert_eq!(platform.env_id, sentin8::config::SYSTEM_ENV_ID);
    }

    /// Built-in local forms stay eligible (the dev/loopback posture).
    #[test]
    fn builtin_local_forms_still_resolve() {
        let f = fixture();
        assert!(
            f.resolve("auth.demo.local").is_some(),
            "a .local hostname is a built-in local form"
        );
    }

    /// SNIGATE-1: the SNI is client-controlled, so a foreign name must not
    /// reach the Sys owner API on every connection. `resolve_for_routing`
    /// refuses a foreign name it has already seen miss without re-asking;
    /// the negative cache is bounded and ages out.
    #[tokio::test]
    async fn foreign_sni_miss_is_negatively_cached() {
        let f = fixture();
        // No CA is configured in the test env, so the owner-API call fails
        // immediately (fail-soft) and the name is recorded as a miss.
        assert!(f.resolve_for_routing("ramamo.com").await.is_none());
        assert!(
            f.negative_recent("ramamo.com"),
            "the miss must be recorded so a repeat does not re-hit Sys"
        );
        // A second call takes the short-circuit and stays None.
        assert!(f.resolve_for_routing("ramamo.com").await.is_none());
        // An in-fleet name still resolves from the local rules even when the
        // owner API is unreachable (its miss is cached, the local suffix
        // shape answers).
        assert!(f
            .resolve_for_routing("ledger.prod.local.sentin8.dev")
            .await
            .is_some());
    }

    /// The negative cache stays bounded: inserting past the cap cannot grow
    /// the map without limit (the SNI key space is client-controlled).
    #[test]
    fn negative_cache_is_bounded() {
        let f = fixture();
        for i in 0..(NEGATIVE_CAP + 50) {
            f.note_negative(&format!("name-{i}.example.com"));
        }
        assert!(
            f.negative.read().len() <= NEGATIVE_CAP,
            "the negative cache must never exceed its cap"
        );
    }
}
