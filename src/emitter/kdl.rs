//! KDL output generation
//!
//! Everything written here is something Zentinel reads. Where the source asks
//! for something Zentinel has no setting for, the difference is written into
//! the output as a `NOTE:` comment and returned as a warning, and access is
//! never wider than in the source:
//!
//! - A route that serves something, but only under a condition Zentinel cannot
//!   check, is left out. Its requests are handled as those of a client that
//!   does not meet the condition.
//! - A route that refuses requests under such a condition is kept without it,
//!   and so refuses more. It comes before every other route, because without
//!   the condition a more specific one could take its requests.
//! - A route behind an access rule that nothing here enforces refuses every
//!   request. What it would serve is written next to it as a comment.

use super::translate::{
    alternatives, listen_address, path_change, redirect, redirects_to_itself, seconds,
    target_address, Conditions, PathChange, Redirect,
};
use crate::ir::*;
use std::collections::{HashMap, HashSet};
use std::fmt::Write;

/// KDL emitter for generating Zentinel configuration
pub struct KdlEmitter {
    options: EmitterOptions,
}

/// Options for KDL emission
#[derive(Debug, Clone, Default)]
pub struct EmitterOptions {
    /// Add comments explaining conversions
    pub include_comments: bool,
    /// Add source location comments
    pub include_source_refs: bool,
    /// Indent string (default: 4 spaces)
    pub indent: String,
}

/// The lowest priority that becomes "critical", Zentinel's highest name for one
const CRITICAL: i32 = 100;

/// Where a certificate goes when the source does not name one.
const CERTIFICATE_PLACEHOLDER: &str = "/etc/zentinel/tls";

impl KdlEmitter {
    pub fn new(options: EmitterOptions) -> Self {
        Self { options }
    }

    /// Emit Zentinel KDL configuration
    pub fn emit(&self, config: &ZentinelConfig) -> Result<String, String> {
        self.emit_with_warnings(config).map(|(kdl, _)| kdl)
    }

    /// Emit Zentinel KDL configuration, and report where it differs from the
    /// source
    pub fn emit_with_warnings(
        &self,
        config: &ZentinelConfig,
    ) -> Result<(String, Vec<ConversionWarning>), String> {
        let indent = match self.options.indent.as_str() {
            "" => "    ",
            indent => indent,
        };
        let mut out = Output {
            comments: self.options.include_comments,
            indent: indent.to_string(),
            ..Default::default()
        };

        out.line("schema-version \"1.0\"");
        out.blank();
        emit_system(&mut out, &config.system);
        emit_listeners(&mut out, &config.listeners);

        // Routes add filters and depend on which upstreams can be used, so
        // both are worked out before anything is written.
        let upstreams = Upstreams::of(config);
        let mut filters = Filters::of(config);
        emit_routes(&mut out, config, &upstreams, &mut filters);
        emit_upstreams(&mut out, config, &upstreams);
        emit_filters(&mut out, &filters);
        emit_agents(&mut out, &filters);

        if let Some(limits) = &config.limits {
            emit_limits(&mut out, limits);
        }
        if let Some(cache) = &config.cache {
            emit_cache(&mut out, cache);
        }
        if let Some(observability) = &config.observability {
            emit_observability(&mut out, observability);
        }
        Ok((out.text, out.warnings))
    }
}

impl Default for KdlEmitter {
    fn default() -> Self {
        Self::new(EmitterOptions::default())
    }
}

/// The text written so far and what the reader must know about it
#[derive(Default)]
struct Output {
    text: String,
    warnings: Vec<ConversionWarning>,
    comments: bool,
    indent: String,
    depth: usize,
}

impl Output {
    fn line(&mut self, line: impl AsRef<str>) {
        writeln!(
            self.text,
            "{}{}",
            self.indent.repeat(self.depth),
            line.as_ref()
        )
        .unwrap();
    }

    fn blank(&mut self) {
        self.text.push('\n');
    }

    fn block(&mut self, head: impl AsRef<str>, body: impl FnOnce(&mut Self)) {
        self.line(format!("{} {{", head.as_ref()));
        self.depth += 1;
        body(self);
        self.depth -= 1;
        self.line("}");
    }

    fn top_block(&mut self, head: &str, body: impl FnOnce(&mut Self)) {
        self.block(head, body);
        self.blank();
    }

    /// `name "argument" ...`
    fn node<S: AsRef<str>>(&mut self, name: &str, arguments: impl IntoIterator<Item = S>) {
        let mut line = name.to_string();
        for argument in arguments {
            line.push(' ');
            line.push_str(&quote(argument.as_ref()));
        }
        self.line(line);
    }

    fn comment(&mut self, text: &str) {
        // A line break in a source value must not end the comment.
        let text: String = text
            .chars()
            .map(|c| {
                if is_line_break(c) || c.is_control() {
                    ' '
                } else {
                    c
                }
            })
            .collect();
        self.line(format!("// {text}"));
    }

    /// Something works differently from the source: say so in both places.
    fn note(&mut self, subject: &str, message: impl AsRef<str>) {
        self.comment(&format!("NOTE: {}", message.as_ref()));
        self.warn(Severity::Warning, subject, message.as_ref());
    }

    fn warn(&mut self, severity: Severity, subject: &str, message: &str) {
        self.warnings.push(ConversionWarning {
            severity,
            source_location: None,
            source_directive: subject.to_string(),
            message: message.to_string(),
            suggestion: None,
        });
    }
}

/// Give each block of a kind its own name; Zentinel refuses repeated ones.
#[derive(Default)]
struct Names(HashSet<String>);

impl Names {
    fn unique(&mut self, wanted: &str) -> String {
        let mut name = wanted.to_string();
        let mut n = 2;
        while !self.0.insert(name.clone()) {
            name = format!("{wanted}-{n}");
            n += 1;
        }
        name
    }
}

fn emit_system(out: &mut Output, system: &SystemConfig) {
    out.top_block("system", |out| {
        if let Some(workers) = system.worker_threads {
            out.line(format!("worker-threads {workers}"));
        }
        if let Some(shutdown) = system.graceful_shutdown_secs {
            out.line(format!("graceful-shutdown-timeout-secs {shutdown}"));
        }
    });
    if let Some(max) = system.max_connections {
        out.warn(
            Severity::Info,
            "system",
            &format!(
                "The connection limit of {max} is not carried over: Zentinel does not limit client connections"
            ),
        );
    }
}

fn emit_listeners(out: &mut Output, listeners: &[Listener]) {
    let mut sorted: Vec<_> = listeners.iter().collect();
    sorted.sort_by_key(|l| &l.name);

    out.top_block("listeners", |out| {
        if sorted.is_empty() {
            out.note(
                "listeners",
                "The source does not say where to listen; port 8080 is an example",
            );
            out.block("listener \"http\"", |out| {
                out.node("address", ["0.0.0.0:8080"]);
                out.node("protocol", ["http"]);
            });
        }

        let mut names = Names::default();
        let mut taken = HashSet::new();
        for listener in sorted {
            let addresses = match &listener.bind {
                BindAddress::Single(address) => vec![address.clone()],
                BindAddress::Multiple(addresses) => addresses.clone(),
                BindAddress::Unix(path) => vec![format!("unix:{}", path.display())],
            };
            for address in addresses {
                let Some(bind) = listen_address(&address) else {
                    out.note(
                        &listener.name,
                        format!(
                            "Listener {} is left out: {address} is not an IP address and port",
                            listener.name
                        ),
                    );
                    continue;
                };
                if matches!(listener.protocol, Protocol::Tcp | Protocol::Udp) {
                    out.note(
                        &listener.name,
                        format!(
                            "Listener {} is left out: Zentinel does not proxy plain {}",
                            listener.name, listener.protocol
                        ),
                    );
                    continue;
                }
                if !taken.insert(bind.clone()) {
                    out.note(
                        &listener.name,
                        format!(
                            "Listener {} is left out: another one already uses {bind}",
                            listener.name
                        ),
                    );
                    continue;
                }
                let name = names.unique(&listener.name);
                emit_listener(out, listener, &name, &bind);
            }
        }
    });
}

fn emit_listener(out: &mut Output, listener: &Listener, name: &str, address: &str) {
    out.block(format!("listener {}", quote(name)), |out| {
        out.node("address", [address]);

        let encrypted = matches!(listener.protocol, Protocol::Https | Protocol::H2);
        let protocol = match (listener.protocol, &listener.tls) {
            (Protocol::Http | Protocol::H2c, Some(_)) => Protocol::Https,
            (protocol, _) => protocol,
        };
        out.node("protocol", [protocol.to_string()]);
        if encrypted || listener.tls.is_some() {
            let tls = listener.tls.clone().unwrap_or_default();
            out.block("tls", |out| emit_listener_tls(out, name, &tls));
        }
        if let Some(timeout) = listener.options.request_timeout {
            out.line(format!(
                "request-timeout-secs {}",
                seconds(timeout.as_millis() as u64)
            ));
        }
    });
}

fn emit_listener_tls(out: &mut Output, listener: &str, tls: &TlsConfig) {
    if tls.cert_path.is_none() || tls.key_path.is_none() {
        out.note(
            listener,
            format!(
                "The source names no certificate and key for listener {listener}. Put them at these paths, or use an acme block to have them issued"
            ),
        );
    }
    let path = |given: &Option<std::path::PathBuf>, extension: &str| match given {
        Some(path) => path.display().to_string(),
        None => format!("{CERTIFICATE_PLACEHOLDER}/{listener}.{extension}"),
    };
    out.node("cert-file", [path(&tls.cert_path, "crt")]);
    out.node("key-file", [path(&tls.key_path, "key")]);

    match tls.min_version {
        Some(TlsVersion::Tls10 | TlsVersion::Tls11) => {
            out.note(listener, "The oldest TLS version Zentinel supports is 1.2");
            out.node("min-version", ["1.2"]);
        }
        Some(version) => out.node("min-version", [version.to_string()]),
        None => {}
    }
    if let Some(version @ (TlsVersion::Tls12 | TlsVersion::Tls13)) = tls.max_version {
        out.node("max-version", [version.to_string()]);
    }
    if let Some(auth) = &tls.client_auth {
        out.node("ca-file", [auth.ca_path.display().to_string()]);
        out.line("client-auth #true");
        if !auth.required {
            out.note(
                listener,
                "Client certificates are optional in the source and required here",
            );
        }
    }
}

/// The upstreams that can be written: Zentinel refuses one without targets
struct Upstreams<'a> {
    usable: Vec<(&'a String, &'a Upstream, Targets)>,
    unusable: Vec<&'a String>,
}

#[derive(Default)]
struct Targets {
    /// Address and weight
    active: Vec<(String, Option<u32>)>,
    /// Backup targets, which Zentinel would treat as any other
    backup: Vec<String>,
    unreadable: Vec<String>,
    /// Name to verify when the source connects over TLS
    tls: Option<String>,
}

impl<'a> Upstreams<'a> {
    fn of(config: &'a ZentinelConfig) -> Self {
        let mut sorted: Vec<_> = config.upstreams.iter().collect();
        sorted.sort_by_key(|(name, _)| *name);

        let mut usable = Vec::new();
        let mut unusable = Vec::new();
        for (name, upstream) in sorted {
            let mut targets = Targets::default();
            let only_backups = upstream.endpoints.iter().all(|e| e.backup);
            for endpoint in &upstream.endpoints {
                match target_address(&endpoint.address) {
                    None => targets.unreadable.push(endpoint.address.clone()),
                    Some((address, _)) if endpoint.backup && !only_backups => {
                        targets.backup.push(address)
                    }
                    Some((address, tls)) => {
                        if tls {
                            targets.tls = Some(host_of(&address));
                        }
                        targets.active.push((address, endpoint.weight));
                    }
                }
            }
            if targets.active.is_empty() {
                unusable.push(name);
            } else {
                usable.push((name, upstream, targets));
            }
        }
        Self { usable, unusable }
    }

    fn has(&self, name: &str) -> bool {
        self.usable.iter().any(|(known, ..)| *known == name)
    }
}

fn host_of(address: &str) -> String {
    address
        .rsplit_once(':')
        .map_or(address, |(host, _)| host)
        .to_string()
}

fn emit_upstreams(out: &mut Output, config: &ZentinelConfig, upstreams: &Upstreams) {
    if config.upstreams.is_empty() {
        return;
    }
    out.top_block("upstreams", |out| {
        for name in &upstreams.unusable {
            out.note(
                name,
                format!("Upstream {name} is left out: it has no target Zentinel can connect to"),
            );
        }
        for (name, upstream, targets) in &upstreams.usable {
            out.block(format!("upstream {}", quote(name)), |out| {
                emit_upstream(out, name, upstream, targets)
            });
        }
    });
}

fn emit_upstream(out: &mut Output, name: &str, upstream: &Upstream, targets: &Targets) {
    for (address, weight) in &targets.active {
        match weight {
            Some(weight) => out.line(format!("target {} weight={weight}", quote(address))),
            None => out.node("target", [address]),
        }
    }
    for address in &targets.backup {
        out.note(
            name,
            format!(
                "Backup target {address} of upstream {name} is left out: Zentinel would send it traffic all the time"
            ),
        );
    }
    for address in &targets.unreadable {
        out.note(
            name,
            format!("Target {address} of upstream {name} is left out: it is not a host and port"),
        );
    }
    out.node("load-balancing", [upstream.load_balancing.to_string()]);

    if let Some(hc) = &upstream.health_check {
        out.block("health-check", |out| {
            match &hc.check_type {
                HealthCheckType::Http {
                    path,
                    expected_status,
                } => out.block("type \"http\"", |out| {
                    out.node("path", [path]);
                    if let Some(status) = expected_status.first() {
                        out.line(format!("expected-status {status}"));
                    }
                }),
                HealthCheckType::Tcp => out.line("type \"tcp\""),
                HealthCheckType::Grpc { service: None } => out.line("type \"grpc\""),
                HealthCheckType::Grpc {
                    service: Some(service),
                } => out.block("type \"grpc\"", |out| out.node("service", [service])),
            }
            out.line(format!("interval-secs {}", seconds(hc.interval_ms)));
            out.line(format!("timeout-secs {}", seconds(hc.timeout_ms)));
            out.line(format!("healthy-threshold {}", hc.healthy_threshold));
            out.line(format!("unhealthy-threshold {}", hc.unhealthy_threshold));
        });
    }

    if let Some(pool) = &upstream.connection_pool {
        if let Some(timeout) = pool.idle_timeout_ms {
            out.block("connection-pool", |out| {
                out.line(format!("idle-timeout-secs {}", seconds(timeout)));
            });
        }
        if pool.max_idle.is_some() || pool.max_connections.is_some() {
            out.warn(
                Severity::Info,
                name,
                &format!(
                    "The connection counts for upstream {name} are not carried over: Zentinel does not cap connections to a target and keeps one fixed number of idle ones for the whole proxy"
                ),
            );
        }
    }

    let tls = upstream.tls.as_ref().filter(|tls| tls.enabled);
    if tls.is_some() || targets.tls.is_some() {
        let tls = tls.cloned().unwrap_or_default();
        // An IP address is not a server name.
        let sni = tls
            .sni
            .or_else(|| targets.tls.clone())
            .or_else(|| targets.active.first().map(|(address, _)| host_of(address)))
            .filter(|host| !host.starts_with('[') && host.parse::<std::net::IpAddr>().is_err());
        out.block("tls", |out| {
            if let Some(sni) = sni {
                out.node("sni", [sni]);
            }
            for (key, path) in [
                ("client-cert", &tls.cert_path),
                ("client-key", &tls.key_path),
                ("ca-cert", &tls.ca_path),
            ] {
                if let Some(path) = path {
                    out.node(key, [path.display().to_string()]);
                }
            }
        });
    }
}

/// Filters to write, and which ones a name in the source stands for
#[derive(Default)]
struct Filters<'a> {
    names: Names,
    written: Vec<(String, FilterBody<'a>)>,
    /// Filters of the source, by name
    by_source: HashMap<&'a str, Vec<String>>,
    /// Agents to write, and the filter that calls each
    agents: Vec<(String, &'a Agent, String)>,
    left_out: Vec<(&'a str, FilterType)>,
    used: HashSet<String>,
}

enum FilterBody<'a> {
    Agent {
        name: String,
        failure_mode: Option<FailureMode>,
    },
    Headers {
        phase: &'static str,
        add: &'a [HeaderOperation],
        remove: &'a [String],
    },
    Compress(&'a CompressionFilterConfig),
    Log,
    Rewrite {
        host: Option<String>,
        path: Option<PathChange>,
    },
    Redirect {
        status: u16,
        target: Redirect,
    },
}

impl<'a> Filters<'a> {
    fn of(config: &'a ZentinelConfig) -> Self {
        let mut filters = Self::default();

        // An agent runs on the routes that name a filter of type "agent".
        let mut agents: Vec<_> = config.agents.iter().collect();
        agents.sort_by_key(|a| &a.name);
        let mut agent_names = Names::default();
        for agent in agents {
            let name = agent_names.unique(&agent.name);
            let body = FilterBody::Agent {
                name: name.clone(),
                failure_mode: Some(agent_connection(&agent.config).2),
            };
            let filter = filters.write(&agent.name, &name, body);
            filters.agents.push((name, agent, filter));
        }

        let mut sorted: Vec<_> = config.filters.iter().collect();
        sorted.sort_by_key(|(name, _)| *name);
        for (name, filter) in sorted {
            match &filter.config {
                FilterConfig::Headers(h) => {
                    // A Zentinel headers filter works on one of the two.
                    let request = !h.request_add.is_empty() || !h.request_remove.is_empty();
                    let response = !h.response_add.is_empty() || !h.response_remove.is_empty();
                    let id = |phase| match request && response {
                        true => format!("{name}-{phase}"),
                        false => name.to_string(),
                    };
                    if request {
                        let body = FilterBody::Headers {
                            phase: "request",
                            add: &h.request_add,
                            remove: &h.request_remove,
                        };
                        filters.write(name, &id("request"), body);
                    }
                    if response {
                        let body = FilterBody::Headers {
                            phase: "response",
                            add: &h.response_add,
                            remove: &h.response_remove,
                        };
                        filters.write(name, &id("response"), body);
                    }
                    if !request && !response {
                        filters.by_source.entry(name).or_default();
                    }
                }
                FilterConfig::Compression(c) => {
                    filters.write(name, name, FilterBody::Compress(c));
                }
                FilterConfig::Logging(_) => {
                    filters.write(name, name, FilterBody::Log);
                }
                FilterConfig::Agent(a) if config.agents.iter().any(|x| x.name == a.agent) => {
                    let body = FilterBody::Agent {
                        name: a.agent.clone(),
                        failure_mode: a.failure_mode,
                    };
                    filters.write(name, name, body);
                }
                // Zentinel reads no settings for `cors` and would allow every
                // origin, so it is not a translation of a CORS policy.
                FilterConfig::Cors(_)
                | FilterConfig::RequestId(_)
                | FilterConfig::Agent(_)
                | FilterConfig::Custom(_) => filters.left_out.push((name, filter.filter_type)),
            }
        }
        filters
    }

    fn write(&mut self, source: &'a str, wanted: &str, body: FilterBody<'a>) -> String {
        let name = self.add(wanted, body);
        self.by_source.entry(source).or_default().push(name.clone());
        name
    }

    fn add(&mut self, wanted: &str, body: FilterBody<'a>) -> String {
        let name = self.names.unique(wanted);
        self.written.push((name.clone(), body));
        name
    }

    fn is_agent(&self, name: &str) -> bool {
        self.agents.iter().any(|(.., filter)| filter == name)
    }
}

/// What a Zentinel route does with a request
enum Destination {
    Upstream {
        name: String,
        timeout_ms: Option<u64>,
    },
    Static {
        root: String,
        index: Option<String>,
        listing: bool,
    },
    Builtin(&'static str),
    /// The route's own filter answers
    Filter,
}

/// A filter that belongs to one route, and the ending of its name
type OwnFilter = Option<(&'static str, FilterBody<'static>)>;

fn emit_routes<'a>(
    out: &mut Output,
    config: &'a ZentinelConfig,
    upstreams: &Upstreams,
    filters: &mut Filters<'a>,
) {
    let mut sorted: Vec<_> = config.routes.iter().collect();
    // Parsers name routes after what they match, so names can repeat; those
    // stay in source order, which decides between equal routes.
    sorted.sort_by_key(|r| &r.name);
    if sorted.is_empty() {
        return;
    }
    let has_tls = config
        .listeners
        .iter()
        .any(|l| l.tls.is_some() || matches!(l.protocol, Protocol::Https | Protocol::H2));

    let paths: Vec<String> = sorted
        .iter()
        .flat_map(|route| alternatives(&route.matchers))
        .flat_map(|on| on.paths)
        .map(|(_, path)| path)
        .collect();

    out.top_block("routes", |out| {
        let mut names = Names::default();
        for route in sorted {
            for conditions in alternatives(&route.matchers) {
                let name = names.unique(&route.name);
                let siblings = emit_route(
                    out, route, &name, conditions, upstreams, filters, has_tls, &paths,
                );
                if let Some((priority, on)) = siblings {
                    let name = names.unique(&format!("{name}-siblings"));
                    out.block(format!("route {}", quote(&name)), |out| {
                        emit_priority(out, priority);
                        out.block("matches", |out| emit_conditions(out, &on));
                        out.node("builtin-handler", ["not-found"]);
                    });
                }
            }
        }
    });
}

/// Write a route. A prefix of the source also matches names that continue it,
/// `/admin` matches `/admin.php`, but in Zentinel it ends at a slash. For a
/// route that refuses, this returns what is still to be refused.
#[allow(clippy::too_many_arguments)]
fn emit_route<'a>(
    out: &mut Output,
    route: &'a Route,
    name: &str,
    mut on: Conditions,
    upstreams: &Upstreams,
    filters: &mut Filters<'a>,
    has_tls: bool,
    paths: &[String],
) -> Option<(Option<i32>, Conditions)> {
    let refuses = matches!(route.action, RouteAction::FixedResponse { status_code, .. } if status_code >= 400);

    // See the module documentation for these two cases.
    let mut priority = route.priority;
    if !on.unsupported.is_empty() {
        let what = on.unsupported.join("; ");
        if refuses {
            out.note(name, format!(
                "Route {name} refuses more requests than the source: a Zentinel route cannot check this condition: {what}. Narrow it or remove it"
            ));
            priority = Some(CRITICAL);
        } else {
            out.note(name, format!(
                "Route {name} is left out: a Zentinel route cannot check its condition: {what}. Its requests go to the other routes"
            ));
            return None;
        }
    }
    if !on.dropped_hosts.is_empty() {
        let hosts = on.dropped_hosts.join(", ");
        if refuses {
            on.hosts = None;
            priority = Some(CRITICAL);
            out.note(name, format!(
                "Route {name} refuses requests for every host: Zentinel cannot match the host pattern {hosts}"
            ));
        } else {
            out.note(
                name,
                format!(
                "Route {name} does not cover the host pattern {hosts}, which Zentinel cannot match"
            ),
            );
        }
    }

    let mut notes = Vec::new();
    let planned = destination(route, name, &on, upstreams, has_tls, &mut notes);
    let (destination, own_filter) = match planned {
        Some(planned) => planned,
        None => {
            for note in notes {
                out.note(name, note);
            }
            return None;
        }
    };

    if out.comments {
        if let Some(description) = &route.metadata.description {
            out.comment(description);
        }
    }
    for note in notes {
        out.note(name, note);
    }

    let guarded = filters.agents.iter().any(|(_, agent, _)| {
        agent.agent_type == AgentType::Auth && agent.routes.contains(&route.name)
    });
    let missing: Vec<_> = route
        .metadata
        .access_rules
        .iter()
        .filter(|rule| !(rule.auth && guarded))
        .map(|rule| rule.rule.as_str())
        .collect();
    let serves = match &destination {
        Destination::Upstream { name, .. } => Some(format!("upstream {}", quote(name))),
        Destination::Static {
            root,
            index,
            listing,
        } => {
            let index = index.as_ref().map(|i| format!("index {}; ", quote(i)));
            Some(format!(
                "static-files {{ root {}; {}directory-listing #{listing} }}",
                quote(root),
                index.unwrap_or_default()
            ))
        }
        _ => None,
    };
    let closed = serves.filter(|_| !missing.is_empty());
    if closed.is_some() {
        out.note(name, format!(
            "Route {name} is closed and answers 404: the source protects it with a rule that Zentinel cannot apply: {}. Once an agent or a firewall does, replace its builtin-handler line with the comment below it",
            missing.join("; ")
        ));
    }

    let mut siblings = None;
    if let (true, [(kind @ PathMatchType::Prefix, prefix)]) =
        (refuses || closed.is_some(), &mut on.paths[..])
    {
        if !prefix.ends_with('/') {
            let start = format!("^{}", regex::escape(prefix));
            let longer = paths
                .iter()
                .any(|p| p != prefix && p.starts_with(prefix.as_str()));
            if longer || own_filter.is_some() {
                // A regex would win over the longer paths, and a rewrite of
                // the prefix needs one.
                siblings = Some(format!("{start}[^/]"));
            } else {
                (*kind, *prefix) = (PathMatchType::Regex, start);
            }
        }
    }

    let mut route_filters = Vec::new();
    for reference in &route.middleware {
        match filters.by_source.get(reference.name.as_str()) {
            Some(names) => route_filters.extend(names.iter().cloned()),
            None => out.note(
                name,
                format!(
                    "Route {name} uses {}, which has no equivalent here",
                    reference.name
                ),
            ),
        }
    }
    for (_, agent, filter) in &filters.agents {
        if agent.routes.contains(&route.name) {
            route_filters.push(filter.clone());
        }
    }
    // Agents decide whether a request is allowed, so they come first.
    route_filters.sort_by_key(|f| !filters.is_agent(f));

    if let Some((suffix, body)) = own_filter {
        route_filters.push(filters.add(&format!("{name}-{suffix}"), body));
    }
    let mut seen = HashSet::new();
    route_filters.retain(|f| seen.insert(f.clone()));
    filters.used.extend(route_filters.iter().cloned());

    out.block(format!("route {}", quote(name)), |out| {
        emit_priority(out, priority);
        out.block("matches", |out| emit_conditions(out, &on));

        if let Some(serves) = &closed {
            out.node("builtin-handler", ["not-found"]);
            out.comment(serves);
        }
        match &destination {
            Destination::Upstream { name, timeout_ms } => {
                if closed.is_none() {
                    out.node("upstream", [name]);
                }
                if let Some(timeout) = timeout_ms {
                    out.block("policies", |out| {
                        out.line(format!("timeout-secs {}", seconds(*timeout)));
                    });
                }
            }
            Destination::Static { .. } if closed.is_some() => {}
            Destination::Static {
                root,
                index,
                listing,
            } => out.block("static-files", |out| {
                out.node("root", [root]);
                if let Some(index) = index {
                    out.node("index", [index]);
                }
                out.line(format!("directory-listing #{listing}"));
            }),
            Destination::Builtin(handler) => out.node("builtin-handler", [handler]),
            Destination::Filter => {}
        }
        if !route_filters.is_empty() {
            out.node("filters", &route_filters);
        }
    });

    siblings.map(|path| {
        on.paths = vec![(PathMatchType::Regex, path)];
        (priority, on)
    })
}

fn emit_priority(out: &mut Output, priority: Option<i32>) {
    if let Some(priority) = priority {
        let priority = match priority {
            p if p >= CRITICAL => "critical",
            p if p >= 50 => "high",
            p if p >= 0 => "normal",
            _ => "low",
        };
        out.node("priority", [priority]);
    }
}

fn emit_conditions(out: &mut Output, on: &Conditions) {
    for (kind, pattern) in &on.paths {
        let node = match kind {
            PathMatchType::Exact => "path",
            PathMatchType::Prefix => "path-prefix",
            PathMatchType::Regex | PathMatchType::Glob => "path-regex",
        };
        out.node(node, [pattern]);
    }
    for host in on.hosts.iter().flatten() {
        out.node("host", [host]);
    }
    for (node, arguments) in &on.others {
        out.node(node, arguments);
    }
    // Zentinel refuses a route without conditions.
    if on.paths.is_empty() && on.hosts.is_none() && on.others.is_empty() {
        out.node("path-prefix", ["/"]);
    }
}

/// Work out what the route does, or `None` to leave it out
fn destination(
    route: &Route,
    name: &str,
    on: &Conditions,
    upstreams: &Upstreams,
    has_tls: bool,
    notes: &mut Vec<String>,
) -> Option<(Destination, OwnFilter)> {
    let closed = (Destination::Builtin("not-found"), None);
    Some(match &route.action {
        RouteAction::Forward {
            upstream,
            path_rewrite,
            host_rewrite,
            timeout_ms,
        } => {
            if !upstreams.has(upstream) {
                notes.push(if upstream.is_empty() {
                    format!("Route {name} answers 404: the source does not say, in a way the converter reads, what serves it")
                } else {
                    format!("Route {name} answers 404: its upstream {upstream} is not defined")
                });
                return Some(closed);
            }
            let path = path_rewrite.as_ref().and_then(|rewrite| {
                let change = path_change(rewrite, on);
                if change.is_none() {
                    notes.push(format!(
                        "Route {name} forwards the path unchanged: Zentinel cannot rewrite {} to {}",
                        rewrite.pattern, rewrite.replacement
                    ));
                }
                change
            });
            let host = host_rewrite.clone();
            let rewrite = (path.is_some() || host.is_some())
                .then_some(("rewrite", FilterBody::Rewrite { host, path }));
            let upstream = Destination::Upstream {
                name: upstream.clone(),
                timeout_ms: *timeout_ms,
            };
            (upstream, rewrite)
        }
        RouteAction::Redirect {
            url,
            status_code,
            preserve_path,
        } => {
            let Some(target) = redirect(url, *preserve_path, on) else {
                notes.push(format!(
                    "Route {name} answers 404: Zentinel cannot redirect to {url}"
                ));
                return Some(closed);
            };
            if has_tls && redirects_to_itself(&target, on) {
                notes.push(format!(
                    "Route {name}, a redirect to https, is left out: Zentinel routes apply to every listener, so on https it would redirect to itself without end. Plain http requests are NOT redirected"
                ));
                return None;
            }
            if !matches!(target.path, Some(PathChange::Full(_))) {
                notes.push(format!(
                    "Route {name} redirects without the query string of the request, which Zentinel leaves out"
                ));
            }
            let status = match status_code {
                300..=399 => *status_code,
                _ => 302,
            };
            let filter = FilterBody::Redirect { status, target };
            (Destination::Filter, Some(("redirect", filter)))
        }
        RouteAction::FixedResponse {
            status_code,
            body,
            headers,
        } => {
            let handler = match status_code {
                200 if is_health_check(on, body.as_deref()) => "health",
                _ => "not-found",
            };
            let answers = if handler == "health" { 200 } else { 404 };
            if *status_code != answers || body.is_some() || !headers.is_empty() {
                let mut source = status_code.to_string();
                if let Some(body) = body {
                    write!(source, " with the body {}", quote(body)).unwrap();
                }
                notes.push(format!(
                    "Route {name} answers {answers} with Zentinel's own body; the source answers {source}. Zentinel has no setting for a fixed response"
                ));
            }
            (Destination::Builtin(handler), None)
        }
        RouteAction::Static {
            root,
            index,
            directory_listing,
        } => {
            let index = index.as_deref().unwrap_or_default();
            if index.len() > 1 {
                notes.push(format!(
                    "Route {name} uses only the first index file of {}",
                    index.join(", ")
                ));
            }
            let files = Destination::Static {
                root: root.display().to_string(),
                index: index.first().cloned(),
                listing: *directory_listing,
            };
            (files, None)
        }
    })
}

/// Whether a fixed 200 is there to be polled, so that Zentinel's own health
/// answer can stand in for it
fn is_health_check(on: &Conditions, body: Option<&str>) -> bool {
    const WORDS: [&str; 6] = ["health", "ping", "ready", "live", "alive", "status"];
    let path = on.paths.iter().any(|(_, path)| {
        path.to_ascii_lowercase()
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| WORDS.iter().any(|w| part.starts_with(w)))
    });
    let body = body.unwrap_or("").trim().to_ascii_lowercase();
    path && ["", "ok", "healthy", "up", "pong", "alive", "ready"].contains(&body.as_str())
}

fn emit_filters(out: &mut Output, filters: &Filters) {
    if filters.written.is_empty() && filters.left_out.is_empty() {
        return;
    }
    let mut sorted: Vec<_> = filters.written.iter().collect();
    sorted.sort_by_key(|(name, _)| name);

    out.top_block("filters", |out| {
        for (name, kind) in &filters.left_out {
            out.note(
                name,
                format!("Filter {name} ({kind}) is left out: it has no equivalent here"),
            );
        }
        for (name, body) in sorted {
            // An agent's note is at the agent.
            if !filters.used.contains(name) && !matches!(body, FilterBody::Agent { .. }) {
                out.note(
                    name,
                    format!(
                        "No route uses filter {name}, so it does nothing. Add it to the filters of the routes it is for"
                    ),
                );
            }
            out.block(format!("filter {}", quote(name)), |out| {
                emit_filter(out, name, body)
            });
        }
    });
}

fn emit_filter(out: &mut Output, name: &str, body: &FilterBody) {
    match body {
        FilterBody::Agent {
            name: agent,
            failure_mode,
        } => {
            out.line("type \"agent\"");
            out.node("agent", [agent]);
            if let Some(mode) = failure_mode {
                out.node("failure-mode", [mode.to_string()]);
            }
        }
        FilterBody::Log => out.line("type \"log\""),
        FilterBody::Headers { phase, add, remove } => {
            out.line("type \"headers\"");
            out.node("phase", [phase]);
            for (block, operation) in [
                ("set", HeaderOperationType::Set),
                ("add", HeaderOperationType::Add),
            ] {
                // Zentinel takes each header once per block; the last wins, as
                // it does when a header is set twice.
                let mut headers: Vec<&HeaderOperation> = Vec::new();
                for op in add.iter().filter(|op| op.operation == operation) {
                    let known = headers
                        .iter()
                        .position(|h| h.name.eq_ignore_ascii_case(&op.name));
                    if let Some(at) = known {
                        let old = headers.remove(at);
                        if operation == HeaderOperationType::Add {
                            out.note(
                                name,
                                format!(
                                    "Filter {name} adds {} once: the value {} is left out",
                                    old.name, old.value
                                ),
                            );
                        }
                    }
                    headers.push(op);
                }
                if !headers.is_empty() {
                    out.block(block, |out| {
                        for op in headers {
                            out.node(&quote(&op.name), [&op.value]);
                        }
                    });
                }
            }
            if !remove.is_empty() {
                out.node("remove", *remove);
            }
        }
        FilterBody::Compress(c) => {
            out.line("type \"compress\"");
            let mut algorithms: Vec<_> = c
                .algorithms
                .iter()
                .filter(|a| **a != CompressionAlgorithm::Deflate)
                .map(|a| a.to_string())
                .collect();
            if algorithms.is_empty() {
                algorithms.push("gzip".to_string());
            }
            out.node("algorithms", algorithms);
            if let Some(min) = c.min_size {
                out.line(format!("min-size {min}"));
            }
            if let Some(types) = c.mime_types.as_ref().filter(|t| !t.is_empty()) {
                out.node("content-types", types);
            }
            if let Some(level) = c.level.filter(|l| (1..=9).contains(l)) {
                out.line(format!("level {level}"));
            }
        }
        FilterBody::Rewrite { host, path } => {
            out.line("type \"url-rewrite\"");
            if let Some(host) = host {
                out.node("hostname", [host]);
            }
            emit_path_change(out, path);
        }
        FilterBody::Redirect { status, target } => {
            out.line("type \"redirect\"");
            out.line(format!("status-code {status}"));
            if let Some(scheme) = &target.scheme {
                out.node("scheme", [scheme]);
            }
            if let Some(host) = &target.host {
                out.node("hostname", [host]);
            }
            if let Some(port) = target.port {
                out.line(format!("port {port}"));
            }
            emit_path_change(out, &target.path);
        }
    }
}

fn emit_path_change(out: &mut Output, path: &Option<PathChange>) {
    match path {
        Some(PathChange::Full(path)) => out.node("replace-full-path", [path]),
        Some(PathChange::Prefix(prefix)) => out.node("replace-prefix-match", [prefix]),
        None => {}
    }
}

fn emit_agents(out: &mut Output, filters: &Filters) {
    if filters.agents.is_empty() {
        return;
    }
    out.top_block("agents", |out| {
        for (name, agent, filter) in &filters.agents {
            if out.comments {
                if let AgentDetection::Inferred {
                    patterns_matched, ..
                } = &agent.detection
                {
                    for pattern in patterns_matched {
                        out.comment(&format!("Detected from: {pattern}"));
                    }
                }
            }
            if !filters.used.contains(filter) {
                out.note(name, format!(
                    "No route uses agent {name}, so it is never called. Add the filter {filter} to the routes it is for"
                ));
            }
            // What the source asks of the agent is for the agent's own
            // configuration; Zentinel only needs to know how to reach it.
            for found in agent_settings(&agent.config) {
                out.note(name, format!("Configure agent {name} itself with {found}"));
            }

            let (socket, timeout, _) = agent_connection(&agent.config);
            out.block(format!("agent {}", quote(name)), |out| {
                out.node("type", [agent.agent_type.to_string()]);
                out.line(format!(
                    "unix-socket path={}",
                    quote(&socket.display().to_string())
                ));
                if let Some(timeout) = timeout.filter(|t| *t > 0) {
                    out.line(format!("timeout-ms {timeout}"));
                }
            });
        }
    });
}

/// Socket, timeout and failure mode of an agent
fn agent_connection(config: &AgentConfig) -> (&std::path::Path, Option<u64>, FailureMode) {
    match config {
        AgentConfig::Waf(c) => (&c.socket_path, c.timeout_ms, c.failure_mode),
        AgentConfig::Auth(c) => (&c.socket_path, c.timeout_ms, c.failure_mode),
        AgentConfig::RateLimit(c) => (&c.socket_path, c.timeout_ms, c.failure_mode),
        AgentConfig::Custom(c) => (&c.socket_path, c.timeout_ms, c.failure_mode),
    }
}

fn agent_settings(config: &AgentConfig) -> Vec<String> {
    match config {
        AgentConfig::Auth(AuthAgentConfig {
            type_config:
                AuthTypeConfig::Basic {
                    realm,
                    htpasswd_path,
                },
            ..
        }) => {
            let realm = realm.iter().map(|r| format!("the realm {r}"));
            let users = htpasswd_path
                .iter()
                .map(|p| format!("the user file {}", p.display()));
            realm.chain(users).collect()
        }
        AgentConfig::RateLimit(rate) => rate
            .limits
            .iter()
            .map(|limit| {
                let burst = limit
                    .burst
                    .map(|b| format!(", burst {b}"))
                    .unwrap_or_default();
                format!(
                    "the limit {}: {} requests per {} ms{burst}",
                    limit.name, limit.rate, limit.period_ms
                )
            })
            .collect(),
        AgentConfig::Waf(waf) => waf
            .extracted_rules
            .iter()
            .map(|rule| {
                format!(
                    "the rule {:?} {} ({:?})",
                    rule.rule_type, rule.pattern, rule.action
                )
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn emit_limits(out: &mut Output, limits: &LimitsConfig) {
    out.top_block("limits", |out| {
        if let Some(size) = limits.max_header_size {
            out.line(format!("max-header-size {size}"));
        }
        if let Some(count) = limits.max_header_count {
            out.line(format!("max-header-count {count}"));
        }
        if let Some(size) = limits.max_body_size {
            out.line(format!("max-body-size {size}"));
        }
    });
}

fn emit_cache(out: &mut Output, cache: &CacheConfig) {
    out.top_block("cache", |out| {
        out.line(format!("enabled #{}", cache.enabled));
        let backend = match cache.backend {
            CacheBackend::Memory => "memory",
            CacheBackend::Disk => "disk",
            CacheBackend::Hybrid => "hybrid",
        };
        out.node("backend", [backend]);
        if let Some(size) = cache.max_size {
            out.line(format!("max-size {size}"));
        }
    });
}

fn emit_observability(out: &mut Output, obs: &ObservabilityConfig) {
    out.top_block("observability", |out| {
        if let Some(metrics) = &obs.metrics {
            out.block("metrics", |out| {
                out.line(format!("enabled #{}", metrics.enabled));
                if let Some(address) = &metrics.address {
                    out.node("address", [address]);
                }
                if let Some(path) = &metrics.path {
                    out.node("path", [path]);
                }
            });
        }
        if obs.logging.is_some() {
            out.warn(
                Severity::Info,
                "logging",
                "Log settings are not carried over: the level of Zentinel's own log comes from the RUST_LOG environment variable",
            );
        }
        if let Some(tracing) = &obs.tracing {
            match (&tracing.backend, &tracing.endpoint) {
                (Some(backend), Some(endpoint)) => out.block("tracing", |out| {
                    out.line(format!("enabled #{}", tracing.enabled));
                    out.block(format!("backend {}", quote(backend)), |out| {
                        out.node("endpoint", [endpoint]);
                    });
                }),
                _ => out.note(
                    "tracing",
                    "Tracing is left out: Zentinel needs a backend and its endpoint",
                ),
            }
        }
    });
}

fn is_line_break(c: char) -> bool {
    matches!(
        c,
        '\n' | '\r' | '\u{85}' | '\u{0b}' | '\u{0c}' | '\u{2028}' | '\u{2029}'
    )
}

/// A quoted KDL string
fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() || is_line_break(c) => {
                write!(out, "\\u{{{:x}}}", c as u32).unwrap();
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strings_are_escaped() {
        assert_eq!(quote("hello"), "\"hello\"");
        assert_eq!(quote("a\nb"), "\"a\\nb\"");
        assert_eq!(quote("say \"hi\""), "\"say \\\"hi\\\"\"");
        assert_eq!(quote(r"^/index\.php$"), r#""^/index\\.php$""#);
        assert_eq!(quote("\u{2028}\u{7}"), "\"\\u{2028}\\u{7}\"");
    }
}
