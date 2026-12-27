//! HAProxy to IR mapping

use super::{HAProxyConfig, Section, SectionType};
use crate::ir::*;
use crate::parsers::{ParseContext, ParseError, ParseOutput};
use std::collections::{hash_map::Entry, HashMap};

/// Convert HAProxy config AST to Zentinel IR
pub fn map_haproxy_to_ir(config: HAProxyConfig, _ctx: &ParseContext) -> Result<ParseOutput, ParseError> {
    let mut zentinel_config = ZentinelConfig::default();
    let mut diagnostics = Diagnostics::default();

    // Process global section
    if let Some(global) = &config.global {
        process_global(global, &mut zentinel_config, &mut diagnostics);
    }

    // Process defaults section
    let defaults = config.defaults.as_ref();

    // Process backends first to have upstreams ready
    for backend in &config.backends {
        if let Some(name) = &backend.name {
            let upstream = process_backend(backend, defaults, &mut diagnostics);
            zentinel_config.upstreams.insert(name.clone(), upstream);
        }
    }

    // Process frontends
    for frontend in &config.frontends {
        let acls = acls_of(frontend, defaults);

        // Create listeners and routes
        let first = zentinel_config.routes.len();
        process_frontend(frontend, defaults, &acls, &mut zentinel_config, &mut diagnostics)?;
        let routes = first..zentinel_config.routes.len();
        apply_access_rules(frontend, defaults, routes, &mut zentinel_config, &mut diagnostics);
    }

    // Process listen sections (combined frontend + backend)
    for listen in &config.listens {
        let acls = acls_of(listen, defaults);
        let first = zentinel_config.routes.len();
        process_listen(listen, defaults, &acls, &mut zentinel_config, &mut diagnostics)?;
        let routes = first..zentinel_config.routes.len();
        apply_access_rules(listen, defaults, routes, &mut zentinel_config, &mut diagnostics);
    }

    // The rules of a backend are for every route that leads to it
    for backend in &config.backends {
        let routes: Vec<_> = (0..zentinel_config.routes.len())
            .filter(|at| {
                matches!(&zentinel_config.routes[*at].action, RouteAction::Forward { upstream, .. }
                    if Some(upstream) == backend.name.as_ref())
            })
            .collect();
        apply_access_rules(backend, None, routes, &mut zentinel_config, &mut diagnostics);
    }

    Ok(ParseOutput {
        config: zentinel_config,
        diagnostics,
    })
}

/// Temporary ACL definition storage
#[derive(Debug, Clone)]
struct AclDefinition {
    name: String,
    acl_type: String,
    patterns: Vec<String>,
    ignore_case: bool,
    /// Several definitions that are not one list of values
    mixed: bool,
}

impl AclDefinition {
    /// Read `<criterion> [flags] <value> ...`
    fn parse(name: &str, words: &[String]) -> Self {
        let mut patterns = words.get(1..).unwrap_or_default();
        // Letter case: hosts never depend on it, and for the rest matching it
        // exactly only makes the condition narrower.
        let mut ignore_case = false;
        while patterns.first().is_some_and(|w| w == "-i" || w == "--") {
            ignore_case |= patterns[0] == "-i";
            patterns = &patterns[1..];
        }
        Self {
            name: name.to_string(),
            acl_type: words.first().cloned().unwrap_or_default(),
            patterns: patterns.to_vec(),
            ignore_case,
            mixed: false,
        }
    }

    /// Add another definition of the same name; either may match
    fn or(&mut self, other: Self) {
        let flags = |acl: &Self| acl.patterns.first().is_none_or(|p| p.starts_with('-'));
        if self.acl_type != other.acl_type || flags(self) || flags(&other) {
            self.patterns = [
                &self.patterns[..],
                &["or".to_string(), other.acl_type],
                &other.patterns[..],
            ]
            .concat();
            self.mixed = true;
        } else {
            self.patterns.extend(other.patterns);
        }
        self.ignore_case |= other.ignore_case;
    }

    /// Whether it counts requests: a limit, not a rule about who may enter
    fn is_rate(&self) -> bool {
        !self.mixed
            && ["_rate", "_cnt", "_cur", "gpc"]
                .iter()
                .any(|counter| self.acl_type.contains(counter))
    }
}

/// The ACLs a section can use
fn acls_of(section: &Section, defaults: Option<&Section>) -> HashMap<String, AclDefinition> {
    let mut acls = HashMap::new();
    for section in defaults.into_iter().chain([section]) {
        collect_acls(section, &mut acls);
    }
    acls
}

/// Collect ACL definitions from a section
fn collect_acls(section: &Section, acls: &mut HashMap<String, AclDefinition>) {
    for directive in section.find_all_directives("acl") {
        if directive.args.len() >= 2 {
            let name = directive.args[0].clone();
            let acl = AclDefinition::parse(&name, &directive.args[1..]);
            match acls.entry(name) {
                Entry::Occupied(mut known) => known.get_mut().or(acl),
                Entry::Vacant(free) => {
                    free.insert(acl);
                }
            }
        }
    }
}

/// Rules that refuse requests, for the given routes.
///
/// A rule about paths, hosts or methods becomes a route that refuses. Any other
/// closes the routes, because without the rule they would be open.
fn apply_access_rules(
    section: &Section,
    defaults: Option<&Section>,
    routes: impl IntoIterator<Item = usize>,
    config: &mut ZentinelConfig,
    diagnostics: &mut Diagnostics,
) {
    let routes: Vec<usize> = routes.into_iter().collect();
    if routes.is_empty() {
        return;
    }
    let acls = acls_of(section, defaults);
    let directives = defaults.into_iter().chain([section]).flat_map(|s| &s.directives);
    for directive in directives {
        let word = |at: usize| directive.arg(at).unwrap_or_default();
        let auth = directive.name == "http-request" && word(0) == "auth";
        let status = directive.args.iter().position(|a| a == "status");
        let refuses = match directive.name.as_str() {
            "http-request" => match word(0) {
                "auth" | "deny" | "reject" | "silent-drop" | "tarpit" => true,
                "return" => status
                    .and_then(|at| word(at + 1).parse::<u16>().ok())
                    .is_some_and(|status| status >= 400),
                _ => false,
            },
            "tcp-request" => directive.has_arg("reject"),
            "block" => true,
            "bind" => directive.args.windows(2).any(|w| w == ["verify", "required"]),
            _ => false,
        };
        if !refuses {
            continue;
        }

        let rule = format!("{} {}", directive.name, directive.args_str());
        let access = match directive.name.as_str() {
            "bind" => AccessRule::client_certificate(rule),
            _ => AccessRule { rule, auth },
        };
        let condition = directive.args.iter().position(|a| a == "if" || a == "unless");
        let alternatives = match condition {
            Some(at) => split_condition(&directive.args[at + 1..], &acls),
            None => vec![Vec::new()],
        };
        let unless = condition.is_some_and(|at| word(at) == "unless");

        let mut limits_rate = true;
        for atoms in &alternatives {
            if atoms.iter().any(|atom| atom.rate) {
                continue;
            }
            limits_rate = false;
            let known: Vec<_> = atoms.iter().filter_map(Atom::at_least).collect();
            if unless || known.is_empty() {
                for at in &routes {
                    config.routes[*at].protect(&access);
                }
                continue;
            }
            let mut matchers = known;
            if matchers.len() < atoms.len() {
                matchers.push(RouteMatcher::Unsupported {
                    description: access.rule.clone(),
                });
            }
            let mut guard = Route {
                name: format!("refuse-{}", directive.location.line),
                priority: Some(100),
                matchers,
                action: RouteAction::FixedResponse {
                    status_code: if auth { 401 } else { 403 },
                    body: None,
                    headers: Vec::new(),
                },
                source: Some(directive.location.clone()),
                ..Default::default()
            };
            guard.metadata.description = Some(match auth {
                true => format!("{}: remove this route once an agent checks that", access.rule),
                false => access.rule.clone(),
            });
            config.routes.push(guard);
        }

        let reason = format!("{} detected", access.rule);
        let (agent_type, confidence) = match (limits_rate, auth) {
            (true, _) => (AgentType::RateLimit, Confidence::Medium),
            (_, true) => (AgentType::Auth, Confidence::High),
            _ => (AgentType::Waf, Confidence::Medium),
        };
        diagnostics.agent_suggestions.push(AgentSuggestion {
            agent_type,
            confidence,
            reason,
            source_locations: vec![directive.location.clone()],
            ..Default::default()
        });
        if limits_rate {
            diagnostics.warnings.push(ConversionWarning {
                severity: Severity::Warning,
                source_location: Some(directive.location.clone()),
                source_directive: access.rule,
                message: "This limit is not converted: requests are not limited".to_string(),
                suggestion: Some("Add a rate limit agent".to_string()),
            });
        }
    }
}

/// Process global section
fn process_global(global: &Section, config: &mut ZentinelConfig, diagnostics: &mut Diagnostics) {
    for directive in &global.directives {
        match directive.name.as_str() {
            "maxconn" => {
                if let Some(val) = directive.first_arg() {
                    config.system.max_connections = val.parse().ok();
                }
            }
            "nbproc" | "nbthread" => {
                if let Some(val) = directive.first_arg() {
                    config.system.worker_threads = val.parse().ok();
                }
            }
            _ => {}
        }
    }

    diagnostics.converted.push(ConvertedItem {
        item_type: "global".to_string(),
        name: "global".to_string(),
        source_location: Some(global.location.clone()),
    });
}

/// Process a backend section into an Upstream
fn process_backend(
    backend: &Section,
    defaults: Option<&Section>,
    diagnostics: &mut Diagnostics,
) -> Upstream {
    let name = backend.name.clone().unwrap_or_else(|| "default".to_string());
    let mut upstream = Upstream {
        name: name.clone(),
        source: Some(backend.location.clone()),
        ..Default::default()
    };

    // Get mode from defaults or backend
    let _mode = backend
        .find_directive("mode")
        .or_else(|| defaults.and_then(|d| d.find_directive("mode")))
        .and_then(|d| d.first_arg())
        .unwrap_or("http");

    for directive in &backend.directives {
        match directive.name.as_str() {
            "server" => {
                if let Some(endpoint) = parse_server_directive(directive) {
                    upstream.endpoints.push(endpoint);
                }
            }
            "balance" => {
                upstream.load_balancing = parse_balance_algorithm(directive.first_arg());
            }
            "option httpchk" | "http-check" => {
                // Health check configuration
                let path = directive.arg(1).unwrap_or("/").to_string();
                upstream.health_check = Some(HealthCheck {
                    check_type: HealthCheckType::Http {
                        path,
                        expected_status: vec![200],
                    },
                    ..Default::default()
                });
            }
            _ => {}
        }
    }

    // Apply default timeouts
    if let Some(defaults) = defaults {
        if let Some(timeout) = defaults.find_directive("timeout server") {
            if let Some(ms) = parse_haproxy_time(timeout.first_arg()) {
                upstream.timeouts = Some(UpstreamTimeouts {
                    request_ms: Some(ms),
                    ..Default::default()
                });
            }
        }
        if let Some(timeout) = defaults.find_directive("timeout connect") {
            if let Some(ms) = parse_haproxy_time(timeout.first_arg()) {
                let timeouts = upstream.timeouts.get_or_insert(UpstreamTimeouts::default());
                timeouts.connect_ms = Some(ms);
            }
        }
    }

    diagnostics.converted.push(ConvertedItem {
        item_type: "backend".to_string(),
        name,
        source_location: Some(backend.location.clone()),
    });

    upstream
}

/// Parse a server directive into an Endpoint
fn parse_server_directive(directive: &super::Directive) -> Option<Endpoint> {
    if directive.args.len() < 2 {
        return None;
    }

    let _name = &directive.args[0];
    let address = &directive.args[1];

    let mut endpoint = Endpoint {
        address: address.clone(),
        ..Default::default()
    };

    // Parse additional options
    let mut i = 2;
    while i < directive.args.len() {
        match directive.args[i].as_str() {
            "weight" => {
                if let Some(w) = directive.args.get(i + 1) {
                    endpoint.weight = w.parse().ok();
                    i += 1;
                }
            }
            "backup" => {
                endpoint.backup = true;
            }
            "maxconn" => {
                if let Some(m) = directive.args.get(i + 1) {
                    endpoint.max_connections = m.parse().ok();
                    i += 1;
                }
            }
            "check" => {
                // Health check enabled (handled at backend level)
            }
            _ => {}
        }
        i += 1;
    }

    Some(endpoint)
}

/// Parse balance algorithm
fn parse_balance_algorithm(algo: Option<&str>) -> LoadBalancing {
    match algo {
        Some("roundrobin") => LoadBalancing::RoundRobin,
        Some("leastconn") => LoadBalancing::LeastConnections,
        Some("source") => LoadBalancing::IpHash,
        Some("random") => LoadBalancing::Random,
        Some("uri") => LoadBalancing::ConsistentHash { key: "uri".to_string() },
        Some("hdr") => LoadBalancing::ConsistentHash { key: "header".to_string() },
        _ => LoadBalancing::RoundRobin,
    }
}

/// Process a frontend section
fn process_frontend(
    frontend: &Section,
    defaults: Option<&Section>,
    acls: &HashMap<String, AclDefinition>,
    config: &mut ZentinelConfig,
    diagnostics: &mut Diagnostics,
) -> Result<(), ParseError> {
    let frontend_name = frontend.name.clone().unwrap_or_else(|| "frontend".to_string());

    // Create listener from bind directives
    for bind in frontend.find_all_directives("bind") {
        if let Some(addr) = bind.first_arg() {
            let listener = create_listener_from_bind(&frontend_name, addr, bind, defaults);
            config.listeners.push(listener);
        }
    }

    // Process routing rules (use_backend with ACL conditions)
    let mut route_index = 0;
    for directive in &frontend.directives {
        match directive.name.as_str() {
            "use_backend" => {
                if let Some(backend_name) = directive.first_arg() {
                    let route = create_route_from_use_backend(
                        &frontend_name,
                        route_index,
                        backend_name,
                        directive,
                        acls,
                        diagnostics,
                    );
                    config.routes.push(route);
                    route_index += 1;
                }
            }
            "default_backend" => {
                if let Some(backend_name) = directive.first_arg() {
                    let route = Route {
                        name: format!("{}_default", frontend_name),
                        priority: Some(-100), // Low priority for default
                        matchers: Vec::new(), // Matches everything
                        action: RouteAction::Forward {
                            upstream: backend_name.to_string(),
                            path_rewrite: None,
                            host_rewrite: None,
                            timeout_ms: None,
                        },
                        source: Some(directive.location.clone()),
                        ..Default::default()
                    };
                    config.routes.push(route);
                }
            }
            "stick-table" => {
                // Rate limiting via stick tables
                diagnostics.agent_suggestions.push(AgentSuggestion {
                    agent_type: AgentType::RateLimit,
                    confidence: Confidence::High,
                    reason: "stick-table (rate limiting) detected".to_string(),
                    source_locations: vec![directive.location.clone()],
                    ..Default::default()
                });
            }
            "rate-limit" => {
                diagnostics.agent_suggestions.push(AgentSuggestion {
                    agent_type: AgentType::RateLimit,
                    confidence: Confidence::High,
                    reason: "rate-limit directive detected".to_string(),
                    source_locations: vec![directive.location.clone()],
                    ..Default::default()
                });
            }
            _ => {}
        }
    }

    diagnostics.converted.push(ConvertedItem {
        item_type: "frontend".to_string(),
        name: frontend_name,
        source_location: Some(frontend.location.clone()),
    });

    Ok(())
}

/// Process a listen section (combined frontend + backend)
fn process_listen(
    listen: &Section,
    defaults: Option<&Section>,
    acls: &HashMap<String, AclDefinition>,
    config: &mut ZentinelConfig,
    diagnostics: &mut Diagnostics,
) -> Result<(), ParseError> {
    let listen_name = listen.name.clone().unwrap_or_else(|| "listen".to_string());

    // Create listener
    for bind in listen.find_all_directives("bind") {
        if let Some(addr) = bind.first_arg() {
            let listener = create_listener_from_bind(&listen_name, addr, bind, defaults);
            config.listeners.push(listener);
        }
    }

    // Create upstream from server directives
    let servers: Vec<_> = listen.find_all_directives("server");
    if !servers.is_empty() {
        let mut upstream = Upstream {
            name: format!("{}_backend", listen_name),
            source: Some(listen.location.clone()),
            ..Default::default()
        };

        for server in servers {
            if let Some(endpoint) = parse_server_directive(server) {
                upstream.endpoints.push(endpoint);
            }
        }

        // Get balance algorithm
        if let Some(balance) = listen.find_directive("balance") {
            upstream.load_balancing = parse_balance_algorithm(balance.first_arg());
        }

        let upstream_name = upstream.name.clone();
        config.upstreams.insert(upstream_name.clone(), upstream);

        // Create default route to this upstream
        let route = Route {
            name: format!("{}_route", listen_name),
            matchers: Vec::new(),
            action: RouteAction::Forward {
                upstream: upstream_name,
                path_rewrite: None,
                host_rewrite: None,
                timeout_ms: None,
            },
            source: Some(listen.location.clone()),
            ..Default::default()
        };
        config.routes.push(route);
    }

    diagnostics.converted.push(ConvertedItem {
        item_type: "listen".to_string(),
        name: listen_name,
        source_location: Some(listen.location.clone()),
    });

    Ok(())
}

/// Create a listener from a bind directive
fn create_listener_from_bind(
    frontend_name: &str,
    addr: &str,
    bind: &super::Directive,
    defaults: Option<&Section>,
) -> Listener {
    let mut listener = Listener {
        name: format!("{}_{}", frontend_name, sanitize_address(addr)),
        bind: BindAddress::Single(normalize_bind_address(addr)),
        source: Some(bind.location.clone()),
        ..Default::default()
    };

    // Check for SSL
    if bind.has_arg("ssl") {
        listener.protocol = Protocol::Https;

        // Look for certificate
        for (i, arg) in bind.args.iter().enumerate() {
            if arg == "crt" {
                if let Some(cert) = bind.args.get(i + 1) {
                    // HAProxy keeps the key in the same file.
                    listener.tls = Some(TlsConfig {
                        cert_path: Some(cert.into()),
                        key_path: Some(cert.into()),
                        ..Default::default()
                    });
                }
            }
        }
    }

    // Apply default timeouts
    if let Some(defaults) = defaults {
        if let Some(timeout) = defaults.find_directive("timeout client") {
            if let Some(ms) = parse_haproxy_time(timeout.first_arg()) {
                listener.options.request_timeout = Some(std::time::Duration::from_millis(ms));
            }
        }
    }

    listener
}

/// Create a route from use_backend directive with ACL conditions
fn create_route_from_use_backend(
    frontend_name: &str,
    index: usize,
    backend_name: &str,
    directive: &super::Directive,
    acls: &HashMap<String, AclDefinition>,
    diagnostics: &mut Diagnostics,
) -> Route {
    let mut route = Route {
        name: format!("{}_route_{}", frontend_name, index),
        action: RouteAction::Forward {
            upstream: backend_name.to_string(),
            path_rewrite: None,
            host_rewrite: None,
            timeout_ms: None,
        },
        source: Some(directive.location.clone()),
        ..Default::default()
    };

    // use_backend backend if acl1 !acl2 or { path_beg /x }
    match directive.args.get(1).map(String::as_str) {
        None => {}
        Some("if") => route.matchers = parse_condition(&directive.args[2..], acls),
        Some(_) => route.matchers.push(RouteMatcher::Unsupported {
            description: directive.args[1..].join(" "),
        }),
    }

    diagnostics.converted.push(ConvertedItem {
        item_type: "route".to_string(),
        name: route.name.clone(),
        source_location: Some(directive.location.clone()),
    });

    route
}

/// One ACL in a condition
struct Atom {
    matcher: RouteMatcher,
    /// It counts requests
    rate: bool,
    ignore_case: bool,
}

impl Atom {
    /// A condition that matches at least the requests this one does, for rules
    /// that refuse. `None` when Zentinel cannot tell.
    fn at_least(&self) -> Option<RouteMatcher> {
        widen(&self.matcher, self.ignore_case)
    }
}

/// See [`Atom::at_least`]. Zentinel takes a header value as a whole.
fn widen(matcher: &RouteMatcher, ignore_case: bool) -> Option<RouteMatcher> {
    match matcher {
        RouteMatcher::Path(path) => {
            Some(RouteMatcher::Path(path.at_least(ignore_case)))
        }
        RouteMatcher::Host(_) | RouteMatcher::Method { .. } => Some(matcher.clone()),
        RouteMatcher::Or { matchers } => {
            let matchers: Option<Vec<_>> = matchers.iter().map(|m| widen(m, ignore_case)).collect();
            matchers.map(|matchers| RouteMatcher::Or { matchers })
        }
        _ => None,
    }
}

/// Convert the condition after `if`: ACLs that must all hold, or, separated by
/// `or`, alternatives
fn parse_condition(words: &[String], acls: &HashMap<String, AclDefinition>) -> Vec<RouteMatcher> {
    let mut alternatives: Vec<Vec<RouteMatcher>> = split_condition(words, acls)
        .into_iter()
        .map(|atoms| atoms.into_iter().map(|atom| atom.matcher).collect())
        .collect();
    if alternatives.len() == 1 {
        return alternatives.remove(0);
    }
    vec![RouteMatcher::Or {
        matchers: alternatives
            .into_iter()
            .map(|matchers| RouteMatcher::And { matchers })
            .collect(),
    }]
}

/// Read a condition as alternatives of ACLs that must all hold
fn split_condition(words: &[String], acls: &HashMap<String, AclDefinition>) -> Vec<Vec<Atom>> {
    let mut alternatives: Vec<Vec<Atom>> = vec![Vec::new()];
    let mut words = words.iter();
    let mut negated = false;
    while let Some(word) = words.next() {
        if word == "or" || word == "||" {
            alternatives.push(Vec::new());
            continue;
        }
        let name = word.trim_start_matches('!');
        negated |= name.len() < word.len();
        if name.is_empty() {
            continue;
        }
        let inline;
        let acl = if name == "{" {
            let words: Vec<String> = words.by_ref().take_while(|w| *w != "}").cloned().collect();
            inline = AclDefinition::parse("{ }", &words);
            Some(&inline)
        } else {
            acls.get(name)
        };
        let matcher = match acl {
            _ if negated => RouteMatcher::Unsupported {
                description: format!("not ACL {name}"),
            },
            Some(acl) => acl_to_matcher(acl),
            None => RouteMatcher::Unsupported {
                description: format!("ACL {name}"),
            },
        };
        alternatives.last_mut().unwrap().push(Atom {
            matcher,
            rate: acl.is_some_and(AclDefinition::is_rate),
            ignore_case: acl.is_some_and(|acl| acl.ignore_case),
        });
        negated = false;
    }
    alternatives
}

/// Convert an ACL definition to a route matcher
fn acl_to_matcher(acl: &AclDefinition) -> RouteMatcher {
    let unsupported = || RouteMatcher::Unsupported {
        description: format!("ACL {}: {} {}", acl.name, acl.acl_type, acl.patterns.join(" ")),
    };
    // Any other flag changes what the values mean.
    if acl.mixed || acl.patterns.is_empty() || acl.patterns[0].starts_with('-') {
        return unsupported();
    }

    let paths = |match_type| RouteMatcher::Or {
        matchers: acl
            .patterns
            .iter()
            .map(|pattern| {
                RouteMatcher::Path(PathMatch {
                    pattern: pattern.clone(),
                    match_type,
                })
            })
            .collect(),
    };
    let (fetch, argument) = match acl.acl_type.split_once('(') {
        Some((fetch, rest)) => (fetch, rest.trim_end_matches(')')),
        None => (acl.acl_type.as_str(), ""),
    };
    match (fetch, argument) {
        ("path_beg", "") => paths(PathMatchType::Prefix),
        ("path", "") => paths(PathMatchType::Exact),
        ("path_reg", "") => paths(PathMatchType::Regex),
        ("hdr" | "req.hdr", name) if name.eq_ignore_ascii_case("host") => {
            RouteMatcher::Host(HostMatch {
                patterns: acl.patterns.clone(),
                exact: false,
            })
        }
        ("hdr" | "req.hdr", name) if !name.is_empty() && !name.contains(',') => RouteMatcher::Or {
            matchers: acl
                .patterns
                .iter()
                .map(|pattern| {
                    RouteMatcher::Header(HeaderMatch {
                        name: name.to_string(),
                        pattern: pattern.clone(),
                        regex: false,
                    })
                })
                .collect(),
        },
        ("src", "") => RouteMatcher::SourceIp(IpMatch {
            cidrs: acl.patterns.clone(),
            allow: true,
        }),
        ("method", "") => {
            let methods: Option<Vec<_>> = acl
                .patterns
                .iter()
                .map(|method| match method.to_uppercase().as_str() {
                    "GET" => Some(HttpMethod::Get),
                    "POST" => Some(HttpMethod::Post),
                    "PUT" => Some(HttpMethod::Put),
                    "DELETE" => Some(HttpMethod::Delete),
                    "PATCH" => Some(HttpMethod::Patch),
                    "HEAD" => Some(HttpMethod::Head),
                    "OPTIONS" => Some(HttpMethod::Options),
                    _ => None,
                })
                .collect();
            methods.map_or_else(unsupported, |methods| RouteMatcher::Method { methods })
        }
        _ => unsupported(),
    }
}

/// Normalize bind address
fn normalize_bind_address(addr: &str) -> String {
    // Handle *:port format
    if addr.starts_with('*') {
        return addr.replace('*', "0.0.0.0");
    }
    // Handle just port number
    if addr.parse::<u16>().is_ok() {
        return format!("0.0.0.0:{}", addr);
    }
    addr.to_string()
}

/// Sanitize address for use in names
fn sanitize_address(addr: &str) -> String {
    addr.chars()
        .map(|c| if c.is_alphanumeric() { c } else { '_' })
        .collect::<String>()
        .trim_matches('_')
        .to_string()
}

/// Parse HAProxy time format (e.g., "5000ms", "5s", "1m")
fn parse_haproxy_time(s: Option<&str>) -> Option<u64> {
    let s = s?.trim();
    if s.ends_with("ms") {
        s[..s.len() - 2].parse().ok()
    } else if s.ends_with('s') {
        s[..s.len() - 1].parse::<u64>().ok().map(|v| v * 1000)
    } else if s.ends_with('m') {
        s[..s.len() - 1].parse::<u64>().ok().map(|v| v * 60 * 1000)
    } else if s.ends_with('h') {
        s[..s.len() - 1].parse::<u64>().ok().map(|v| v * 60 * 60 * 1000)
    } else {
        // Assume milliseconds
        s.parse().ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_haproxy_time() {
        assert_eq!(parse_haproxy_time(Some("5000ms")), Some(5000));
        assert_eq!(parse_haproxy_time(Some("5s")), Some(5000));
        assert_eq!(parse_haproxy_time(Some("1m")), Some(60000));
        assert_eq!(parse_haproxy_time(Some("5000")), Some(5000));
    }

    #[test]
    fn conditions_are_never_dropped() {
        let words = |s: &str| -> Vec<String> { s.split_whitespace().map(String::from).collect() };
        let mut acls = HashMap::new();
        for (name, acl) in [
            ("api", "hdr(host) -i api.example.com www.example.com"),
            ("office", "src 10.0.0.0/8"),
            ("file", "src -f /etc/list"),
        ] {
            acls.insert(name.to_string(), AclDefinition::parse(name, &words(acl)));
        }
        let read = |s: &str| parse_condition(&words(s), &acls);

        assert!(matches!(&read("api")[..], [RouteMatcher::Host(h)]
            if h.patterns == ["api.example.com", "www.example.com"]));
        assert!(matches!(&read("api office")[..],
            [RouteMatcher::Host(_), RouteMatcher::SourceIp(_)]));
        for condition in ["!office", "! office", "missing", "file", "{ path_end .php }"] {
            assert!(
                matches!(&read(condition)[..], [RouteMatcher::Unsupported { .. }]),
                "{condition}"
            );
        }
        assert!(matches!(&read("api or { path_beg /api }")[..],
            [RouteMatcher::Or { matchers }] if matchers.len() == 2));
    }

    #[test]
    fn test_normalize_bind_address() {
        assert_eq!(normalize_bind_address("*:80"), "0.0.0.0:80");
        assert_eq!(normalize_bind_address("80"), "0.0.0.0:80");
        assert_eq!(normalize_bind_address("192.168.1.1:8080"), "192.168.1.1:8080");
    }

    #[test]
    fn test_parse_balance_algorithm() {
        assert!(matches!(parse_balance_algorithm(Some("roundrobin")), LoadBalancing::RoundRobin));
        assert!(matches!(parse_balance_algorithm(Some("leastconn")), LoadBalancing::LeastConnections));
        assert!(matches!(parse_balance_algorithm(Some("source")), LoadBalancing::IpHash));
    }
}
