//! The output is checked by the program it is for: Zentinel's own loader must
//! accept it, and its lint must find no setting that would be ignored.

use std::path::PathBuf;
use zentinel_common::types::Priority;
use zentinel_config::validate::{unknown_keys::check_unknown_keys, ValidationResult};
use zentinel_config::{BuiltinHandler, Config, Filter, MatchCondition, RouteConfig};
use zentinel_convert::emitter::KdlEmitter;
use zentinel_convert::ir::{Filter as SourceFilter, *};
use zentinel_convert::{convert, AgentMode, ConvertOptions};

/// Load KDL as Zentinel does. The directories of sockets and static files have
/// to exist for that, so those of the fixtures are replaced.
fn load(kdl: &str) -> Config {
    let directory = std::env::temp_dir();
    let kdl = kdl
        .replace("/run/zentinel/", &format!("{}/", directory.display()))
        .replace("/var/www/html", &directory.display().to_string());
    let config = Config::from_kdl(&kdl).unwrap_or_else(|e| panic!("{e:#}\n{kdl}"));
    config.validate().unwrap_or_else(|e| panic!("{e:#}\n{kdl}"));

    let mut lint = ValidationResult::new();
    check_unknown_keys(&kdl, &mut lint);
    let ignored: Vec<_> = lint.warnings.iter().map(|w| &w.message).collect();
    assert!(ignored.is_empty(), "{ignored:#?}\n{kdl}");
    config
}

fn converted(fixture: &str, agent_mode: AgentMode) -> (Config, ConversionResult) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture);
    let options = ConvertOptions {
        agent_mode,
        ..Default::default()
    };
    let result = convert(&path, options).unwrap_or_else(|e| panic!("{fixture}: {e}"));
    (load(&result.kdl_output), result)
}

fn hard(fixture: &str) -> (Config, String) {
    let (config, result) = converted(&format!("untranslatable/{fixture}"), AgentMode::Suggest);
    (config, result.kdl_output)
}

fn route<'a>(config: &'a Config, id: &str) -> &'a RouteConfig {
    config
        .routes
        .iter()
        .find(|r| r.id == id)
        .unwrap_or_else(|| panic!("no route {id}"))
}

fn upstreams_in_use(config: &Config) -> Vec<&str> {
    config
        .routes
        .iter()
        .filter_map(|r| r.upstream.as_deref())
        .collect()
}

#[test]
fn every_fixture_loads() {
    for fixture in [
        "nginx/basic.conf",
        "nginx/with_includes.conf",
        "haproxy/basic.cfg",
        "traefik/basic.yaml",
        "caddy/Caddyfile",
        "envoy/basic.yaml",
    ] {
        for mode in [AgentMode::Suggest, AgentMode::Auto, AgentMode::None] {
            let (config, _) = converted(fixture, mode);
            assert!(!config.routes.is_empty(), "{fixture}");
        }
    }
}

#[test]
fn nginx_without_an_equivalent() {
    let (config, kdl) = hard("nginx.conf");
    let not_found = Some(BuiltinHandler::NotFound);

    // Refusals stay refusals, also where the condition cannot be checked.
    let refused: Vec<_> = config
        .routes
        .iter()
        .filter(|r| r.builtin_handler == not_found)
        .map(|r| r.id.as_str())
        .collect();
    assert_eq!(refused.len(), 5, "{refused:?}\n{kdl}");
    assert_eq!(route(&config, "route_dynamic").builtin_handler, not_found);
    assert_eq!(route(&config, "route_nothing").builtin_handler, not_found);
    // A served location with a regex Zentinel cannot compile is left out.
    assert!(!config.routes.iter().any(|r| r.id == "route_private__y"));
    // One that refuses is widened, and nothing may take its requests.
    let widened = route(&config, "route_public__x");
    assert_eq!(widened.priority, Priority::CRITICAL);

    assert!(matches!(
        &config.filters["route_old-redirect"].filter,
        Filter::Redirect(r) if r.hostname.as_deref() == Some("new.example.com") && r.path.is_none()
    ));
    assert!(matches!(
        &config.filters["route_strip-rewrite"].filter,
        Filter::UrlRewrite(_)
    ));
    assert!(route(&config, "route_item").filters.is_empty());

    // Not contacted in the clear, and no backup target in rotation.
    assert!(config.upstreams["api.example.net"].tls.is_some());
    let targets = &config.upstreams["app"].targets;
    assert_eq!(targets.len(), 1);
    assert_eq!(targets[0].address, "10.0.0.1:80");

    // `https://$host$request_uri` for a host that is also served over https
    // would never end.
    let org: Vec<_> = config
        .routes
        .iter()
        .filter(|r| {
            r.matches
                .iter()
                .any(|m| matches!(m, MatchCondition::Host(h) if h == "example.org"))
        })
        .collect();
    assert_eq!(org.len(), 1);
    assert_eq!(org[0].upstream.as_deref(), Some("app"));
}

#[test]
fn haproxy_conditions_are_not_dropped() {
    let (config, kdl) = hard("haproxy.cfg");
    // Every way to the internal backend has a condition Zentinel cannot check.
    assert!(!upstreams_in_use(&config).contains(&"internal"), "{kdl}");
    // /v1 and /v2 are two routes, "or" makes two more.
    let api = upstreams_in_use(&config);
    assert_eq!(api.iter().filter(|u| **u == "api").count(), 4, "{kdl}");
}

#[test]
fn traefik_conditions_are_not_dropped() {
    let (config, kdl) = hard("traefik.yaml");
    let used = upstreams_in_use(&config);
    // Of `/x || ClientIP` in parentheses nothing is guessed.
    assert!(!used.contains(&"internal"), "{kdl}");
    assert_eq!(used, ["site"; 3], "{kdl}");
}

#[test]
fn caddy_conditions_are_not_dropped() {
    let (config, kdl) = hard("Caddyfile");
    let internal: Vec<_> = config
        .routes
        .iter()
        .filter(|r| {
            r.matches
                .iter()
                .any(|m| matches!(m, MatchCondition::Host(h) if h == "internal.example.com"))
        })
        .collect();
    assert_eq!(internal.len(), 1, "{kdl}");
    assert_eq!(internal[0].builtin_handler, Some(BuiltinHandler::NotFound));

    // The site is behind forward_auth, and so is each of its routes.
    for r in config.routes.iter().filter(|r| r.id != internal[0].id) {
        assert_eq!(
            r.filters.first().map(String::as_str),
            Some("forward-auth"),
            "{}\n{kdl}",
            r.id
        );
    }
}

/// Which routes are closed, by name
fn closed(fixture: &str, mode: AgentMode) -> (Config, Vec<String>) {
    let (config, _) = converted(&format!("access/{fixture}"), mode);
    let mut closed: Vec<_> = config
        .routes
        .iter()
        .filter(|r| r.builtin_handler == Some(BuiltinHandler::NotFound))
        .map(|r| r.id.clone())
        .collect();
    closed.sort();
    (config, closed)
}

fn conditions(config: &Config, id: &str) -> String {
    format!("{:?}", route(config, id).matches)
}

#[test]
fn nginx_access_rules_close_routes() {
    let (config, names) = closed("nginx.conf", AgentMode::Suggest);
    let expected = [
        "route_certs",
        "route_ht",
        "route_inner",
        "route_key",
        "route_office",
        "route_post",
        "route_user",
        "route_user-siblings",
    ];
    assert_eq!(names, expected);
    // /office2 is behind the rule as well.
    assert!(conditions(&config, "route_office").contains("PathRegex(\"^/office\")"));
    // A regex here would take the requests of /user/open/.
    assert!(conditions(&config, "route_user").contains("PathPrefix(\"/user\")"));
    assert!(conditions(&config, "route_user-siblings").contains("^/user[^/]"));
    assert!(route(&config, "route_user_open").upstream.is_some());
    assert!(route(&config, "route_").upstream.is_some());

    // With an agent on the route there is a check, so the route can serve.
    let (config, names) = closed("nginx.conf", AgentMode::Auto);
    assert!(!names.contains(&"route_user".to_string()), "{names:?}");
    assert_eq!(route(&config, "route_user").filters, ["auth-agent"]);
    // Who the client is says nothing about its address.
    assert!(names.contains(&"route_office".to_string()), "{names:?}");
}

#[test]
fn haproxy_access_rules_refuse() {
    let (config, names) = closed("haproxy.cfg", AgentMode::Suggest);
    let expected = [
        "closed_route_0",
        "refuse-11",
        "refuse-9",
        "refuse-9-2",
        "web_route_0",
    ];
    assert_eq!(names, expected);
    // Both definitions of the ACL count, and so does its -i.
    assert!(conditions(&config, "refuse-9").contains("(?i)^/admin"));
    assert!(conditions(&config, "refuse-9-2").contains("^/mgmt"));
    assert_eq!(route(&config, "refuse-9").priority, Priority::CRITICAL);
    // A rate limit is not a rule about who may enter.
    assert!(route(&config, "web_default").upstream.is_some());
}

#[test]
fn caddy_access_rules_close_routes() {
    let (config, names) = closed("Caddyfile", AgentMode::Suggest);
    assert_eq!(names.len(), 6, "{names:?}");
    let open: Vec<_> = config
        .routes
        .iter()
        .filter(|r| r.upstream.is_some())
        .collect();
    assert_eq!(open.len(), 3);
    assert_eq!(open[0].filters, ["basicauth"]);
    assert!(conditions(&config, &open[1].id).contains("b.example"));
}

#[test]
fn traefik_access_rules_close_routes() {
    let (config, names) = closed("traefik.yaml", AgentMode::Suggest);
    assert_eq!(names, ["b", "d", "e", "f", "i"]);
    // Options that let clients without a certificate in close nothing.
    assert!(route(&config, "g").upstream.is_some());
    assert!(route(&config, "h").upstream.is_some());
    assert_eq!(route(&config, "a").filters, ["allow-waf"]);
    assert_eq!(route(&config, "c").filters, ["basic-auth"]);
}

#[test]
fn envoy_access_rules_close_routes() {
    let (config, names) = closed("envoy.yaml", AgentMode::Suggest);
    assert_eq!(names, ["certs-0", "office-0", "v-0"]);
    assert!(route(&config, "optional-0").upstream.is_some());
}

/// What no parser produces today is still written so that Zentinel reads it.
#[test]
fn every_part_of_the_representation_loads() {
    let mut config = ZentinelConfig {
        system: SystemConfig {
            worker_threads: Some(2),
            max_connections: Some(10),
            graceful_shutdown_secs: Some(5),
        },
        limits: Some(LimitsConfig {
            max_header_size: Some(8192),
            max_header_count: Some(50),
            max_body_size: Some(1_048_576),
        }),
        cache: Some(CacheConfig {
            enabled: true,
            backend: CacheBackend::Memory,
            max_size: Some(1_048_576),
        }),
        observability: Some(ObservabilityConfig {
            metrics: Some(MetricsConfig {
                enabled: true,
                address: Some("127.0.0.1:9090".into()),
                path: Some("/metrics".into()),
            }),
            logging: Some(LoggingConfig {
                level: Some("info".into()),
                format: Some("json".into()),
                access_log: None,
            }),
            tracing: Some(TracingConfig {
                enabled: true,
                backend: Some("otlp".into()),
                endpoint: Some("http://127.0.0.1:4317".into()),
            }),
        }),
        ..Default::default()
    };
    config.listeners.push(Listener {
        name: "tls".into(),
        bind: BindAddress::Multiple(vec!["0.0.0.0:443".into(), "0.0.0.0:8443".into()]),
        protocol: Protocol::Http,
        tls: Some(TlsConfig {
            min_version: Some(TlsVersion::Tls10),
            max_version: Some(TlsVersion::Tls13),
            client_auth: Some(ClientAuth {
                required: true,
                ca_path: "/etc/ca.pem".into(),
            }),
            ..Default::default()
        }),
        ..Default::default()
    });
    config.upstreams.insert(
        "a \"quoted\" name".into(),
        Upstream {
            endpoints: vec!["https://10.0.0.1".into()],
            health_check: Some(HealthCheck {
                check_type: HealthCheckType::Grpc {
                    service: Some("svc".into()),
                },
                interval_ms: 1500,
                timeout_ms: 1,
                ..Default::default()
            }),
            connection_pool: Some(ConnectionPool {
                max_connections: Some(1),
                max_idle: Some(1),
                idle_timeout_ms: Some(100),
            }),
            ..Default::default()
        },
    );
    let set = |name: &str, value: &str, operation| HeaderOperation {
        name: name.into(),
        value: value.into(),
        operation,
    };
    for (name, body) in [
        (
            "h",
            FilterConfig::Headers(HeadersFilterConfig {
                request_add: vec![
                    set("X-A", "1", HeaderOperationType::Set),
                    set("x-a", "line\nbreak \\d", HeaderOperationType::Set),
                ],
                response_add: vec![
                    set("X-B", "1", HeaderOperationType::Add),
                    set("X-B", "2", HeaderOperationType::Add),
                ],
                response_remove: vec!["Server".into()],
                ..Default::default()
            }),
        ),
        ("cors", FilterConfig::Cors(CorsFilterConfig::default())),
        ("log", FilterConfig::Logging(LoggingFilterConfig::default())),
    ] {
        let filter = SourceFilter {
            name: name.into(),
            config: body,
            ..Default::default()
        };
        config.filters.insert(name.into(), filter);
    }
    for matchers in [
        vec![],
        vec![RouteMatcher::Query(QueryMatch {
            name: "q".into(),
            pattern: "\\d".into(),
            regex: false,
        })],
        vec![RouteMatcher::Path(PathMatch {
            pattern: "/a*/b.txt".into(),
            match_type: PathMatchType::Glob,
        })],
    ] {
        config.routes.push(Route {
            name: "same name".into(),
            matchers,
            action: RouteAction::Forward {
                upstream: "a \"quoted\" name".into(),
                path_rewrite: None,
                host_rewrite: Some("origin.example".into()),
                timeout_ms: Some(1),
            },
            middleware: vec!["h".into(), "cors".into(), "log".into(), "missing".into()],
            metadata: RouteMetadata {
                description: Some("two\nlines".into()),
                ..Default::default()
            },
            ..Default::default()
        });
    }

    let (kdl, warnings) = KdlEmitter::default().emit_with_warnings(&config).unwrap();
    let loaded = load(&kdl);
    assert_eq!(loaded.listeners.len(), 2);
    assert_eq!(loaded.routes.len(), 3);
    assert_eq!(loaded.routes[0].filters.len(), 4, "{kdl}");
    assert_eq!(loaded.routes[0].policies.timeout_secs, Some(1));
    assert!(warnings.iter().any(|w| w.message.contains("cors")));

    // Nothing at all is still a configuration.
    load(
        &KdlEmitter::default()
            .emit(&ZentinelConfig::default())
            .unwrap(),
    );
}
