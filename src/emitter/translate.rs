//! Translation of source concepts into the ones Zentinel has.
//!
//! The intermediate representation can describe things Zentinel's
//! configuration cannot (a route that matches client addresses, a rewrite with
//! capture groups, a fixed response body). The functions here either find the
//! Zentinel setting that does the same, or say that there is none; they never
//! return a setting that only looks right.

use crate::ir::*;
use std::net::SocketAddr;

/// More alternatives than this in one route are not expanded.
const MAX_ALTERNATIVES: usize = 64;

/// A change to the request path, as `redirect` and `url-rewrite` filters take it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PathChange {
    /// `replace-full-path`
    Full(String),
    /// `replace-prefix-match`
    Prefix(String),
}

/// Settings of a `redirect` filter.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Redirect {
    pub scheme: Option<String>,
    pub host: Option<String>,
    pub port: Option<u16>,
    /// `None` keeps the path of the request.
    pub path: Option<PathChange>,
}

/// The conditions of one Zentinel route.
#[derive(Debug, Clone, Default)]
pub struct Conditions {
    /// Any of these hosts; `None` when the route is for every host.
    pub hosts: Option<Vec<String>>,
    pub paths: Vec<(PathMatchType, String)>,
    /// Other conditions, as node name and arguments.
    pub others: Vec<(&'static str, Vec<String>)>,
    /// Host patterns Zentinel cannot check, where others remain.
    pub dropped_hosts: Vec<String>,
    /// Conditions Zentinel cannot check, described for the reader.
    pub unsupported: Vec<String>,
}

impl Conditions {
    fn prefix(&self) -> Option<&str> {
        match self.paths.as_slice() {
            [(PathMatchType::Prefix, p)] => Some(p),
            _ => None,
        }
    }

    /// Whether a request for `path` can meet the path conditions.
    fn accepts_path(&self, path: &str) -> bool {
        self.paths.iter().all(|(kind, pattern)| match kind {
            PathMatchType::Exact => path == pattern,
            PathMatchType::Prefix => path.starts_with(pattern.as_str()),
            PathMatchType::Regex | PathMatchType::Glob => true,
        })
    }
}

/// Split matchers into alternatives. Every condition of an alternative must
/// hold, and a request matches when any alternative does.
///
/// A Zentinel route has no "or" except between hosts, so each alternative
/// becomes a route of its own.
pub fn alternatives(matchers: &[RouteMatcher]) -> Vec<Conditions> {
    match expand(matchers) {
        Some(list) => list.iter().map(|m| conditions(m)).collect(),
        None => vec![Conditions {
            unsupported: vec!["a combination of too many alternatives".to_string()],
            ..Default::default()
        }],
    }
}

fn expand(matchers: &[RouteMatcher]) -> Option<Vec<Vec<RouteMatcher>>> {
    let mut result: Vec<Vec<RouteMatcher>> = vec![Vec::new()];
    for matcher in matchers {
        let options: Vec<Vec<RouteMatcher>> = match matcher {
            RouteMatcher::And { matchers } => expand(matchers)?,
            RouteMatcher::Or { matchers } => match union_of_hosts(matchers) {
                Some(hosts) => vec![vec![hosts]],
                None => {
                    let mut options = Vec::new();
                    for m in matchers {
                        options.extend(expand(std::slice::from_ref(m))?);
                    }
                    options
                }
            },
            other => vec![vec![other.clone()]],
        };
        if result.len() * options.len() > MAX_ALTERNATIVES {
            return None;
        }
        result = result
            .iter()
            .flat_map(|left| {
                options.iter().map(move |right| {
                    let mut all = left.clone();
                    all.extend(right.iter().cloned());
                    all
                })
            })
            .collect();
    }
    Some(result)
}

fn union_of_hosts(matchers: &[RouteMatcher]) -> Option<RouteMatcher> {
    let mut patterns = Vec::new();
    for matcher in matchers {
        match matcher {
            RouteMatcher::Host(host) => patterns.extend(host.patterns.iter().cloned()),
            _ => return None,
        }
    }
    (!patterns.is_empty()).then_some(RouteMatcher::Host(HostMatch {
        patterns,
        exact: false,
    }))
}

fn conditions(matchers: &[RouteMatcher]) -> Conditions {
    let mut c = Conditions::default();
    for matcher in matchers {
        match matcher {
            RouteMatcher::Host(host) => add_hosts(&mut c, host),
            RouteMatcher::Path(path) => add_path(&mut c, path),
            RouteMatcher::Method { methods } => {
                c.others
                    .push(("method", methods.iter().map(|m| m.to_string()).collect()));
            }
            RouteMatcher::Header(h) => {
                add_named(&mut c, "header", &h.name, &h.pattern, h.regex);
            }
            RouteMatcher::Query(q) => {
                add_named(&mut c, "query-param", &q.name, &q.pattern, q.regex);
            }
            RouteMatcher::SourceIp(ip) => c.unsupported.push(format!(
                "client address {} {}",
                if ip.allow { "in" } else { "not in" },
                ip.cidrs.join(", ")
            )),
            RouteMatcher::Unsupported { description } => c.unsupported.push(description.clone()),
            // `expand` has taken these apart.
            RouteMatcher::And { .. } | RouteMatcher::Or { .. } => {
                c.unsupported.push("a nested condition".to_string())
            }
        }
    }
    c
}

/// Zentinel takes any of a route's hosts, so conditions that must all hold are
/// reduced to the hosts they have in common.
fn add_hosts(c: &mut Conditions, host: &HostMatch) {
    if host.patterns.iter().any(|p| p == "*") {
        return;
    }
    let mut hosts = Vec::new();
    let mut dropped = Vec::new();
    for pattern in &host.patterns {
        match host_pattern(pattern) {
            Some(found) => hosts.extend(found),
            None => dropped.push(pattern.clone()),
        }
    }
    if hosts.is_empty() {
        c.unsupported
            .push(format!("host matching {}", dropped.join(" or ")));
        return;
    }
    c.dropped_hosts.extend(dropped);
    let hosts = match c.hosts.take() {
        None => hosts,
        Some(known) => {
            let common: Vec<_> = known
                .iter()
                .filter(|h| hosts.contains(h))
                .cloned()
                .collect();
            if common.is_empty() {
                c.unsupported.push(format!(
                    "host in {} and in {}",
                    known.join(", "),
                    hosts.join(", ")
                ));
            }
            common
        }
    };
    c.hosts = (!hosts.is_empty()).then_some(hosts);
}

fn host_pattern(pattern: &str) -> Option<Vec<String>> {
    let plain = |s: &str| !s.is_empty() && !s.contains(|ch: char| "*~^$()[]{}|\\+? ".contains(ch));
    if let Some(domain) = pattern.strip_prefix("*.") {
        plain(domain).then(|| vec![pattern.to_string()])
    } else if let Some(domain) = pattern.strip_prefix('.') {
        // nginx: the domain and everything below it
        plain(domain).then(|| vec![domain.to_string(), format!("*.{domain}")])
    } else {
        // An IPv6 literal is the one host with brackets.
        let literal = pattern.starts_with('[') && pattern.contains(']');
        (literal || plain(pattern)).then(|| vec![pattern.to_string()])
    }
}

fn add_path(c: &mut Conditions, path: &PathMatch) {
    let (kind, pattern) = match path.match_type {
        PathMatchType::Glob => (PathMatchType::Regex, glob_to_regex(&path.pattern)),
        kind => (kind, path.pattern.clone()),
    };
    if kind == PathMatchType::Regex && regex::Regex::new(&pattern).is_err() {
        c.unsupported.push(format!("path regex {pattern}"));
    } else {
        c.paths.push((kind, pattern));
    }
}

fn add_named(c: &mut Conditions, node: &'static str, name: &str, value: &str, regex: bool) {
    if regex {
        c.unsupported
            .push(format!("{node} {name} matching the regex {value}"));
    } else if value.is_empty() {
        c.others.push((node, vec![name.to_string()]));
    } else {
        c.others
            .push((node, vec![name.to_string(), value.to_string()]));
    }
}

fn glob_to_regex(glob: &str) -> String {
    let mut out = String::from("^");
    for ch in glob.chars() {
        match ch {
            '*' => out.push_str(".*"),
            '?' => out.push('.'),
            other => out.push_str(&regex::escape(&other.to_string())),
        }
    }
    out.push('$');
    out
}

/// The `url-rewrite` path change that does what `rewrite` does on a route with
/// these conditions, or `None` when there is none.
pub fn path_change(rewrite: &PathRewrite, on: &Conditions) -> Option<PathChange> {
    let to = rewrite.replacement.replace("${1}", "$1");
    if to.contains(['?', '{', '%']) {
        return None;
    }
    if !rewrite.regex {
        // The matched prefix is replaced.
        return match on.paths.as_slice() {
            [] | [(PathMatchType::Prefix, _)] => Some(PathChange::Prefix(to)),
            [(PathMatchType::Exact, _)] => Some(PathChange::Full(to)),
            _ => None,
        };
    }

    let from = rewrite.pattern.strip_prefix('^')?;
    if !to.contains('$') {
        let everything = ["", ".*", ".*$", "/", "/.*", "/.*$", "(.*)$", "/(.*)$"].contains(&from);
        let this_path = matches!(
            (on.paths.as_slice(), from.strip_suffix('$').and_then(literal)),
            ([(PathMatchType::Exact, exact)], Some(path)) if *exact == path
        );
        return (everything || this_path).then_some(PathChange::Full(to));
    }

    // ^/old/(.*)$ -> /new/$1 on the route for /old/
    let from = literal(
        from.strip_suffix('$')
            .unwrap_or(from)
            .strip_suffix("(.*)")?,
    )?;
    let to = to.strip_suffix("$1").filter(|t| !t.contains('$'))?;
    let prefix = match on.prefix() {
        Some(prefix) => prefix,
        None if on.paths.is_empty() => "/",
        None => return None,
    };
    let same_prefix = from.trim_end_matches('/') == prefix.trim_end_matches('/');
    (same_prefix && from.ends_with('/') == to.ends_with('/'))
        .then(|| PathChange::Prefix(to.to_string()))
}

/// The text a regex matches when it has no special characters.
fn literal(regex: &str) -> Option<String> {
    let mut out = String::new();
    let mut chars = regex.chars();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' => out.push(chars.next().filter(|c| !c.is_alphanumeric())?),
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' => {
                return None
            }
            other => out.push(other),
        }
    }
    Some(out)
}

/// The `redirect` filter for a target URL, or `None` when the URL uses
/// something the filter cannot fill in.
///
/// The variables of the source formats for the host, the scheme and the path
/// of the request are understood.
pub fn redirect(url: &str, preserve_path: bool, on: &Conditions) -> Option<Redirect> {
    let mut rest = url;
    let mut keep = preserve_path;
    for variable in ["$request_uri", "$uri", "{uri}", "{path}", "$is_args$args"] {
        if let Some(before) = rest.strip_suffix(variable) {
            rest = before;
            keep |= variable != "$is_args$args";
        }
    }

    let mut target = Redirect::default();
    let path = if rest.starts_with('/') && !rest.starts_with("//") {
        rest
    } else if rest.is_empty() {
        if !keep {
            return None;
        }
        ""
    } else {
        let (scheme, after) = rest.split_once("//")?;
        target.scheme = match scheme.strip_suffix(':') {
            None if scheme.is_empty() => None,
            Some("$scheme" | "{scheme}") => None,
            Some(s) if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric()) => {
                Some(s.to_string())
            }
            _ => return None,
        };
        let split = after.find('/').unwrap_or(after.len());
        let (authority, path) = after.split_at(split);
        let (host, port) = match authority.rsplit_once(':') {
            Some((host, port)) if !port.contains(']') => (host, Some(port.parse().ok()?)),
            _ => (authority, None),
        };
        target.port = port;
        target.host = match host {
            "$host" | "$http_host" | "$server_name" | "{host}" | "{hostport}" => None,
            "" => return None,
            _ => Some(host.to_string()),
        };
        path
    };

    let fixed = [target.host.as_deref().unwrap_or(""), path];
    if fixed.iter().any(|s| s.contains(['$', '{', '%', ' '])) {
        return None;
    }
    target.path = match (keep, path.trim_end_matches('/')) {
        (true, "") => None,
        // The whole request path goes behind `path`: the same as replacing the
        // prefix "/", so not possible where the route has another prefix.
        (true, base) if on.prefix().is_none_or(|p| p == "/") => {
            Some(PathChange::Prefix(base.to_string()))
        }
        (true, _) => return None,
        (false, _) if path.is_empty() => Some(PathChange::Full("/".to_string())),
        (false, _) => Some(PathChange::Full(path.to_string())),
    };
    Some(target)
}

/// Whether a redirect to https sends requests that already use https back to
/// the same route. Zentinel routes apply to every listener.
pub fn redirects_to_itself(redirect: &Redirect, on: &Conditions) -> bool {
    let same_host = match (&redirect.host, &on.hosts) {
        (None, _) | (Some(_), None) => true,
        (Some(host), Some(hosts)) => hosts.contains(host),
    };
    let same_path = match &redirect.path {
        None => true,
        Some(PathChange::Full(path)) => on.accepts_path(path),
        Some(PathChange::Prefix(prefix)) => on.accepts_path(prefix),
    };
    redirect.scheme.as_deref() == Some("https") && redirect.port.is_none() && same_host && same_path
}

/// An upstream address as Zentinel takes it (`host:port`), and whether the
/// source reaches it over TLS.
pub fn target_address(address: &str) -> Option<(String, bool)> {
    let (rest, tls) = match address.split_once("://") {
        Some(("http" | "h2c", rest)) => (rest, false),
        Some(("https", rest)) => (rest, true),
        Some(_) => return None,
        None => (address, false),
    };
    let rest = rest.split('/').next()?;
    if rest.is_empty() || address.starts_with("unix") || rest.contains(['$', '{', '*', ' ']) {
        return None;
    }
    if rest.parse::<SocketAddr>().is_ok() {
        return Some((rest.to_string(), tls));
    }
    match rest.rsplit_once(':') {
        Some((_, port)) if port.contains(']') => {}
        Some(("", port)) => {
            let port: u16 = port.parse().ok()?;
            return Some((format!("127.0.0.1:{port}"), tls));
        }
        Some((_, port)) => return port.parse::<u16>().ok().map(|_| (rest.to_string(), tls)),
        None => {}
    }
    Some((format!("{rest}:{}", if tls { 443 } else { 80 }), tls))
}

/// A listener address as Zentinel takes it: an IP address and a port.
pub fn listen_address(address: &str) -> Option<String> {
    let address = address.trim();
    let candidate = match address.rsplit_once(':') {
        Some(("" | "*", port)) => format!("0.0.0.0:{port}"),
        Some(("localhost", port)) => format!("127.0.0.1:{port}"),
        _ if address.parse::<u16>().is_ok() => format!("0.0.0.0:{address}"),
        _ if address.parse::<std::net::Ipv4Addr>().is_ok() => format!("{address}:80"),
        _ => address.to_string(),
    };
    candidate.parse::<SocketAddr>().ok().map(|_| candidate)
}

/// Milliseconds as whole seconds, rounded up so that no limit becomes zero.
pub fn seconds(ms: u64) -> u64 {
    ms.div_ceil(1000).max(1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on(kind: PathMatchType, pattern: &str) -> Conditions {
        Conditions {
            paths: vec![(kind, pattern.to_string())],
            ..Default::default()
        }
    }

    fn rewrite(pattern: &str, replacement: &str) -> PathRewrite {
        PathRewrite {
            pattern: pattern.to_string(),
            replacement: replacement.to_string(),
            regex: true,
        }
    }

    #[test]
    fn rewrites_that_replace_the_route_prefix() {
        let api = on(PathMatchType::Prefix, "/api/");
        assert_eq!(
            path_change(&rewrite("^/api/(.*)$", "/$1"), &api),
            Some(PathChange::Prefix("/".into()))
        );
        assert_eq!(
            path_change(&rewrite("^/api/(.*)", "/v2/${1}"), &api),
            Some(PathChange::Prefix("/v2/".into()))
        );
        assert_eq!(
            path_change(&rewrite("^", "/index.php"), &api),
            Some(PathChange::Full("/index.php".into()))
        );
    }

    #[test]
    fn rewrites_without_an_equivalent() {
        let api = on(PathMatchType::Prefix, "/api/");
        for (from, to) in [
            ("^/other/(.*)$", "/$1"),
            ("^/api/(\\d+)$", "/item/$1"),
            ("^/api/(.*)$", "/new$1"),
            ("^/api/(.*)$", "/x?id=$1"),
            ("/api/(.*)$", "/$1"),
            ("^/api/old$", "/api/new"),
        ] {
            assert_eq!(path_change(&rewrite(from, to), &api), None, "{from} {to}");
        }
    }

    #[test]
    fn redirect_targets() {
        let all = Conditions::default();
        let to = |url: &str, keep| redirect(url, keep, &all);
        assert_eq!(
            to("https://example.com$request_uri", false),
            Some(Redirect {
                scheme: Some("https".into()),
                host: Some("example.com".into()),
                ..Default::default()
            })
        );
        assert_eq!(
            to("https://example.com", true),
            to("https://example.com{uri}", false)
        );
        assert_eq!(
            to("http://example.com:8080/new", false),
            Some(Redirect {
                scheme: Some("http".into()),
                host: Some("example.com".into()),
                port: Some(8080),
                path: Some(PathChange::Full("/new".into())),
            })
        );
        assert_eq!(
            to("/new", false),
            Some(Redirect {
                path: Some(PathChange::Full("/new".into())),
                ..Default::default()
            })
        );
        for url in [
            "@www",
            "",
            "https://$backend/",
            "https://a.example/$1",
            "new",
        ] {
            assert_eq!(to(url, false), None, "{url}");
        }
    }

    #[test]
    fn https_redirects_that_would_not_end() {
        let site = Conditions {
            hosts: Some(vec!["example.com".into()]),
            ..Default::default()
        };
        let loops = |url: &str, on: &Conditions| {
            redirects_to_itself(&redirect(url, false, on).unwrap(), on)
        };
        assert!(loops("https://$host$request_uri", &site));
        assert!(loops("https://example.com$request_uri", &site));
        assert!(!loops("https://www.example.com$request_uri", &site));
        assert!(!loops("http://$host$request_uri", &site));
        assert!(!loops(
            "https://$host/new",
            &on(PathMatchType::Exact, "/old")
        ));
    }

    #[test]
    fn addresses() {
        let t = |a: &str| target_address(a);
        assert_eq!(t("10.0.0.1"), Some(("10.0.0.1:80".into(), false)));
        assert_eq!(
            t("https://a.example/x"),
            Some(("a.example:443".into(), true))
        );
        assert_eq!(t("[::1]:8080"), Some(("[::1]:8080".into(), false)));
        assert_eq!(t("[::1]"), Some(("[::1]:80".into(), false)));
        assert_eq!(t(":3000"), Some(("127.0.0.1:3000".into(), false)));
        for bad in [
            "unix:/run/app.sock",
            "$backend",
            "app:http",
            "",
            "unix//run/x",
        ] {
            assert_eq!(t(bad), None, "{bad}");
        }
        assert_eq!(listen_address("*:80").as_deref(), Some("0.0.0.0:80"));
        assert_eq!(
            listen_address("localhost:80").as_deref(),
            Some("127.0.0.1:80")
        );
        assert_eq!(listen_address("unix:/run/x.sock"), None);
    }

    #[test]
    fn hosts_that_must_all_hold_are_intersected() {
        let host = |names: &[&str]| {
            RouteMatcher::Host(HostMatch {
                patterns: names.iter().map(|n| n.to_string()).collect(),
                exact: false,
            })
        };
        let site = host(&["example.com", "www.example.com"]);
        let both = alternatives(&[site.clone(), host(&["www.example.com"])]);
        assert_eq!(
            both[0].hosts.as_deref(),
            Some(&["www.example.com".to_string()][..])
        );

        let none = alternatives(&[site, host(&["other.example"])]);
        assert!(!none[0].unsupported.is_empty());

        assert_eq!(
            host_pattern(".example.com").unwrap(),
            ["example.com", "*.example.com"]
        );
        assert_eq!(host_pattern("~^www\\d+"), None);
        assert_eq!(host_pattern("www.example.*"), None);
    }
}
