//! Apache `.htaccess` to IR mapping
//!
//! See the module documentation of [`super`] for the flattening model and the
//! diagnostic severity policy.

use super::{Directive, HtaccessConfig};
use crate::ir::*;
use crate::parsers::{ParseContext, ParseError, ParseOutput};
use std::net::{IpAddr, Ipv4Addr};

/// Placeholder upstream standing for the backend that served the directory
pub const ORIGIN_UPSTREAM: &str = "htaccess-origin";
const ORIGIN_PLACEHOLDER_ADDRESS: &str = "127.0.0.1:8080";

/// URL prefix of the directory holding the `.htaccess` file (assumed: the
/// document root)
const DIRECTORY_URL_PREFIX: &str = "/";

const PRIORITY_ACCESS_DENY: i32 = 100;
const PRIORITY_RULE: i32 = 50;
const PRIORITY_DEFAULT: i32 = 0;
const PRIORITY_ALLOWLIST_FALLBACK: i32 = -10;

const DEFAULT_ROUTE: &str = "htaccess-default";
const ACCESS_DENIED_ROUTE: &str = "htaccess-access-denied";
const ACCESS_DENYLIST_ROUTE: &str = "htaccess-access-denylist";
const ACCESS_ALLOWLIST_FALLBACK_ROUTE: &str = "htaccess-access-allowlist-fallback";

/// Convert a parsed `.htaccess` file to Zentinel IR
pub fn map_htaccess_to_ir(
    config: HtaccessConfig,
    _ctx: &ParseContext,
) -> Result<ParseOutput, ParseError> {
    let mut mapper = Mapper::default();

    let mut directives = Vec::new();
    mapper.flatten_sections(&config.directives, &mut directives);
    let groups = mapper.group_directives(&directives);

    // Access control runs before any per-directory rule.
    let access = mapper.map_access_control(&groups.access, &groups.auth);
    let rule_routes = if access.deny_all {
        mapper.report_unreachable_rules(&groups.rewrite, &groups.redirects);
        Vec::new()
    } else {
        // Apache runs mod_rewrite's per-directory rules before mod_alias redirects.
        let mut rule_routes = mapper.map_rewrite_directives(&groups.rewrite);
        rule_routes.extend(mapper.map_alias_redirects(&groups.redirects));
        rule_routes
    };

    let mut zentinel = ZentinelConfig {
        routes: mapper.assemble_routes(rule_routes, access),
        ..Default::default()
    };

    let forwards_to_origin = zentinel
        .routes
        .iter()
        .any(|r| matches!(r.action, RouteAction::Forward { .. }));
    if forwards_to_origin {
        zentinel
            .upstreams
            .insert(ORIGIN_UPSTREAM.to_string(), origin_upstream());
        mapper.note(
            Severity::Warning,
            None,
            format!(
                "Placeholder upstream '{}' ({}) stands for the backend that served this directory; requests not handled by a converted rule are forwarded to it",
                ORIGIN_UPSTREAM, ORIGIN_PLACEHOLDER_ADDRESS
            ),
            Some("Point it at the old Apache/PHP backend before deploying".to_string()),
        );
    }

    mapper.note_assumed_modules();

    Ok(ParseOutput {
        config: zentinel,
        diagnostics: mapper.diagnostics,
    })
}

fn origin_upstream() -> Upstream {
    Upstream {
        name: ORIGIN_UPSTREAM.to_string(),
        endpoints: vec![Endpoint::from(ORIGIN_PLACEHOLDER_ADDRESS)],
        ..Default::default()
    }
}

/// Directives sorted by the Apache module that evaluates them
#[derive(Default)]
struct DirectiveGroups<'a> {
    rewrite: Vec<&'a Directive>,
    redirects: Vec<&'a Directive>,
    access: Vec<&'a Directive>,
    auth: Vec<&'a Directive>,
}

/// A route converted from one rule, before it is named
struct RuleRoute {
    kind: &'static str,
    route: Route,
}

/// Why a rule or condition could not be converted
struct Unconverted {
    message: String,
    suggestion: Option<String>,
}

impl Unconverted {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            suggestion: None,
        }
    }

    fn with_suggestion(mut self, suggestion: impl Into<String>) -> Self {
        self.suggestion = Some(suggestion.into());
        self
    }
}

/// Access restrictions that apply to every request of the directory
#[derive(Default)]
struct AccessPolicy {
    deny_all: bool,
    /// Each list must contain the client address (lists are ANDed)
    allow_lists: Vec<Vec<String>>,
    /// Client addresses that are refused
    deny: Vec<String>,
    basic_auth: Option<BasicAuth>,
}

struct BasicAuth {
    realm: Option<String>,
    user_file: Option<String>,
    locations: Vec<SourceLocation>,
}

/// Outcome of the `Require` lines of the file (implicitly `<RequireAny>`)
enum RequireOutcome {
    Granted,
    DeniedAll,
    Ips(Vec<String>),
    ValidUser,
}

/// Outcome of `Order`/`Allow`/`Deny`
enum CompatOutcome {
    Open,
    DeniedAll,
    Restrict {
        allow_only: Option<Vec<String>>,
        deny: Vec<String>,
    },
}

/// Parsed `RewriteRule` flags that the converter can represent
#[derive(Default)]
struct RewriteFlags {
    last: bool,
    nocase: bool,
    redirect: Option<u16>,
    forbidden: bool,
    gone: bool,
    qsappend: bool,
    qsdiscard: bool,
}

#[derive(Default)]
struct Mapper {
    diagnostics: Diagnostics,
    assumed_modules: Vec<String>,
}

impl Mapper {
    // ----- diagnostics -------------------------------------------------------

    /// Report a directive that was not converted
    fn could_not_convert(
        &mut self,
        severity: Severity,
        directive: &Directive,
        message: impl Into<String>,
        suggestion: Option<String>,
    ) {
        let message = message.into();
        self.diagnostics.warnings.push(ConversionWarning {
            severity,
            source_location: Some(directive.location.clone()),
            source_directive: directive.text.clone(),
            message: format!("Could not convert: {}", message),
            suggestion,
        });
        self.skip(directive, message);
    }

    /// Record a directive as skipped without a separate warning, for directives
    /// covered by a warning already reported on their section or rule
    fn skip(&mut self, directive: &Directive, reason: impl Into<String>) {
        self.diagnostics.skipped.push(SkippedItem {
            directive: directive.text.clone(),
            reason: reason.into(),
            source_location: Some(directive.location.clone()),
        });
    }

    /// Report a note on something that was converted, or an assumption
    fn note(
        &mut self,
        severity: Severity,
        directive: Option<&Directive>,
        message: impl Into<String>,
        suggestion: Option<String>,
    ) {
        self.diagnostics.warnings.push(ConversionWarning {
            severity,
            source_location: directive.map(|d| d.location.clone()),
            source_directive: directive.map(|d| d.text.clone()).unwrap_or_default(),
            message: message.into(),
            suggestion,
        });
    }

    fn converted(&mut self, item_type: &str, name: &str, directive: &Directive) {
        self.diagnostics.converted.push(ConvertedItem {
            item_type: item_type.to_string(),
            name: name.to_string(),
            source_location: Some(directive.location.clone()),
        });
    }

    fn note_assumed_modules(&mut self) {
        if self.assumed_modules.is_empty() {
            return;
        }
        let modules = self.assumed_modules.join(", ");
        self.note(
            Severity::Info,
            None,
            format!(
                "Assumed these modules are loaded, so their <IfModule> contents were converted: {}",
                modules
            ),
            None,
        );
    }

    // ----- sections ----------------------------------------------------------

    /// Collect the directives that apply, descending into `<IfModule>` and
    /// reporting every other section as not converted
    fn flatten_sections<'a>(&mut self, directives: &'a [Directive], out: &mut Vec<&'a Directive>) {
        for directive in directives {
            if directive.section.is_none() {
                out.push(directive);
                continue;
            }

            let module = directive.first_arg().unwrap_or_default();
            if directive.is("IfModule") && !module.starts_with('!') {
                if !self.assumed_modules.iter().any(|m| m == module) {
                    self.assumed_modules.push(module.to_string());
                }
                self.flatten_sections(directive.children(), out);
                continue;
            }

            let mut contents = Vec::new();
            collect_leaf_directives(directive.children(), &mut contents);
            let guards_access = contents
                .iter()
                .any(|d| is_access_control_directive(&d.name));
            let severity = if guards_access {
                Severity::Error
            } else {
                Severity::Warning
            };

            let (message, suggestion) = if directive.is("IfModule") {
                (
                    format!(
                        "<IfModule {}> applies only when that module is not loaded; the converter assumes every module is loaded, so its {} directive(s) were not converted",
                        module,
                        contents.len()
                    ),
                    None,
                )
            } else {
                (
                    format!(
                        "<{}> section has no route equivalent; its {} directive(s) were not applied{}",
                        directive.text.trim_start_matches('<').trim_end_matches('>'),
                        contents.len(),
                        if guards_access {
                            ", so the access control inside it is NOT enforced"
                        } else {
                            ""
                        }
                    ),
                    Some(section_suggestion(directive)),
                )
            };
            self.could_not_convert(severity, directive, message, suggestion);
            for inner in contents {
                self.skip(
                    inner,
                    format!("inside unconverted <{}> section", directive.name),
                );
            }
        }
    }

    /// Sort directives by evaluating module; report the ones handled on the spot
    fn group_directives<'a>(&mut self, directives: &[&'a Directive]) -> DirectiveGroups<'a> {
        let mut groups = DirectiveGroups::default();

        for &directive in directives {
            match directive.name.to_ascii_lowercase().as_str() {
                "rewriteengine" | "rewritebase" | "rewritecond" | "rewriterule"
                | "rewriteoptions" => groups.rewrite.push(directive),
                "redirect" | "redirectmatch" | "redirectpermanent" | "redirecttemp" => {
                    groups.redirects.push(directive)
                }
                "require" | "order" | "allow" | "deny" | "satisfy" => {
                    groups.access.push(directive)
                }
                "authtype" | "authname" | "authuserfile" | "authgroupfile"
                | "authbasicprovider" => groups.auth.push(directive),
                "errordocument" => self.map_error_document(directive),
                "options" => self.map_options(directive),
                "directoryindex" => self.could_not_convert(
                    Severity::Warning,
                    directive,
                    format!(
                        "DirectoryIndex: index resolution stays with '{}'; a proxy-side rewrite would change the request URI the application sees",
                        ORIGIN_UPSTREAM
                    ),
                    Some("Requests for directory URLs are forwarded unchanged; make sure the origin serves the same index files".to_string()),
                ),
                _ => {
                    let severity = if is_access_control_directive(&directive.name) {
                        Severity::Error
                    } else {
                        Severity::Warning
                    };
                    self.could_not_convert(
                        severity,
                        directive,
                        format!("'{}' has no Zentinel equivalent", directive.name),
                        None,
                    );
                }
            }
        }

        groups
    }

    // ----- ErrorDocument, Options --------------------------------------------

    fn map_error_document(&mut self, directive: &Directive) {
        let status = directive.first_arg().unwrap_or("?");
        self.could_not_convert(
            Severity::Warning,
            directive,
            format!(
                "ErrorDocument {}: the converter has no error-page mapping",
                status
            ),
            Some(format!(
                "Add an `error-pages` entry for status {} to the routes by hand",
                status
            )),
        );
    }

    fn map_options(&mut self, directive: &Directive) {
        let mut origin_only = Vec::new();
        for option in &directive.args {
            let (sign, name) = match option.chars().next() {
                Some(c @ ('+' | '-')) => (Some(c), &option[1..]),
                _ => (None, option.as_str()),
            };
            match (sign, name.to_ascii_lowercase().as_str()) {
                (Some('-'), "indexes") | (None, "none") => {
                    self.note(
                        Severity::Info,
                        Some(directive),
                        "Directory listings stay disabled: Zentinel never generates listings for proxied routes",
                        None,
                    );
                    self.converted("options", option, directive);
                }
                _ => origin_only.push(option.clone()),
            }
        }

        if !origin_only.is_empty() {
            self.could_not_convert(
                Severity::Warning,
                directive,
                format!(
                    "Options {} only affect how the origin serves files (directory listings, symlinks, content negotiation, CGI)",
                    origin_only.join(" ")
                ),
                Some(format!(
                    "Configure them on the backend behind '{}' if still needed",
                    ORIGIN_UPSTREAM
                )),
            );
        }
    }

    // ----- mod_rewrite -------------------------------------------------------

    fn map_rewrite_directives(&mut self, directives: &[&Directive]) -> Vec<RuleRoute> {
        let rules: Vec<&Directive> = directives
            .iter()
            .copied()
            .filter(|d| d.is("RewriteRule"))
            .collect();

        // RewriteEngine and RewriteBase are settings, not positional: the
        // last occurrence applies to the whole file.
        let engine_on = directives
            .iter()
            .rev()
            .find(|d| d.is("RewriteEngine"))
            .map(|d| d.first_arg().is_some_and(|v| v.eq_ignore_ascii_case("on")));
        let base = directives
            .iter()
            .rev()
            .find(|d| d.is("RewriteBase"))
            .and_then(|d| d.first_arg())
            .map(normalize_rewrite_base)
            .unwrap_or_else(|| DIRECTORY_URL_PREFIX.to_string());

        for directive in directives.iter().filter(|d| d.is("RewriteOptions")) {
            self.could_not_convert(
                Severity::Warning,
                directive,
                "RewriteOptions controls rule inheritance between directories, which a flattened config does not have",
                None,
            );
        }

        if engine_on != Some(true) {
            let inactive: Vec<&Directive> = directives
                .iter()
                .copied()
                .filter(|d| d.is("RewriteRule") || d.is("RewriteCond"))
                .collect();
            if rules.is_empty() {
                return Vec::new();
            }
            let (severity, message) = if engine_on == Some(false) {
                (
                    Severity::Info,
                    format!(
                        "RewriteEngine is Off: {} RewriteRule(s) are inactive in Apache and were not converted",
                        rules.len()
                    ),
                )
            } else {
                (
                    Severity::Warning,
                    format!(
                        "No 'RewriteEngine On' in this file: {} RewriteRule(s) only run if a parent directory enables the engine, and were not converted",
                        rules.len()
                    ),
                )
            };
            self.note(severity, None, message, None);
            for directive in inactive {
                self.skip(directive, "rewrite engine not enabled in this file");
            }
            return Vec::new();
        }

        let mut routes = Vec::new();
        let mut conditions: Vec<&Directive> = Vec::new();
        let mut converted_any = false;
        let mut rule_index = 0;

        for &directive in directives {
            if directive.is("RewriteCond") {
                conditions.push(directive);
                continue;
            }
            if !directive.is("RewriteRule") {
                continue;
            }

            rule_index += 1;
            let has_later_rules = rule_index < rules.len();
            match self.map_rewrite_rule(directive, &conditions, &base, has_later_rules) {
                Ok(Some(rule_route)) => {
                    converted_any = true;
                    self.converted("rewrite_rule", rule_route.kind, directive);
                    routes.push(rule_route);
                }
                Ok(None) => {}
                Err(unconverted) => {
                    let severity = if rewrite_rule_forbids(directive) {
                        Severity::Error
                    } else {
                        Severity::Warning
                    };
                    self.could_not_convert(
                        severity,
                        directive,
                        format!("RewriteRule: {}", unconverted.message),
                        unconverted.suggestion,
                    );
                    for condition in &conditions {
                        self.skip(condition, "condition of an unconverted RewriteRule");
                    }
                }
            }
            conditions.clear();
        }

        for condition in conditions {
            self.note(
                Severity::Info,
                Some(condition),
                "RewriteCond is not followed by a RewriteRule; Apache ignores it too",
                None,
            );
            self.skip(condition, "RewriteCond without a RewriteRule");
        }

        if converted_any {
            self.note(
                Severity::Info,
                None,
                format!(
                    "Assumed this .htaccess sits at the document root (URL prefix '{}'): per-directory RewriteRule patterns were anchored there",
                    DIRECTORY_URL_PREFIX
                ),
                Some("If the file lives in a subdirectory, prefix the converted path matchers with that directory".to_string()),
            );
        }

        routes
    }

    /// Convert one `RewriteRule` with its preceding `RewriteCond`s.
    ///
    /// `Ok(None)` means the rule has no effect and was reported as such.
    fn map_rewrite_rule(
        &mut self,
        directive: &Directive,
        conditions: &[&Directive],
        base: &str,
        has_later_rules: bool,
    ) -> Result<Option<RuleRoute>, Unconverted> {
        let (Some(pattern), Some(substitution)) = (directive.arg(0), directive.arg(1)) else {
            return Err(Unconverted::new("needs a pattern and a substitution"));
        };
        if directive.args.len() > 3 {
            return Err(Unconverted::new("unexpected extra arguments"));
        }
        let flags = parse_rewrite_flags(directive.arg(2))?;

        if pattern.starts_with('!') {
            return Err(Unconverted::new(
                "negated pattern: routes have no 'path does not match' condition",
            ));
        }
        let mut path_regex = per_directory_pattern_to_path_regex(pattern).ok_or_else(|| {
            Unconverted::new(
                "pattern mixes alternation and '^' anchors in a way that cannot be re-anchored onto the full path",
            )
        })?;
        if flags.nocase {
            path_regex = format!("(?i){}", path_regex);
        }
        check_regex(&path_regex)?;

        let mut matchers = vec![RouteMatcher::Path(PathMatch {
            pattern: path_regex.clone(),
            match_type: PathMatchType::Regex,
        })];
        matchers.extend(map_rewrite_conditions(conditions)?);

        if substitution.contains("%{") {
            let mut unconverted = Unconverted::new(
                "substitution uses server variables (%{...}), which Zentinel routes cannot expand",
            );
            if substitution.contains("%{HTTPS}") || substitution.starts_with("https://%{") {
                unconverted = unconverted.with_suggestion(
                    "Redirect HTTP to HTTPS on the HTTP listener instead of per route",
                );
            }
            return Err(unconverted);
        }
        if has_condition_backreference(substitution) {
            return Err(Unconverted::new(
                "substitution uses RewriteCond back-references (%N)",
            ));
        }

        let absolute_url = has_url_scheme(substitution);
        let (kind, action, terminal) = if flags.forbidden {
            ("forbidden", fixed_response(403), true)
        } else if flags.gone {
            ("gone", fixed_response(410), true)
        } else if substitution == "-" {
            if flags.redirect.is_some() {
                return Err(Unconverted::new("[R] without a substitution"));
            }
            if !flags.last {
                self.note(
                    Severity::Info,
                    Some(directive),
                    "RewriteRule with '-' and no [L], [F] or [G] has no effect; not converted",
                    None,
                );
                self.skip(directive, "rule has no effect");
                return Ok(None);
            }
            ("passthrough", forward_to_origin(None), true)
        } else if flags.redirect.is_some() || absolute_url {
            let status = flags.redirect.unwrap_or(302);
            if !(300..400).contains(&status) {
                // Apache drops the substitution for non-redirect statuses.
                ("respond", fixed_response(status), true)
            } else {
                let target = if absolute_url || substitution.starts_with('/') {
                    substitution.to_string()
                } else {
                    format!("{}{}", base, substitution)
                };
                let (url, preserve_path) = if target.contains('$') {
                    let url = whole_path_capture(pattern, true)
                        .and_then(|includes_slash| preserve_path_url(&target, includes_slash))
                        .ok_or_else(|| {
                            Unconverted::new(
                                "redirect target uses back-references ($N) beyond appending the whole request path",
                            )
                        })?;
                    (url, true)
                } else {
                    (target, false)
                };
                if flags.qsappend || flags.qsdiscard {
                    self.note(
                        Severity::Warning,
                        Some(directive),
                        "Query-string flag [QSA]/[QSD] is not represented: the redirect keeps Zentinel's default query-string handling",
                        None,
                    );
                }
                (
                    "redirect",
                    RouteAction::Redirect {
                        url,
                        status_code: status,
                        preserve_path,
                    },
                    flags.last,
                )
            }
        } else {
            let target = if substitution.starts_with('/') {
                substitution.to_string()
            } else {
                format!("{}{}", base, substitution)
            };
            let mut message = format!(
                "Internal rewrite: the origin receives the rewritten path '{}', whereas under Apache the application still saw the original REQUEST_URI",
                target
            );
            if target.contains('?') || flags.qsappend || flags.qsdiscard {
                message.push_str(
                    "; the query string in the substitution and [QSA]/[QSD] are passed through as written and may be handled differently",
                );
            }
            self.note(Severity::Warning, Some(directive), message, None);
            let rewrite = PathRewrite {
                pattern: path_regex,
                replacement: braced_backreferences(&target),
                regex: true,
            };
            ("rewrite", forward_to_origin(Some(rewrite)), flags.last)
        };

        if !terminal && has_later_rules {
            self.note(
                Severity::Warning,
                Some(directive),
                "RewriteRule has no [L] flag: in Apache, later rules also apply to the rewritten URL; the converted route ends processing",
                None,
            );
        }

        Ok(Some(RuleRoute {
            kind,
            route: Route {
                priority: Some(PRIORITY_RULE),
                matchers,
                action,
                metadata: RouteMetadata {
                    description: Some(describe(directive)),
                    ..Default::default()
                },
                source: Some(directive.location.clone()),
                ..Default::default()
            },
        }))
    }

    // ----- mod_alias ---------------------------------------------------------

    fn map_alias_redirects(&mut self, directives: &[&Directive]) -> Vec<RuleRoute> {
        let mut routes = Vec::new();
        for &directive in directives {
            match self.map_alias_redirect(directive) {
                Ok(rule_route) => {
                    self.converted("redirect", rule_route.kind, directive);
                    routes.push(rule_route);
                }
                Err(unconverted) => self.could_not_convert(
                    Severity::Warning,
                    directive,
                    format!("{}: {}", directive.name, unconverted.message),
                    unconverted.suggestion,
                ),
            }
        }
        routes
    }

    fn map_alias_redirect(&mut self, directive: &Directive) -> Result<RuleRoute, Unconverted> {
        let name = directive.name.to_ascii_lowercase();
        let mut args: &[String] = &directive.args;
        let status = match name.as_str() {
            "redirectpermanent" => 301,
            "redirecttemp" => 302,
            _ => match args.first().and_then(|a| redirect_status(a)) {
                Some(status) => {
                    args = &args[1..];
                    status
                }
                None => 302,
            },
        };
        let (Some(source), target) = (args.first(), args.get(1)) else {
            return Err(Unconverted::new("missing URL path"));
        };
        if args.len() > 2 {
            return Err(Unconverted::new("unexpected extra arguments"));
        }

        let is_match = name == "redirectmatch";
        let matcher = if is_match {
            check_regex(source)?;
            PathMatch {
                pattern: source.clone(),
                match_type: PathMatchType::Regex,
            }
        } else {
            if !source.starts_with('/') {
                return Err(Unconverted::new("URL path must start with '/'"));
            }
            PathMatch {
                pattern: source.clone(),
                match_type: PathMatchType::Exact,
            }
        };

        let (kind, action) = if (300..400).contains(&status) {
            let Some(target) = target else {
                return Err(Unconverted::new("missing target URL"));
            };
            let (url, preserve_path) = if is_match && target.contains('$') {
                let url = whole_path_capture(source, false)
                    .and_then(|includes_slash| preserve_path_url(target, includes_slash))
                    .ok_or_else(|| {
                        Unconverted::new(
                            "target uses back-references ($N) beyond appending the whole request path",
                        )
                    })?;
                (url, true)
            } else {
                (target.clone(), false)
            };
            (
                "redirect",
                RouteAction::Redirect {
                    url,
                    status_code: status,
                    preserve_path,
                },
            )
        } else {
            if target.is_some() {
                return Err(Unconverted::new(format!(
                    "status {} does not take a target URL",
                    status
                )));
            }
            if status == 410 {
                ("gone", fixed_response(status))
            } else {
                ("respond", fixed_response(status))
            }
        };

        if !is_match && !looks_like_file(source) {
            self.note(
                Severity::Warning,
                Some(directive),
                format!(
                    "Apache also redirects everything below '{}' (appending the rest of the path to the target); only the exact path was converted, sub-paths are forwarded to '{}' unchanged",
                    source, ORIGIN_UPSTREAM
                ),
                Some("Use RedirectMatch with an explicit pattern, or add routes for the sub-paths by hand".to_string()),
            );
        }

        Ok(RuleRoute {
            kind,
            route: Route {
                priority: Some(PRIORITY_RULE),
                matchers: vec![RouteMatcher::Path(matcher)],
                action,
                metadata: RouteMetadata {
                    description: Some(describe(directive)),
                    ..Default::default()
                },
                source: Some(directive.location.clone()),
                ..Default::default()
            },
        })
    }

    // ----- access control ----------------------------------------------------

    fn map_access_control(&mut self, access: &[&Directive], auth: &[&Directive]) -> AccessPolicy {
        let requires: Vec<&Directive> =
            access.iter().copied().filter(|d| d.is("Require")).collect();
        let compat: Vec<&Directive> = access
            .iter()
            .copied()
            .filter(|d| d.is("Order") || d.is("Allow") || d.is("Deny"))
            .collect();
        let satisfy_any = access
            .iter()
            .rev()
            .find(|d| d.is("Satisfy"))
            .and_then(|d| d.first_arg())
            .is_some_and(|v| v.eq_ignore_ascii_case("any"));

        // A side that could not be converted was reported as an error; the
        // other side is still applied.
        let require = self.map_require(&requires);
        let compat_outcome = self.map_order_allow_deny(&compat);

        let mut policy = AccessPolicy::default();
        let needs_login = matches!(require, Some(RequireOutcome::ValidUser));
        let ip_restricted = matches!(
            compat_outcome,
            Some(CompatOutcome::DeniedAll | CompatOutcome::Restrict { .. })
        );
        if satisfy_any && needs_login && ip_restricted {
            for directive in access.iter().chain(auth.iter()) {
                self.could_not_convert(
                    Severity::Error,
                    directive,
                    "'Satisfy Any' (client address OR login) cannot be expressed: the access control of this file is NOT enforced",
                    None,
                );
            }
            return policy;
        }

        if compat_outcome.is_some() {
            for &directive in &compat {
                self.converted("access_control", &directive.name, directive);
            }
        }
        match compat_outcome {
            None | Some(CompatOutcome::Open) => {}
            Some(CompatOutcome::DeniedAll) => policy.deny_all = true,
            Some(CompatOutcome::Restrict { allow_only, deny }) => {
                policy.allow_lists.extend(allow_only);
                policy.deny = deny;
            }
        }

        if require.is_some() {
            for &directive in &requires {
                self.converted("access_control", &directive.name, directive);
            }
        }
        match require {
            None => {
                for &directive in auth {
                    self.skip(directive, "part of an unconverted Require policy");
                }
            }
            Some(RequireOutcome::Granted) => self.report_unused_auth(auth),
            Some(RequireOutcome::DeniedAll) => {
                policy.deny_all = true;
                self.report_unused_auth(auth);
            }
            Some(RequireOutcome::Ips(ips)) => {
                policy.allow_lists.push(ips);
                self.report_unused_auth(auth);
            }
            Some(RequireOutcome::ValidUser) => policy.basic_auth = self.map_basic_auth(auth),
        }

        policy
    }

    /// Map the file's `Require` lines; `None` when they could not be converted
    fn map_require(&mut self, requires: &[&Directive]) -> Option<RequireOutcome> {
        let mut granted = false;
        let mut denied = false;
        let mut ips = Vec::new();
        let mut valid_user = false;
        let mut failures: Vec<(&Directive, String)> = Vec::new();

        for &directive in requires {
            let entity = directive
                .first_arg()
                .unwrap_or_default()
                .to_ascii_lowercase();
            let values = &directive.args[directive.args.len().min(1)..];
            match entity.as_str() {
                "all" => match values.first().map(|v| v.to_ascii_lowercase()).as_deref() {
                    Some("granted") => granted = true,
                    Some("denied") => denied = true,
                    _ => failures.push((directive, "expected 'Require all granted|denied'".into())),
                },
                "ip" => {
                    for value in values {
                        match apache_address_to_cidr(value) {
                            Some(cidr) => ips.push(cidr),
                            None => failures
                                .push((directive, format!("'{}' is not an IP address or network", value))),
                        }
                    }
                }
                "valid-user" => valid_user = true,
                "user" | "group" => failures.push((
                    directive,
                    format!(
                        "'Require {}' restricts access to named {}s, which the auth agent suggestion cannot express",
                        entity, entity
                    ),
                )),
                "not" => failures.push((
                    directive,
                    "'Require not' only has an effect inside <RequireAll>, which is not converted".into(),
                )),
                _ => failures.push((
                    directive,
                    format!("'Require {}' has no Zentinel equivalent", entity),
                )),
            }
        }

        if !ips.is_empty() && valid_user && !granted {
            for &directive in requires {
                failures.push((
                    directive,
                    "'Require ip' and 'Require valid-user' together mean client address OR login, which routes cannot express".into(),
                ));
            }
        }

        if !failures.is_empty() {
            let failed: Vec<&Directive> = failures.iter().map(|(d, _)| *d).collect();
            for (directive, reason) in failures {
                self.could_not_convert(
                    Severity::Error,
                    directive,
                    format!(
                        "{}; the Require policy of this file is NOT enforced by the converted routes",
                        reason
                    ),
                    None,
                );
            }
            for &directive in requires {
                if !failed.iter().any(|d| std::ptr::eq(*d, directive)) {
                    self.skip(directive, "part of an unconverted Require policy");
                }
            }
            return None;
        }

        // Require lines outside a container are alternatives (<RequireAny>).
        Some(if granted {
            RequireOutcome::Granted
        } else if !ips.is_empty() {
            RequireOutcome::Ips(ips)
        } else if valid_user {
            RequireOutcome::ValidUser
        } else if denied {
            RequireOutcome::DeniedAll
        } else {
            RequireOutcome::Granted
        })
    }

    /// Map mod_access_compat `Order`/`Allow`/`Deny`; `None` when they could not
    /// be converted
    fn map_order_allow_deny(&mut self, compat: &[&Directive]) -> Option<CompatOutcome> {
        if compat.is_empty() {
            return Some(CompatOutcome::Open);
        }

        // "Order deny,allow" is the default; "mutual-failure" behaves like allow,deny.
        let deny_first = compat
            .iter()
            .rev()
            .find(|d| d.is("Order"))
            .map(|d| d.args.concat().to_ascii_lowercase().replace(' ', ""))
            .is_none_or(|order| order == "deny,allow");

        let mut allow_all = false;
        let mut deny_all = false;
        let mut allow = Vec::new();
        let mut deny = Vec::new();
        let mut failures: Vec<(&Directive, String)> = Vec::new();

        for &directive in compat.iter().filter(|d| !d.is("Order")) {
            let is_allow = directive.is("Allow");
            if !directive
                .first_arg()
                .is_some_and(|a| a.eq_ignore_ascii_case("from"))
            {
                failures.push((directive, "expected 'from' after Allow/Deny".into()));
                continue;
            }
            for value in &directive.args[1..] {
                if value.eq_ignore_ascii_case("all") {
                    if is_allow {
                        allow_all = true;
                    } else {
                        deny_all = true;
                    }
                } else if let Some(cidr) = apache_address_to_cidr(value) {
                    if is_allow {
                        allow.push(cidr);
                    } else {
                        deny.push(cidr);
                    }
                } else {
                    failures.push((
                        directive,
                        format!(
                            "'{}' is a host name or environment test, which cannot be matched by source address",
                            value
                        ),
                    ));
                }
            }
        }

        let outcome = if deny_first {
            // Allowed unless denied, and Allow overrides Deny.
            if allow_all {
                Some(CompatOutcome::Open)
            } else if deny_all && allow.is_empty() {
                Some(CompatOutcome::DeniedAll)
            } else if deny_all {
                Some(CompatOutcome::Restrict {
                    allow_only: Some(allow),
                    deny: Vec::new(),
                })
            } else if deny.is_empty() {
                Some(CompatOutcome::Open)
            } else if allow.is_empty() {
                Some(CompatOutcome::Restrict {
                    allow_only: None,
                    deny,
                })
            } else {
                None
            }
        } else {
            // Denied unless allowed, and Deny overrides Allow.
            if deny_all || (!allow_all && allow.is_empty()) {
                Some(CompatOutcome::DeniedAll)
            } else {
                Some(CompatOutcome::Restrict {
                    allow_only: (!allow_all).then_some(allow),
                    deny,
                })
            }
        };

        if outcome.is_none() {
            for &directive in compat {
                failures.push((
                    directive,
                    "'Order deny,allow' with both Allow and Deny lists lets allowed addresses override denied ones, which routes cannot express".into(),
                ));
            }
        }

        if !failures.is_empty() {
            for (directive, reason) in failures {
                self.could_not_convert(
                    Severity::Error,
                    directive,
                    format!(
                        "{}; the Order/Allow/Deny policy of this file is NOT enforced by the converted routes",
                        reason
                    ),
                    None,
                );
            }
            return None;
        }

        outcome
    }

    /// Map `AuthType Basic` for a `Require valid-user` policy
    fn map_basic_auth(&mut self, auth: &[&Directive]) -> Option<BasicAuth> {
        let last = |name: &str| auth.iter().rev().find(|d| d.is(name)).copied();
        let auth_type = last("AuthType");

        let Some(auth_type) = auth_type else {
            let requires_note = "'Require valid-user' without AuthType: Apache answers every request with a server error; not converted, so the converted routes are NOT protected";
            self.note(Severity::Error, None, requires_note, None);
            return None;
        };
        if !auth_type
            .first_arg()
            .is_some_and(|t| t.eq_ignore_ascii_case("basic"))
        {
            for &directive in auth {
                self.could_not_convert(
                    Severity::Error,
                    directive,
                    format!(
                        "AuthType {} is not supported (only Basic); authentication is NOT enforced",
                        auth_type.first_arg().unwrap_or_default()
                    ),
                    None,
                );
            }
            return None;
        }

        if let Some(provider) = last("AuthBasicProvider") {
            if !provider.args.iter().all(|p| p.eq_ignore_ascii_case("file")) {
                self.could_not_convert(
                    Severity::Error,
                    provider,
                    "only the 'file' (htpasswd) provider maps to the auth agent; configure this provider in the agent by hand",
                    None,
                );
            }
        }
        if let Some(group_file) = last("AuthGroupFile") {
            self.could_not_convert(
                Severity::Warning,
                group_file,
                "AuthGroupFile is only used by 'Require group', which is not converted",
                None,
            );
        }

        let realm = last("AuthName")
            .and_then(|d| d.first_arg())
            .map(str::to_string);
        let user_file = last("AuthUserFile")
            .and_then(|d| d.first_arg())
            .map(str::to_string);
        for &directive in auth {
            if !directive.is("AuthGroupFile") && !directive.is("AuthBasicProvider") {
                self.converted("auth", &directive.name, directive);
            }
        }

        Some(BasicAuth {
            realm,
            user_file,
            locations: auth.iter().map(|d| d.location.clone()).collect(),
        })
    }

    /// Auth directives without a `Require` that needs a login do nothing in Apache
    fn report_unused_auth(&mut self, auth: &[&Directive]) {
        for &directive in auth {
            self.note(
                Severity::Info,
                Some(directive),
                "No 'Require valid-user' applies, so Apache does not ask for credentials; not converted",
                None,
            );
            self.skip(directive, "authentication not required");
        }
    }

    // ----- route assembly ----------------------------------------------------

    /// With access denied for every client, no rewrite or redirect can run
    fn report_unreachable_rules(&mut self, rewrite: &[&Directive], redirects: &[&Directive]) {
        let rules: Vec<&Directive> = rewrite
            .iter()
            .copied()
            .filter(|d| d.is("RewriteRule"))
            .chain(redirects.iter().copied())
            .collect();
        if rules.is_empty() {
            return;
        }
        self.note(
            Severity::Info,
            None,
            format!(
                "Access is denied for every client, so {} rewrite/redirect rule(s) can never run and were not converted",
                rules.len()
            ),
            None,
        );
        for directive in rewrite.iter().chain(redirects.iter()) {
            self.skip(directive, "unreachable: access denied for every client");
        }
    }

    fn assemble_routes(&mut self, rule_routes: Vec<RuleRoute>, policy: AccessPolicy) -> Vec<Route> {
        if policy.deny_all {
            return vec![deny_route(
                ACCESS_DENIED_ROUTE,
                PRIORITY_ACCESS_DENY,
                None,
                "Access denied for every client",
            )];
        }

        let rule_count = rule_routes.len();
        let mut routes: Vec<Route> = rule_routes
            .into_iter()
            .enumerate()
            .map(|(index, rule)| Route {
                name: format!("htaccess-{:03}-{}", index + 1, rule.kind),
                ..rule.route
            })
            .collect();
        if rule_count > 1 {
            self.note(
                Severity::Info,
                None,
                "Apache applies these rules strictly in file order; Zentinel orders routes by priority, then match specificity, then declaration order. The converted rules share one priority and are declared in file order, but a later rule with more specific matchers can win over an earlier one",
                Some("Review order-dependent rules in the converted routes".to_string()),
            );
        }

        routes.push(Route {
            name: DEFAULT_ROUTE.to_string(),
            priority: Some(PRIORITY_DEFAULT),
            matchers: vec![path_prefix(DIRECTORY_URL_PREFIX)],
            action: forward_to_origin(None),
            metadata: RouteMetadata {
                description: Some("Requests not handled by a converted .htaccess rule".to_string()),
                ..Default::default()
            },
            ..Default::default()
        });

        for allowed in &policy.allow_lists {
            for route in &mut routes {
                route.matchers.push(RouteMatcher::SourceIp(IpMatch {
                    cidrs: allowed.clone(),
                    allow: true,
                }));
            }
        }

        if let Some(auth) = &policy.basic_auth {
            for route in &mut routes {
                route.metadata.requires_auth = true;
            }
            let route_names: Vec<String> = routes.iter().map(|r| r.name.clone()).collect();
            let realm = auth.realm.clone().unwrap_or_default();
            let user_file = auth
                .user_file
                .clone()
                .unwrap_or_else(|| "(none)".to_string());
            self.diagnostics.agent_suggestions.push(AgentSuggestion {
                agent_type: AgentType::Auth,
                confidence: Confidence::High,
                reason: format!(
                    "AuthType Basic with 'Require valid-user' (realm \"{}\")",
                    realm
                ),
                routes: route_names,
                extracted_config: Some(AgentConfig::Auth(AuthAgentConfig {
                    auth_type: AuthType::Basic,
                    type_config: AuthTypeConfig::Basic {
                        realm: auth.realm.clone(),
                        htpasswd_path: auth.user_file.as_ref().map(Into::into),
                    },
                    ..Default::default()
                })),
                source_locations: auth.locations.clone(),
            });
            self.diagnostics.warnings.push(ConversionWarning {
                severity: Severity::Error,
                source_location: auth.locations.first().cloned(),
                source_directive: String::new(),
                message: format!(
                    "Basic authentication (realm \"{}\", user file {}) became an auth agent suggestion only: the converted routes are NOT protected",
                    realm, user_file
                ),
                suggestion: Some(
                    "Declare the auth agent (--agents auto), point it at the user file and reference it from every route before deploying".to_string(),
                ),
            });
        }

        if !policy.allow_lists.is_empty() {
            routes.push(deny_route(
                ACCESS_ALLOWLIST_FALLBACK_ROUTE,
                PRIORITY_ALLOWLIST_FALLBACK,
                None,
                "Clients outside the allowed addresses",
            ));
        }
        if !policy.deny.is_empty() {
            routes.push(deny_route(
                ACCESS_DENYLIST_ROUTE,
                PRIORITY_ACCESS_DENY,
                Some(policy.deny),
                "Denied client addresses",
            ));
        }

        routes
    }
}

// ----- route helpers ---------------------------------------------------------

fn forward_to_origin(path_rewrite: Option<PathRewrite>) -> RouteAction {
    RouteAction::Forward {
        upstream: ORIGIN_UPSTREAM.to_string(),
        path_rewrite,
        host_rewrite: None,
        timeout_ms: None,
    }
}

fn fixed_response(status_code: u16) -> RouteAction {
    RouteAction::FixedResponse {
        status_code,
        body: None,
        headers: Vec::new(),
    }
}

fn path_prefix(prefix: &str) -> RouteMatcher {
    RouteMatcher::Path(PathMatch {
        pattern: prefix.to_string(),
        match_type: PathMatchType::Prefix,
    })
}

/// A 403 route for the whole directory, optionally limited to client addresses
fn deny_route(
    name: &str,
    priority: i32,
    client_addresses: Option<Vec<String>>,
    description: &str,
) -> Route {
    let mut matchers = vec![path_prefix(DIRECTORY_URL_PREFIX)];
    if let Some(cidrs) = client_addresses {
        matchers.push(RouteMatcher::SourceIp(IpMatch { cidrs, allow: true }));
    }
    Route {
        name: name.to_string(),
        priority: Some(priority),
        matchers,
        action: fixed_response(403),
        metadata: RouteMetadata {
            description: Some(description.to_string()),
            ..Default::default()
        },
        ..Default::default()
    }
}

fn describe(directive: &Directive) -> String {
    format!("{} (line {})", directive.text, directive.location.line)
}

fn section_suggestion(section: &Directive) -> String {
    match section.name.to_ascii_lowercase().as_str() {
        "files" | "filesmatch" => {
            "Add routes matching these file names by hand and apply the same rules to them"
                .to_string()
        }
        "limit" | "limitexcept" => {
            "Add method-matching routes by hand and apply the same rules to them".to_string()
        }
        _ => "Re-create the intent of this section by hand".to_string(),
    }
}

fn collect_leaf_directives<'a>(directives: &'a [Directive], out: &mut Vec<&'a Directive>) {
    for directive in directives {
        if directive.section.is_some() {
            collect_leaf_directives(directive.children(), out);
        } else {
            out.push(directive);
        }
    }
}

/// Directives whose loss would leave the converted config more open than the source
fn is_access_control_directive(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    matches!(
        name.as_str(),
        "require"
            | "order"
            | "allow"
            | "deny"
            | "satisfy"
            | "requireall"
            | "requireany"
            | "requirenone"
    ) || name.starts_with("auth")
        || name.starts_with("ssl")
}

/// Whether a `RewriteRule` carries the [F] flag, read leniently for diagnostics
fn rewrite_rule_forbids(directive: &Directive) -> bool {
    directive.arg(2).is_some_and(|flags| {
        flags
            .trim_start_matches('[')
            .trim_end_matches(']')
            .split(',')
            .any(|f| {
                f.trim().eq_ignore_ascii_case("f") || f.trim().eq_ignore_ascii_case("forbidden")
            })
    })
}

// ----- mod_rewrite helpers ---------------------------------------------------

fn parse_rewrite_flags(raw: Option<&str>) -> Result<RewriteFlags, Unconverted> {
    let mut flags = RewriteFlags::default();
    let Some(raw) = raw else {
        return Ok(flags);
    };
    let Some(inner) = raw.strip_prefix('[').and_then(|r| r.strip_suffix(']')) else {
        return Err(Unconverted::new(format!("malformed flags '{}'", raw)));
    };

    for flag in inner.split(',').map(str::trim).filter(|f| !f.is_empty()) {
        let (name, value) = match flag.split_once('=') {
            Some((name, value)) => (name, Some(value)),
            None => (flag, None),
        };
        match name.to_ascii_lowercase().as_str() {
            "l" | "last" | "end" => flags.last = true,
            "nc" | "nocase" => flags.nocase = true,
            "r" | "redirect" => {
                let status = match value {
                    None => 302,
                    Some(v) => redirect_status(v).ok_or_else(|| {
                        Unconverted::new(format!("unknown redirect status '{}'", v))
                    })?,
                };
                flags.redirect = Some(status);
            }
            "f" | "forbidden" => flags.forbidden = true,
            "g" | "gone" => flags.gone = true,
            "qsa" | "qsappend" => flags.qsappend = true,
            "qsd" | "qsdiscard" => flags.qsdiscard = true,
            // Escaping of the target, and sub-requests, have no proxy-side counterpart.
            "ne" | "noescape" | "ns" | "nosubreq" => {}
            _ => {
                return Err(Unconverted::new(format!(
                    "flag [{}] has no Zentinel equivalent",
                    flag
                )))
            }
        }
    }

    Ok(flags)
}

/// Status of `R=` flags and `Redirect` directives
fn redirect_status(value: &str) -> Option<u16> {
    match value.to_ascii_lowercase().as_str() {
        "permanent" => Some(301),
        "temp" => Some(302),
        "seeother" => Some(303),
        "gone" => Some(410),
        v if v.len() == 3 => v.parse().ok().filter(|s| (100..600).contains(s)),
        _ => None,
    }
}

/// Re-anchor a per-directory `RewriteRule` pattern onto the full URL path.
///
/// Apache matches per-directory patterns against the path with the directory
/// prefix (and its slash) stripped, so `^foo$` sees `foo` for `/foo`. A
/// leading `^` is moved behind the directory prefix. An unanchored pattern may
/// match anywhere after the prefix, so it is wrapped as `^/.*?(?:pattern)`,
/// which keeps capture group numbers. `None` when the pattern has a `^` that
/// cannot be moved (e.g. `^a|^b`).
fn per_directory_pattern_to_path_regex(pattern: &str) -> Option<String> {
    if let Some(rest) = pattern.strip_prefix('^') {
        if has_top_level_alternation(rest) || has_unescaped_caret(rest) {
            return None;
        }
        Some(format!("^{}{}", DIRECTORY_URL_PREFIX, rest))
    } else {
        if has_unescaped_caret(pattern) {
            return None;
        }
        Some(format!("^{}.*?(?:{})", DIRECTORY_URL_PREFIX, pattern))
    }
}

/// Walk a regex, calling `visit(c, depth)` for every unescaped character
/// outside bracket expressions
fn walk_regex(pattern: &str, mut visit: impl FnMut(char, usize) -> bool) -> bool {
    let mut chars = pattern.chars().peekable();
    let mut depth = 0usize;
    let mut in_class = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            chars.next();
            continue;
        }
        if in_class {
            if c == ']' {
                in_class = false;
            }
            continue;
        }
        match c {
            '[' => {
                in_class = true;
                // A leading ']' (or '^]') is a literal member of the class.
                if chars.peek() == Some(&'^') {
                    chars.next();
                }
                if chars.peek() == Some(&']') {
                    chars.next();
                }
            }
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        if visit(c, depth) {
            return true;
        }
    }
    false
}

fn has_top_level_alternation(pattern: &str) -> bool {
    walk_regex(pattern, |c, depth| c == '|' && depth == 0)
}

fn has_unescaped_caret(pattern: &str) -> bool {
    walk_regex(pattern, |c, _| c == '^')
}

fn check_regex(pattern: &str) -> Result<(), Unconverted> {
    regex::Regex::new(pattern).map(|_| ()).map_err(|_| {
        Unconverted::new(format!(
            "regex '{}' uses features Zentinel's regex engine does not support (such as look-around or back-references)",
            pattern
        ))
    })
}

fn has_url_scheme(target: &str) -> bool {
    lazy_static::lazy_static! {
        static ref URL_SCHEME: regex::Regex = regex::Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*://").unwrap();
    }
    URL_SCHEME.is_match(target)
}

fn has_condition_backreference(target: &str) -> bool {
    lazy_static::lazy_static! {
        static ref COND_BACKREF: regex::Regex = regex::Regex::new(r"%[0-9]").unwrap();
    }
    COND_BACKREF.is_match(target)
}

/// Write `$N` back-references as `${N}`, so `$1abc` cannot be read as a group
/// named `1abc` by regex replacement syntax
fn braced_backreferences(target: &str) -> String {
    lazy_static::lazy_static! {
        static ref BACKREF: regex::Regex = regex::Regex::new(r"\$([0-9])").unwrap();
    }
    BACKREF.replace_all(target, "$${${1}}").into_owned()
}

/// For patterns whose first group captures the whole request path, whether
/// that capture includes the leading slash.
///
/// `per_directory` patterns see the path without the directory prefix, so
/// their capture never includes it.
fn whole_path_capture(pattern: &str, per_directory: bool) -> Option<bool> {
    const WHOLE_PATH: &[&str] = &["^(.*)$", "^(.*)", "(.*)$", "(.*)"];
    const AFTER_SLASH: &[&str] = &["^/(.*)$", "^/(.*)", "^/?(.*)$", "^/?(.*)"];
    if WHOLE_PATH.contains(&pattern) {
        Some(!per_directory)
    } else if AFTER_SLASH.contains(&pattern) && (!per_directory || pattern.starts_with("^/?")) {
        Some(false)
    } else {
        None
    }
}

/// The redirect URL for a target of the form `<url>/$1` or `<url>$1`, where
/// `$1` is the whole request path, as a `preserve_path` redirect
fn preserve_path_url(target: &str, capture_includes_slash: bool) -> Option<String> {
    let prefix = target.strip_suffix("$1")?;
    if prefix.contains('$') {
        return None;
    }
    let url = if capture_includes_slash {
        if prefix.ends_with('/') {
            return None;
        }
        prefix
    } else {
        prefix.strip_suffix('/')?
    };
    (!url.is_empty()).then(|| url.to_string())
}

fn normalize_rewrite_base(base: &str) -> String {
    let mut base = base.to_string();
    if !base.starts_with('/') {
        base.insert(0, '/');
    }
    if !base.ends_with('/') {
        base.push('/');
    }
    base
}

/// Whether the last path segment has a file extension, so sub-paths are not
/// expected below it
fn looks_like_file(path: &str) -> bool {
    !path.ends_with('/') && path.rsplit('/').next().is_some_and(|s| s.contains('.'))
}

/// Map `RewriteCond`s to route matchers. Conditions are ANDed, except that
/// `[OR]` joins a condition with the next one.
fn map_rewrite_conditions(conditions: &[&Directive]) -> Result<Vec<RouteMatcher>, Unconverted> {
    let mut matchers = Vec::new();
    let mut or_group: Vec<RouteMatcher> = Vec::new();

    for condition in conditions {
        let (matcher, or_next) =
            map_rewrite_condition(condition).map_err(|unconverted| Unconverted {
                message: format!(
                    "RewriteCond '{}' (line {}): {}",
                    condition.text, condition.location.line, unconverted.message
                ),
                suggestion: unconverted.suggestion,
            })?;
        or_group.push(matcher);
        if !or_next {
            matchers.push(collapse_or(std::mem::take(&mut or_group)));
        }
    }
    if !or_group.is_empty() {
        matchers.push(collapse_or(or_group));
    }

    Ok(matchers)
}

fn collapse_or(mut group: Vec<RouteMatcher>) -> RouteMatcher {
    if group.len() == 1 {
        group.remove(0)
    } else {
        RouteMatcher::Or { matchers: group }
    }
}

/// Map one `RewriteCond` to a matcher; the flag says whether `[OR]` was set
fn map_rewrite_condition(condition: &Directive) -> Result<(RouteMatcher, bool), Unconverted> {
    let (Some(test), Some(raw_pattern)) = (condition.arg(0), condition.arg(1)) else {
        return Err(Unconverted::new(
            "needs a test string and a condition pattern",
        ));
    };
    if test.eq_ignore_ascii_case("expr") {
        return Err(Unconverted::new(
            "expression conditions have no route-matcher equivalent",
        ));
    }

    let mut nocase = false;
    let mut or_next = false;
    if let Some(raw_flags) = condition.arg(2) {
        let Some(inner) = raw_flags
            .strip_prefix('[')
            .and_then(|r| r.strip_suffix(']'))
        else {
            return Err(Unconverted::new(format!("malformed flags '{}'", raw_flags)));
        };
        for flag in inner.split(',').map(str::trim).filter(|f| !f.is_empty()) {
            match flag.to_ascii_lowercase().as_str() {
                "nc" | "nocase" => nocase = true,
                "or" | "ornext" => or_next = true,
                "nv" | "novary" => {}
                _ => {
                    return Err(Unconverted::new(format!(
                        "flag [{}] has no Zentinel equivalent",
                        flag
                    )))
                }
            }
        }
    }

    let (negated, pattern) = match raw_pattern.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, raw_pattern),
    };
    if matches!(
        pattern,
        "-d" | "-f" | "-F" | "-h" | "-l" | "-L" | "-s" | "-U" | "-x"
    ) {
        return Err(Unconverted::new(format!(
            "file-system test '{}' cannot be evaluated by a proxy route",
            raw_pattern
        ))
        .with_suggestion(format!(
            "Unmatched requests are forwarded to '{}'; if that origin still applies this .htaccess, it keeps handling this rule",
            ORIGIN_UPSTREAM
        )));
    }
    if pattern.starts_with('-') || pattern.starts_with('<') || pattern.starts_with('>') {
        return Err(Unconverted::new(format!(
            "comparison '{}' has no route-matcher equivalent",
            raw_pattern
        )));
    }
    if negated {
        return Err(Unconverted::new(
            "negated condition: routes have no 'does not match' condition",
        ));
    }
    let exact = pattern.strip_prefix('=');

    let matcher = match test {
        "%{HTTP_HOST}" => {
            let host = match exact {
                Some(value) => Some(value.to_string()),
                None => literal_from_anchored_regex(pattern, true),
            }
            .filter(|h| !h.is_empty())
            .ok_or_else(|| {
                Unconverted::new(
                    "only an exact host name (such as ^www\\.example\\.com$) can be matched",
                )
            })?;
            RouteMatcher::Host(HostMatch {
                patterns: vec![host.to_ascii_lowercase()],
                exact: true,
            })
        }
        "%{REQUEST_METHOD}" => {
            let methods = match exact {
                Some(value) => http_method(value).map(|m| vec![m]),
                None => methods_from_regex(pattern, nocase),
            }
            .ok_or_else(|| {
                Unconverted::new("only exact HTTP methods (such as ^(GET|HEAD)$) can be matched")
            })?;
            RouteMatcher::Method { methods }
        }
        "%{REQUEST_URI}" => match exact {
            Some(value) => RouteMatcher::Path(PathMatch {
                pattern: value.to_string(),
                match_type: PathMatchType::Exact,
            }),
            None => {
                let regex = if nocase {
                    format!("(?i){}", pattern)
                } else {
                    pattern.to_string()
                };
                check_regex(&regex)?;
                RouteMatcher::Path(PathMatch {
                    pattern: regex,
                    match_type: PathMatchType::Regex,
                })
            }
        },
        "%{HTTPS}" | "%{SERVER_PORT}" | "%{REQUEST_SCHEME}" => {
            return Err(Unconverted::new(format!(
                "{} depends on the listener, not the route",
                test
            ))
            .with_suggestion("Redirect HTTP to HTTPS on the HTTP listener instead of per route"));
        }
        _ => {
            let Some(header) = request_header_name(test) else {
                return Err(Unconverted::new(format!(
                    "test string '{}' has no route-matcher equivalent",
                    test
                )));
            };
            if nocase {
                return Err(Unconverted::new(
                    "case-insensitive header values cannot be matched",
                ));
            }
            let value = match exact {
                Some(value) => Some(value.to_string()),
                None => literal_from_anchored_regex(pattern, false),
            }
            .filter(|v| !v.is_empty())
            .ok_or_else(|| Unconverted::new("only exact header values can be matched"))?;
            RouteMatcher::Header(HeaderMatch {
                name: header,
                pattern: value,
                regex: false,
            })
        }
    };

    Ok((matcher, or_next))
}

/// Request header named by a `RewriteCond` test string
fn request_header_name(test: &str) -> Option<String> {
    if let Some(name) = test
        .strip_prefix("%{HTTP:")
        .and_then(|t| t.strip_suffix('}'))
    {
        return (!name.is_empty()).then(|| name.to_string());
    }
    let name = match test {
        "%{HTTP_USER_AGENT}" => "User-Agent",
        "%{HTTP_REFERER}" => "Referer",
        "%{HTTP_COOKIE}" => "Cookie",
        "%{HTTP_ACCEPT}" => "Accept",
        "%{HTTP_FORWARDED}" => "Forwarded",
        _ => return None,
    };
    Some(name.to_string())
}

/// The literal text matched by a `^...$` regex without metacharacters.
///
/// `allow_unescaped_dot` accepts `.` as a literal dot, for host names where
/// `^www.example.com$` is common and the only realistic match is the literal.
fn literal_from_anchored_regex(pattern: &str, allow_unescaped_dot: bool) -> Option<String> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let mut literal = String::new();
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                let escaped = chars.next()?;
                if !escaped.is_ascii_punctuation() {
                    return None;
                }
                literal.push(escaped);
            }
            '.' if allow_unescaped_dot => literal.push('.'),
            '.' | '*' | '+' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' => {
                return None
            }
            _ => literal.push(c),
        }
    }
    Some(literal)
}

/// Methods of `^GET$`, `^(GET|HEAD)$` or `^(?:GET|HEAD)$`
fn methods_from_regex(pattern: &str, nocase: bool) -> Option<Vec<HttpMethod>> {
    let inner = pattern.strip_prefix('^')?.strip_suffix('$')?;
    let inner = inner
        .strip_prefix("(?:")
        .or_else(|| inner.strip_prefix('('))
        .and_then(|i| i.strip_suffix(')'))
        .unwrap_or(inner);
    inner
        .split('|')
        .map(|m| {
            if !nocase && m.chars().any(|c| c.is_ascii_lowercase()) {
                return None;
            }
            http_method(m)
        })
        .collect()
}

fn http_method(name: &str) -> Option<HttpMethod> {
    Some(match name.to_ascii_uppercase().as_str() {
        "GET" => HttpMethod::Get,
        "POST" => HttpMethod::Post,
        "PUT" => HttpMethod::Put,
        "DELETE" => HttpMethod::Delete,
        "PATCH" => HttpMethod::Patch,
        "HEAD" => HttpMethod::Head,
        "OPTIONS" => HttpMethod::Options,
        "CONNECT" => HttpMethod::Connect,
        "TRACE" => HttpMethod::Trace,
        _ => return None,
    })
}

/// Convert an Apache client address (IP, partial IPv4 such as `10.1`,
/// `net/prefix` or `net/netmask`) to an address or CIDR string; `None` for
/// host names and anything else
fn apache_address_to_cidr(value: &str) -> Option<String> {
    if let Some((net, mask)) = value.split_once('/') {
        let net: IpAddr = net.parse().ok()?;
        let prefix = match mask.parse::<u8>() {
            Ok(prefix) => prefix,
            Err(_) => ipnet::ipv4_mask_to_prefix(mask.parse::<Ipv4Addr>().ok()?).ok()?,
        };
        let network = ipnet::IpNet::new(net, prefix).ok()?;
        return Some(network.trunc().to_string());
    }
    if let Ok(ip) = value.parse::<IpAddr>() {
        return Some(ip.to_string());
    }

    // Partial IPv4: "10.1" or "10.1." means 10.1.0.0/16.
    let octets: Vec<&str> = value.trim_end_matches('.').split('.').collect();
    if octets.len() > 3
        || octets
            .iter()
            .any(|o| o.is_empty() || o.parse::<u8>().is_err())
    {
        return None;
    }
    let mut full = octets.clone();
    full.resize(4, "0");
    Some(format!("{}/{}", full.join("."), octets.len() * 8))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parsers::apache::ApacheParser;
    use crate::parsers::Parser;

    fn convert(content: &str) -> ParseOutput {
        let mut ctx = ParseContext::new(".htaccess".into(), content.to_string());
        ApacheParser::new().parse(&mut ctx).expect("parses")
    }

    fn errors(output: &ParseOutput) -> Vec<&str> {
        output
            .diagnostics
            .warnings
            .iter()
            .filter(|w| w.severity == Severity::Error)
            .map(|w| w.message.as_str())
            .collect()
    }

    fn route<'a>(output: &'a ParseOutput, name: &str) -> &'a Route {
        output
            .config
            .routes
            .iter()
            .find(|r| r.name == name)
            .unwrap_or_else(|| panic!("route {} missing", name))
    }

    fn source_ip_matchers(route: &Route) -> Vec<&IpMatch> {
        route
            .matchers
            .iter()
            .filter_map(|m| match m {
                RouteMatcher::SourceIp(ip) => Some(ip),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn test_order_deny_allow_allowlist_restricts_every_route() {
        let output = convert(
            "Order deny,allow\nDeny from all\nAllow from 10.0.0.0/8\nRedirect 301 /a.html /b.html\n",
        );
        assert!(errors(&output).is_empty());
        for name in ["htaccess-001-redirect", DEFAULT_ROUTE] {
            let ips = source_ip_matchers(route(&output, name));
            assert_eq!(ips.len(), 1);
            assert_eq!(ips[0].cidrs, vec!["10.0.0.0/8"]);
        }
        let fallback = route(&output, ACCESS_ALLOWLIST_FALLBACK_ROUTE);
        assert!(matches!(
            fallback.action,
            RouteAction::FixedResponse {
                status_code: 403,
                ..
            }
        ));
        assert!(source_ip_matchers(fallback).is_empty());
    }

    #[test]
    fn test_require_ip_or_valid_user_is_an_error_not_a_silent_drop() {
        let output = convert(
            "AuthType Basic\nAuthName x\nAuthUserFile /p\nRequire ip 10.0.0.1\nRequire valid-user\n",
        );
        assert!(!errors(&output).is_empty());
        assert!(errors(&output).iter().all(|e| e.contains("NOT enforced")));
        assert!(output.diagnostics.agent_suggestions.is_empty());
        assert!(source_ip_matchers(route(&output, DEFAULT_ROUTE)).is_empty());
    }

    #[test]
    fn test_require_host_is_an_error() {
        let output = convert("Require host example.com\n");
        assert_eq!(errors(&output).len(), 1);
        assert!(errors(&output)[0].contains("NOT enforced"));
    }

    #[test]
    fn test_satisfy_any_is_an_error() {
        let output = convert(
            "AuthType Basic\nRequire valid-user\nOrder deny,allow\nDeny from all\nAllow from 10.0.0.1\nSatisfy Any\n",
        );
        assert!(errors(&output).iter().any(|e| e.contains("Satisfy Any")));
        assert!(output.diagnostics.agent_suggestions.is_empty());
        assert!(source_ip_matchers(route(&output, DEFAULT_ROUTE)).is_empty());
    }

    #[test]
    fn test_basic_auth_marks_routes_and_reports_they_are_unprotected() {
        let output = convert(
            "AuthType Basic\nAuthName \"Members\"\nAuthUserFile /srv/.htpasswd\nRequire valid-user\n",
        );
        assert!(route(&output, DEFAULT_ROUTE).metadata.requires_auth);
        assert!(errors(&output).iter().any(|e| e.contains("NOT protected")));
        let suggestion = &output.diagnostics.agent_suggestions[0];
        assert_eq!(suggestion.agent_type, AgentType::Auth);
        assert!(matches!(
            &suggestion.extracted_config,
            Some(AgentConfig::Auth(AuthAgentConfig {
                type_config: AuthTypeConfig::Basic { realm: Some(realm), htpasswd_path: Some(path) },
                ..
            })) if realm == "Members" && path.to_str() == Some("/srv/.htpasswd")
        ));
    }

    #[test]
    fn test_access_control_in_files_section_is_an_error() {
        let output = convert("<FilesMatch \"\\.env$\">\n  Deny from all\n</FilesMatch>\n");
        assert_eq!(errors(&output).len(), 1);
        assert_eq!(output.diagnostics.skipped.len(), 2);
    }

    #[test]
    fn test_negated_ifmodule_is_reported() {
        let output =
            convert("<IfModule !mod_rewrite.c>\n  ErrorDocument 404 /index.php\n</IfModule>\n");
        assert!(output
            .diagnostics
            .warnings
            .iter()
            .any(|w| w.severity == Severity::Warning
                && w.message.contains("<IfModule !mod_rewrite.c>")));
    }

    #[test]
    fn test_rules_without_rewrite_engine_are_reported() {
        let output = convert("RewriteRule ^a$ /b [L]\n");
        assert_eq!(output.config.routes.len(), 1);
        assert!(output
            .diagnostics
            .warnings
            .iter()
            .any(|w| w.severity == Severity::Warning && w.message.contains("RewriteEngine On")));
    }

    #[test]
    fn test_or_conditions_become_or_matcher() {
        let output = convert(
            "RewriteEngine On\nRewriteCond %{HTTP_HOST} ^a\\.example$ [OR]\nRewriteCond %{HTTP_HOST} ^b\\.example$\nRewriteRule ^(.*)$ https://example.com/$1 [R=301,L]\n",
        );
        let rule = route(&output, "htaccess-001-redirect");
        assert!(matches!(&rule.matchers[1], RouteMatcher::Or { matchers } if matchers.len() == 2));
        assert!(matches!(
            &rule.action,
            RouteAction::Redirect { url, status_code: 301, preserve_path: true } if url == "https://example.com"
        ));
    }

    #[test]
    fn test_forbidding_rule_that_cannot_be_converted_is_an_error() {
        let output = convert(
            "RewriteEngine On\nRewriteCond %{QUERY_STRING} union [NC]\nRewriteRule .* - [F]\n",
        );
        assert_eq!(errors(&output).len(), 1);
        assert!(output.config.routes.iter().all(|r| r.name == DEFAULT_ROUTE));
    }

    #[test]
    fn test_per_directory_pattern_to_path_regex() {
        assert_eq!(
            per_directory_pattern_to_path_regex("^old\\.html$").as_deref(),
            Some("^/old\\.html$")
        );
        assert_eq!(
            per_directory_pattern_to_path_regex("^(.*)$").as_deref(),
            Some("^/(.*)$")
        );
        assert_eq!(
            per_directory_pattern_to_path_regex("^$").as_deref(),
            Some("^/$")
        );
        assert_eq!(
            per_directory_pattern_to_path_regex(".").as_deref(),
            Some("^/.*?(?:.)")
        );
        assert_eq!(
            per_directory_pattern_to_path_regex("\\.(bak|sql)$").as_deref(),
            Some("^/.*?(?:\\.(bak|sql)$)")
        );
        assert_eq!(
            per_directory_pattern_to_path_regex("[^/]+$").as_deref(),
            Some("^/.*?(?:[^/]+$)")
        );
        assert_eq!(per_directory_pattern_to_path_regex("^a|^b"), None);
        assert_eq!(per_directory_pattern_to_path_regex("a|^b"), None);
    }

    #[test]
    fn test_unanchored_pattern_does_not_match_directory_root() {
        // Apache never matches '.' against the root request, whose
        // per-directory path is empty.
        let regex = regex::Regex::new(&per_directory_pattern_to_path_regex(".").unwrap()).unwrap();
        assert!(!regex.is_match("/"));
        assert!(regex.is_match("/blog/post"));
    }

    #[test]
    fn test_literal_from_anchored_regex() {
        assert_eq!(
            literal_from_anchored_regex("^www\\.example\\.com$", false).as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            literal_from_anchored_regex("^www.example.com$", true).as_deref(),
            Some("www.example.com")
        );
        assert_eq!(
            literal_from_anchored_regex("^www.example.com$", false),
            None
        );
        assert_eq!(
            literal_from_anchored_regex("^(www\\.)?example\\.com$", true),
            None
        );
        assert_eq!(literal_from_anchored_regex("example\\.com$", true), None);
        assert_eq!(literal_from_anchored_regex("^\\d+$", true), None);
    }

    #[test]
    fn test_methods_from_regex() {
        assert_eq!(
            methods_from_regex("^(GET|HEAD)$", false),
            Some(vec![HttpMethod::Get, HttpMethod::Head])
        );
        assert_eq!(
            methods_from_regex("^POST$", false),
            Some(vec![HttpMethod::Post])
        );
        assert_eq!(methods_from_regex("^post$", false), None);
        assert_eq!(
            methods_from_regex("^post$", true),
            Some(vec![HttpMethod::Post])
        );
        assert_eq!(methods_from_regex("^(PROPFIND)$", false), None);
    }

    #[test]
    fn test_apache_address_to_cidr() {
        assert_eq!(
            apache_address_to_cidr("192.168.1.10").as_deref(),
            Some("192.168.1.10")
        );
        assert_eq!(
            apache_address_to_cidr("10.0.0.0/8").as_deref(),
            Some("10.0.0.0/8")
        );
        assert_eq!(
            apache_address_to_cidr("10.1.2.3/255.255.0.0").as_deref(),
            Some("10.1.0.0/16")
        );
        assert_eq!(
            apache_address_to_cidr("10.1").as_deref(),
            Some("10.1.0.0/16")
        );
        assert_eq!(
            apache_address_to_cidr("172.16.").as_deref(),
            Some("172.16.0.0/16")
        );
        assert_eq!(
            apache_address_to_cidr("2001:db8::/32").as_deref(),
            Some("2001:db8::/32")
        );
        assert_eq!(apache_address_to_cidr("example.com"), None);
        assert_eq!(apache_address_to_cidr("env=let_me_in"), None);
    }

    #[test]
    fn test_whole_path_redirects() {
        // RewriteRule ^(.*)$ https://www.example.com/$1
        assert_eq!(whole_path_capture("^(.*)$", true), Some(false));
        assert_eq!(
            preserve_path_url("https://www.example.com/$1", false).as_deref(),
            Some("https://www.example.com")
        );
        // RedirectMatch ^(.*)$ https://new.example.com$1
        assert_eq!(whole_path_capture("^(.*)$", false), Some(true));
        assert_eq!(
            preserve_path_url("https://new.example.com$1", true).as_deref(),
            Some("https://new.example.com")
        );
        // RedirectMatch ^/(.*)$ https://new.example.com/$1
        assert_eq!(whole_path_capture("^/(.*)$", false), Some(false));
        // A per-directory pattern never sees the leading slash.
        assert_eq!(whole_path_capture("^/(.*)$", true), None);
        assert_eq!(whole_path_capture("^blog/(.*)$", true), None);
        assert_eq!(preserve_path_url("https://x.example/$1/$2", false), None);
        assert_eq!(preserve_path_url("https://x.example/$1.html", false), None);
    }

    #[test]
    fn test_braced_backreferences() {
        assert_eq!(
            braced_backreferences("/index.php?p=$1"),
            "/index.php?p=${1}"
        );
        assert_eq!(braced_backreferences("/$1abc/$2"), "/${1}abc/${2}");
    }

    #[test]
    fn test_parse_rewrite_flags() {
        let flags = parse_rewrite_flags(Some("[R=301,L,NC]")).ok().unwrap();
        assert_eq!(flags.redirect, Some(301));
        assert!(flags.last && flags.nocase);

        let flags = parse_rewrite_flags(Some("[redirect=permanent]"))
            .ok()
            .unwrap();
        assert_eq!(flags.redirect, Some(301));

        assert!(parse_rewrite_flags(Some("[P]")).is_err());
        assert!(parse_rewrite_flags(Some("[E=HTTP_AUTHORIZATION:%1]")).is_err());
        assert!(parse_rewrite_flags(Some("L")).is_err());
    }
}
