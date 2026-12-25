//! Golden file tests for zentinel-convert
//!
//! These tests convert fixture files and compare the KDL output against snapshots.
//! Run `cargo insta review` to update snapshots after intentional changes.

use zentinel_convert::emitter::{EmitterOptions, KdlEmitter};
use zentinel_convert::parsers::{ParseContext, ParserRegistry};
use zentinel_convert::SourceFormat;
use std::fs;
use std::path::PathBuf;

fn convert_fixture(fixture_path: &str) -> String {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture_path);

    let content = fs::read_to_string(&path).expect("Failed to read fixture file");

    let registry = ParserRegistry::new();
    let parser = registry
        .detect_format(&path, &content)
        .expect("Failed to detect format");

    let mut ctx = ParseContext::new(path, content);
    let output = parser.parse(&mut ctx).expect("Failed to parse config");

    let emitter = KdlEmitter::new(EmitterOptions::default());
    emitter.emit(&output.config).expect("Failed to emit KDL")
}

#[test]
fn test_nginx_basic() {
    let kdl = convert_fixture("nginx/basic.conf");
    insta::assert_snapshot!("nginx_basic", kdl);
}

#[test]
fn test_nginx_with_includes() {
    let kdl = convert_fixture("nginx/with_includes.conf");
    insta::assert_snapshot!("nginx_with_includes", kdl);
}

#[test]
fn test_haproxy_basic() {
    let kdl = convert_fixture("haproxy/basic.cfg");
    insta::assert_snapshot!("haproxy_basic", kdl);
}

#[test]
fn test_traefik_basic() {
    let kdl = convert_fixture("traefik/basic.yaml");
    insta::assert_snapshot!("traefik_basic", kdl);
}

#[test]
fn test_caddy_basic() {
    let kdl = convert_fixture("caddy/Caddyfile");
    insta::assert_snapshot!("caddy_basic", kdl);
}

#[test]
fn test_envoy_basic() {
    let kdl = convert_fixture("envoy/basic.yaml");
    insta::assert_snapshot!("envoy_basic", kdl);
}

/// Convert an Apache fixture, returning the KDL and a one-line-per-entry
/// rendering of the conversion warnings, so "could not convert" reports are
/// reviewed alongside the output.
fn convert_apache_fixture(fixture_path: &str) -> (String, String) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture_path);
    let content = fs::read_to_string(&path).expect("Failed to read fixture file");

    let registry = ParserRegistry::new();
    let parser = registry
        .detect_format(&path, &content)
        .expect("Failed to detect format");
    assert_eq!(parser.format(), SourceFormat::Apache);

    let mut ctx = ParseContext::new(path, content);
    let output = parser.parse(&mut ctx).expect("Failed to parse config");

    let emitter = KdlEmitter::new(EmitterOptions::default());
    let kdl = emitter.emit(&output.config).expect("Failed to emit KDL");

    let warnings = output
        .diagnostics
        .warnings
        .iter()
        .map(|w| {
            let line = w
                .source_location
                .as_ref()
                .map(|l| format!("line {}", l.line))
                .unwrap_or_else(|| "file".to_string());
            format!("{:?} [{}] {}", w.severity, line, w.message)
        })
        .collect::<Vec<_>>()
        .join("\n");

    (kdl, warnings)
}

#[test]
fn test_apache_basic() {
    let (kdl, warnings) = convert_apache_fixture("apache/basic.htaccess");
    insta::assert_snapshot!("apache_basic", kdl);
    insta::assert_snapshot!("apache_basic_warnings", warnings);
}

#[test]
fn test_apache_access() {
    let (kdl, warnings) = convert_apache_fixture("apache/access.htaccess");
    insta::assert_snapshot!("apache_access", kdl);
    insta::assert_snapshot!("apache_access_warnings", warnings);
}

#[test]
fn test_apache_deny_all() {
    let (kdl, warnings) = convert_apache_fixture("apache/deny_all.htaccess");
    insta::assert_snapshot!("apache_deny_all", kdl);
    insta::assert_snapshot!("apache_deny_all_warnings", warnings);
}
