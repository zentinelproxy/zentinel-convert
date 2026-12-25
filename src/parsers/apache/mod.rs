//! Apache `.htaccess` parser
//!
//! Converts the per-directory subset of Apache configuration that shared
//! hosting sites ship in `.htaccess` files: mod_rewrite (`RewriteEngine`,
//! `RewriteBase`, `RewriteCond`, `RewriteRule`), mod_alias (`Redirect`,
//! `RedirectMatch`, `RedirectPermanent`, `RedirectTemp`), access control
//! (`Require`, `Order`/`Allow`/`Deny`, `Satisfy`), Basic auth (`AuthType`,
//! `AuthName`, `AuthUserFile`), `ErrorDocument`, `Options` and
//! `DirectoryIndex`.
//!
//! # Flattening model
//!
//! Apache evaluates `.htaccess` per directory at request time, merging it with
//! the parent directories' configuration. The converter flattens one file into
//! Zentinel routes under these assumptions:
//!
//! - The file sits at the document root, so its directory is URL prefix `/`.
//!   Per-directory `RewriteRule` patterns, which Apache matches against the
//!   path with that prefix stripped, are re-anchored onto the full path.
//! - Configuration inherited from parent directories or the server config is
//!   unknown and not represented.
//! - The file names no backend. Everything the file does not handle itself is
//!   forwarded by a catch-all route to the placeholder upstream
//!   `htaccess-origin`, which stands for the backend that served this
//!   directory before (Apache, PHP-FPM, ...). `DirectoryIndex` is left to
//!   that origin: a proxy-side rewrite would change the request URI the
//!   application sees, unlike Apache's internal sub-request.
//! - Rules are converted in Apache's evaluation order: `RewriteRule`s in file
//!   order, then mod_alias redirects. Each rule becomes a terminal route;
//!   Apache's re-injection of internally rewritten URLs into the per-directory
//!   rules is not reproduced (a single pass).
//! - `<IfModule mod>` sections are assumed to have their module loaded, so
//!   their contents apply and `<IfModule !mod>` contents do not.
//! - Access control applies before every rule, as it does in Apache: an IP
//!   allowlist adds a source-IP matcher to every route plus a low-priority
//!   catch-all 403, a denylist adds a critical-priority 403 route, and "deny
//!   all" leaves a single 403 route.
//!
//! # Diagnostics
//!
//! Nothing is dropped silently. Anything the converter cannot represent
//! faithfully is reported as "could not convert":
//!
//! - `Severity::Error` when the lost behaviour is access control or
//!   authentication, because the converted config would then be more open
//!   than the source.
//! - `Severity::Warning` for every other directive or rule that was not
//!   converted, or converted with a known behaviour difference.
//! - `Severity::Info` for the flattening assumptions above.

mod mapping;
mod parser;

pub use parser::ApacheParser;

use crate::ir::SourceLocation;
use std::path::PathBuf;

/// Parsed `.htaccess` file
#[derive(Debug, Clone, Default)]
pub struct HtaccessConfig {
    pub directives: Vec<Directive>,
}

/// An Apache directive, or a section container such as `<IfModule mod_rewrite.c>`
#[derive(Debug, Clone)]
pub struct Directive {
    /// Directive name as written (Apache directive names are case-insensitive)
    pub name: String,
    pub args: Vec<String>,
    /// Children of a section container; `None` for a plain directive
    pub section: Option<Vec<Directive>>,
    /// The directive line as written, for diagnostics
    pub text: String,
    pub location: SourceLocation,
}

impl Directive {
    pub fn new(name: impl Into<String>, line: usize, file: PathBuf) -> Self {
        Self {
            name: name.into(),
            args: Vec::new(),
            section: None,
            text: String::new(),
            location: SourceLocation::new(file, line),
        }
    }

    /// Case-insensitive directive name check
    pub fn is(&self, name: &str) -> bool {
        self.name.eq_ignore_ascii_case(name)
    }

    /// Get the first argument
    pub fn first_arg(&self) -> Option<&str> {
        self.args.first().map(|s| s.as_str())
    }

    /// Get argument at index
    pub fn arg(&self, index: usize) -> Option<&str> {
        self.args.get(index).map(|s| s.as_str())
    }

    /// Get section children
    pub fn children(&self) -> &[Directive] {
        self.section.as_deref().unwrap_or(&[])
    }
}
