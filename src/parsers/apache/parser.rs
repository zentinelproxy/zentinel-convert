//! Apache `.htaccess` parser

use super::mapping::map_htaccess_to_ir;
use super::{Directive, HtaccessConfig};
use crate::ir::SourceFormat;
use crate::parsers::{FormatSignature, ParseContext, ParseError, ParseOutput, Parser};
use std::path::Path;

/// Apache `.htaccess` parser
pub struct ApacheParser;

impl ApacheParser {
    pub fn new() -> Self {
        Self
    }

    /// Parse `.htaccess` content into directives, nesting section containers
    fn parse_content(content: &str, file: &Path) -> Result<HtaccessConfig, ParseError> {
        // Open sections: (opening directive, children collected so far)
        let mut open_sections: Vec<(Directive, Vec<Directive>)> = Vec::new();
        let mut top_level: Vec<Directive> = Vec::new();

        for (line_num, text) in Self::logical_lines(content) {
            let trimmed = text.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }

            if let Some(closing) = trimmed.strip_prefix("</") {
                let name = closing.trim_end_matches('>').trim();
                let Some((mut section, children)) = open_sections.pop() else {
                    return Err(Self::syntax_error(
                        file,
                        line_num,
                        format!("</{}> without matching <{}>", name, name),
                    ));
                };
                if !section.is(name) {
                    return Err(Self::syntax_error(
                        file,
                        line_num,
                        format!("</{}> closes <{}>", name, section.name),
                    ));
                }
                section.section = Some(children);
                Self::push(&mut open_sections, &mut top_level, section);
                continue;
            }

            if let Some(opening) = trimmed.strip_prefix('<') {
                let Some(inner) = opening.strip_suffix('>') else {
                    return Err(Self::syntax_error(
                        file,
                        line_num,
                        format!("section opening is missing '>': {}", trimmed),
                    ));
                };
                let mut parts = Self::split_args(inner);
                if parts.is_empty() {
                    return Err(Self::syntax_error(
                        file,
                        line_num,
                        "empty section name".into(),
                    ));
                }
                let name = parts.remove(0);
                let mut section = Directive::new(name, line_num, file.to_path_buf());
                section.args = parts;
                section.text = trimmed.to_string();
                open_sections.push((section, Vec::new()));
                continue;
            }

            let mut parts = Self::split_args(trimmed);
            let name = parts.remove(0);
            let mut directive = Directive::new(name, line_num, file.to_path_buf());
            directive.args = parts;
            directive.text = trimmed.to_string();
            Self::push(&mut open_sections, &mut top_level, directive);
        }

        if let Some((section, _)) = open_sections.pop() {
            return Err(Self::syntax_error(
                file,
                section.location.line,
                format!("<{}> is never closed", section.name),
            ));
        }

        Ok(HtaccessConfig {
            directives: top_level,
        })
    }

    /// Add a directive to the innermost open section, or the top level
    fn push(
        open_sections: &mut [(Directive, Vec<Directive>)],
        top_level: &mut Vec<Directive>,
        directive: Directive,
    ) {
        match open_sections.last_mut() {
            Some((_, children)) => children.push(directive),
            None => top_level.push(directive),
        }
    }

    /// Join backslash-continued lines, keeping the number of the first line
    fn logical_lines(content: &str) -> Vec<(usize, String)> {
        let mut lines = Vec::new();
        let mut pending: Option<(usize, String)> = None;

        for (index, raw) in content.lines().enumerate() {
            let (continues, part) = match raw.strip_suffix('\\') {
                Some(head) => (true, head),
                None => (false, raw),
            };
            let text = match pending.take() {
                Some((start, head)) => {
                    (start, format!("{} {}", head.trim_end(), part.trim_start()))
                }
                None => (index + 1, part.to_string()),
            };
            if continues {
                pending = Some(text);
            } else {
                lines.push(text);
            }
        }
        if let Some(last) = pending {
            lines.push(last);
        }

        lines
    }

    /// Split directive arguments on whitespace, honouring single and double
    /// quotes. Inside quotes, a backslash before the quote character escapes
    /// it; every other backslash is kept, so regex escapes such as `\.` survive.
    fn split_args(line: &str) -> Vec<String> {
        let mut parts = Vec::new();
        let mut current = String::new();
        let mut in_token = false;
        let mut quote: Option<char> = None;
        let mut chars = line.chars().peekable();

        while let Some(c) = chars.next() {
            match quote {
                Some(q) => {
                    if c == '\\' && chars.peek() == Some(&q) {
                        current.push(q);
                        chars.next();
                    } else if c == q {
                        quote = None;
                    } else {
                        current.push(c);
                    }
                }
                None => match c {
                    '"' | '\'' if !in_token => {
                        quote = Some(c);
                        in_token = true;
                    }
                    ' ' | '\t' => {
                        if in_token {
                            parts.push(std::mem::take(&mut current));
                            in_token = false;
                        }
                    }
                    _ => {
                        current.push(c);
                        in_token = true;
                    }
                },
            }
        }
        if in_token {
            parts.push(current);
        }

        parts
    }

    fn syntax_error(file: &Path, line: usize, message: String) -> ParseError {
        ParseError::Syntax {
            file: file.to_path_buf(),
            line,
            column: None,
            message,
        }
    }
}

impl Default for ApacheParser {
    fn default() -> Self {
        Self::new()
    }
}

impl Parser for ApacheParser {
    fn format(&self) -> SourceFormat {
        SourceFormat::Apache
    }

    fn can_parse(&self, path: &Path, content: &str) -> bool {
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if name.eq_ignore_ascii_case(".htaccess") || name.ends_with(".htaccess") {
                return true;
            }
        }

        self.signatures().iter().any(|sig| {
            regex::Regex::new(sig.pattern)
                .map(|re| re.is_match(content))
                .unwrap_or(false)
        })
    }

    fn parse(&self, ctx: &mut ParseContext) -> Result<ParseOutput, ParseError> {
        let config = Self::parse_content(&ctx.content, &ctx.primary_path)?;
        map_htaccess_to_ir(config, ctx)
    }

    fn extensions(&self) -> &[&str] {
        &["htaccess"]
    }

    fn signatures(&self) -> &[FormatSignature] {
        &[
            FormatSignature {
                pattern: r"(?m)^\s*RewriteEngine\s+(?i:on|off)\b",
                confidence: 0.95,
                description: "Apache mod_rewrite RewriteEngine directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*RewriteCond\s+%\{",
                confidence: 0.95,
                description: "Apache mod_rewrite RewriteCond directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*RewriteRule\s+\S+\s+\S+",
                confidence: 0.9,
                description: "Apache mod_rewrite RewriteRule directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*<IfModule\s+\S+>",
                confidence: 0.9,
                description: "Apache <IfModule> section",
            },
            FormatSignature {
                pattern: r"(?m)^\s*(Order\s+(?i:allow|deny)|Allow\s+from|Deny\s+from)\s",
                confidence: 0.85,
                description: "Apache mod_access_compat directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*Require\s+(all|ip|host|valid-user|user|group|not)\b",
                confidence: 0.85,
                description: "Apache Require directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*AuthType\s+\w+",
                confidence: 0.85,
                description: "Apache AuthType directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*ErrorDocument\s+\d{3}\s",
                confidence: 0.85,
                description: "Apache ErrorDocument directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*(Redirect|RedirectMatch|RedirectPermanent|RedirectTemp)\s+\S+",
                confidence: 0.8,
                description: "Apache mod_alias redirect directive",
            },
            FormatSignature {
                pattern: r"(?m)^\s*DirectoryIndex\s+\S+",
                confidence: 0.8,
                description: "Apache DirectoryIndex directive",
            },
        ]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_split_args() {
        assert_eq!(
            ApacheParser::split_args(r"RewriteRule ^(.*)\.html$ /$1.php [L,R=301]"),
            vec!["RewriteRule", r"^(.*)\.html$", "/$1.php", "[L,R=301]"]
        );
        assert_eq!(
            ApacheParser::split_args(r#"AuthName "Members \"only\" area""#),
            vec!["AuthName", r#"Members "only" area"#]
        );
        assert_eq!(
            ApacheParser::split_args("ErrorDocument 403 'Go away'"),
            vec!["ErrorDocument", "403", "Go away"]
        );
        assert_eq!(
            ApacheParser::split_args("Require   ip\t10.0.0.0/8"),
            vec!["Require", "ip", "10.0.0.0/8"]
        );
    }

    #[test]
    fn test_logical_lines_join_continuations() {
        let lines = ApacheParser::logical_lines(
            "RewriteCond %{HTTP_HOST} \\\n    ^example\\.com$\nRewriteEngine On\n",
        );
        assert_eq!(
            lines,
            vec![
                (1, r"RewriteCond %{HTTP_HOST} ^example\.com$".to_string()),
                (3, "RewriteEngine On".to_string()),
            ]
        );
    }

    #[test]
    fn test_parse_sections() {
        let content = r#"
# comment
<IfModule mod_rewrite.c>
    RewriteEngine On
    <IfModule mod_env.c>
        SetEnv FOO bar
    </IfModule>
</IfModule>
Options -Indexes
"#;
        let config = ApacheParser::parse_content(content, Path::new(".htaccess")).unwrap();
        assert_eq!(config.directives.len(), 2);

        let if_module = &config.directives[0];
        assert!(if_module.is("IfModule"));
        assert_eq!(if_module.first_arg(), Some("mod_rewrite.c"));
        assert_eq!(if_module.location.line, 3);
        assert_eq!(if_module.children().len(), 2);
        assert_eq!(if_module.children()[1].children().len(), 1);

        assert!(config.directives[1].is("options"));
        assert_eq!(config.directives[1].args, vec!["-Indexes"]);
    }

    #[test]
    fn test_parse_rejects_unbalanced_sections() {
        let unclosed = ApacheParser::parse_content(
            "<IfModule mod_rewrite.c>\nRewriteEngine On\n",
            Path::new(".htaccess"),
        );
        assert!(matches!(unclosed, Err(ParseError::Syntax { line: 1, .. })));

        let mismatched =
            ApacheParser::parse_content("<IfModule x>\n</Files>\n", Path::new(".htaccess"));
        assert!(matches!(
            mismatched,
            Err(ParseError::Syntax { line: 2, .. })
        ));

        let stray = ApacheParser::parse_content("</IfModule>\n", Path::new(".htaccess"));
        assert!(matches!(stray, Err(ParseError::Syntax { line: 1, .. })));
    }

    #[test]
    fn test_can_parse() {
        let parser = ApacheParser::new();
        assert!(parser.can_parse(Path::new("/var/www/.htaccess"), ""));
        assert!(parser.can_parse(Path::new("config"), "RewriteEngine On\n"));
        assert!(parser.can_parse(Path::new("config"), "Order deny,allow\nDeny from all\n"));
        assert!(!parser.can_parse(
            Path::new("nginx.conf"),
            "http {\n  server { listen 80; }\n}\n"
        ));
    }
}
