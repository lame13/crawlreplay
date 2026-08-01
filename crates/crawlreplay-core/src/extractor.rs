use once_cell::sync::Lazy;
use scraper::{Html, Selector};
use sha2::{Digest, Sha256};

use crate::release::HreflangLink;

/// Data extracted from an HTML response.
#[derive(Default)]
pub struct ExtractedData {
    pub canonical: Option<String>,
    pub robots_meta: Vec<String>,
    pub hreflang: Vec<HreflangLink>,
    pub schema_types: Vec<String>,
    pub content_fingerprint: Option<String>,
}

/// Extract all signals from an HTML response body.
pub fn extract_from_html(body: &str) -> ExtractedData {
    let document = Html::parse_document(body);

    // Extract canonical.
    let canonical = Selector::parse("link[rel]")
        .ok()
        .and_then(|selector| {
            document.select(&selector).find(|element| {
                element
                    .value()
                    .attr("rel")
                    .is_some_and(|rel| has_html_token(rel, "canonical"))
            })
        })
        .and_then(|el| el.value().attr("href"))
        .map(|s| s.to_string());

    // Extract robots meta.
    let robots_meta: Vec<String> = Selector::parse("meta[name]")
        .ok()
        .into_iter()
        .flat_map(|selector| {
            document
                .select(&selector)
                .filter(|element| {
                    element
                        .value()
                        .attr("name")
                        .is_some_and(|name| name.eq_ignore_ascii_case("robots"))
                })
                .filter_map(|element| element.value().attr("content"))
                .map(|s| s.to_string())
                .collect::<Vec<_>>()
        })
        .collect();

    // Extract hreflang.
    let hreflang: Vec<HreflangLink> = Selector::parse("link[rel][hreflang]")
        .ok()
        .into_iter()
        .flat_map(|selector| {
            document
                .select(&selector)
                .filter(|element| {
                    element
                        .value()
                        .attr("rel")
                        .is_some_and(|rel| has_html_token(rel, "alternate"))
                })
                .filter_map(|element| {
                    let lang = element.value().attr("hreflang")?.to_string();
                    let href = element.value().attr("href")?.to_string();
                    Some(HreflangLink { lang, href })
                })
                .collect::<Vec<_>>()
        })
        .collect();

    // Extract JSON-LD schema types.
    let schema_types = extract_jsonld_types(&document);

    // Extract content fingerprint.
    let content_fingerprint = compute_fingerprint(body);

    ExtractedData {
        canonical,
        robots_meta,
        hreflang,
        schema_types,
        content_fingerprint,
    }
}

fn has_html_token(value: &str, expected: &str) -> bool {
    value
        .split_ascii_whitespace()
        .any(|token| token.eq_ignore_ascii_case(expected))
}

/// Extract schema.org @type values from JSON-LD blocks.
fn extract_jsonld_types(document: &Html) -> Vec<String> {
    let mut types = Vec::new();

    let script_sel = match Selector::parse("script[type]") {
        Ok(sel) => sel,
        Err(_) => return types,
    };

    for element in document.select(&script_sel) {
        let is_json_ld = element
            .value()
            .attr("type")
            .and_then(|value| value.split(';').next())
            .is_some_and(|value| value.trim().eq_ignore_ascii_case("application/ld+json"));
        if !is_json_ld {
            continue;
        }
        let text = element.text().collect::<String>();
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(&text) {
            extract_types_from_value(&value, &mut types);
        }
    }

    types.sort();
    types.dedup();
    types
}

fn extract_types_from_value(value: &serde_json::Value, types: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            if let Some(serde_json::Value::String(t)) = map.get("@type") {
                types.push(t.clone());
            }
            if let Some(serde_json::Value::Array(arr)) = map.get("@type") {
                for item in arr {
                    if let serde_json::Value::String(t) = item {
                        types.push(t.clone());
                    }
                }
            }
            for v in map.values() {
                extract_types_from_value(v, types);
            }
        }
        serde_json::Value::Array(arr) => {
            for v in arr {
                extract_types_from_value(v, types);
            }
        }
        _ => {}
    }
}

/// Compute a content fingerprint by stripping scripts/styles and hashing visible text.
fn compute_fingerprint(body: &str) -> Option<String> {
    let stripped = strip_scripts_and_styles(body);
    let normalized = normalize_whitespace(&stripped);

    if normalized.is_empty() {
        return None;
    }

    let mut hasher = Sha256::new();
    hasher.update(normalized.as_bytes());
    let hash = hasher.finalize();
    Some(format!("{hash:x}"))
}

/// Strip <script> and <style> tags and their content.
fn strip_scripts_and_styles(html: &str) -> String {
    static SCRIPT_RE: Lazy<regex::Regex> = Lazy::new(|| {
        regex::Regex::new(r"(?is)<script[^>]*>.*?</script>")
            .expect("script stripping regex must compile")
    });
    static STYLE_RE: Lazy<regex::Regex> = Lazy::new(|| {
        regex::Regex::new(r"(?is)<style[^>]*>.*?</style>")
            .expect("style stripping regex must compile")
    });
    static COMMENT_RE: Lazy<regex::Regex> = Lazy::new(|| {
        regex::Regex::new(r"(?s)<!--.*?-->").expect("comment stripping regex must compile")
    });
    static TAG_RE: Lazy<regex::Regex> =
        Lazy::new(|| regex::Regex::new(r"(?s)<[^>]+>").expect("tag stripping regex must compile"));

    let result = SCRIPT_RE.replace_all(html, "");
    let result = STYLE_RE.replace_all(&result, "");
    let result = COMMENT_RE.replace_all(&result, "");
    let result = TAG_RE.replace_all(&result, "");
    result.into_owned()
}

/// Normalize whitespace for fingerprinting.
fn normalize_whitespace(text: &str) -> String {
    text.split_whitespace().collect::<Vec<&str>>().join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_jsonld_types() {
        let html = r#"
            <html><body>
            <script type="application/ld+json">
            {"@type": "Organization", "name": "Test"}
            </script>
            <script type="application/ld+json">
            {"@type": ["WebPage", "ItemPage"]}
            </script>
            </body></html>
        "#;
        let document = Html::parse_document(html);
        let types = extract_jsonld_types(&document);
        assert!(types.contains(&"Organization".to_string()));
        assert!(types.contains(&"WebPage".to_string()));
        assert!(types.contains(&"ItemPage".to_string()));
    }

    #[test]
    fn test_compute_fingerprint() {
        let html = "<html><body><p>Hello World</p></body></html>";
        let fp = compute_fingerprint(html);
        assert!(fp.is_some());
        assert_eq!(fp.unwrap().len(), 64); // SHA-256 hex
    }

    #[test]
    fn test_fingerprint_stripping() {
        let html1 = "<html><body><p>Content</p><script>var x = 1;</script></body></html>";
        let html2 = "<html><body><p>Content</p><script>var y = 2;</script></body></html>";
        assert_eq!(compute_fingerprint(html1), compute_fingerprint(html2));
    }

    #[test]
    fn extracts_case_insensitive_multi_token_links_and_jsonld_parameters() {
        let html = r#"
            <link rel="stylesheet CANONICAL" href="/primary">
            <meta name="ROBOTS" content="noindex">
            <link rel="preload Alternate" hreflang="fr" href="/fr">
            <script type="Application/LD+JSON; charset=utf-8">{"@type":"WebPage"}</script>
        "#;
        let extracted = extract_from_html(html);
        assert_eq!(extracted.canonical.as_deref(), Some("/primary"));
        assert_eq!(extracted.robots_meta, vec!["noindex"]);
        assert_eq!(extracted.hreflang.len(), 1);
        assert_eq!(extracted.schema_types, vec!["WebPage"]);
    }
}
