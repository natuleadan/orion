//! Multi-source language detection (`path`, `query`, `cookie`, `Accept-Language`) with `Vary` control.

use std::collections::BTreeMap;

/// Ordered source consulted by [`LanguagePolicy::detect`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum LanguageSource {
    /// First path segment (e.g. `"/es/orders"`).
    PathPrefix,
    /// Query parameter name (e.g. `"lang"`).
    QueryParam(String),
    /// Cookie name inside the `Cookie` header (e.g. `"orion_lang"`).
    Cookie(String),
    /// Standard `Accept-Language` header negotiation.
    AcceptLanguageHeader,
}

/// Whether the response should include `Vary: Accept-Language`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum VaryPolicy {
    /// Emit `Vary: Accept-Language` because header negotiation was consulted.
    Emit,
    /// Omit `Vary: Accept-Language`.
    Omit,
}

/// Result of multi-source language detection.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct DetectedLanguage {
    /// Selected BCP 47 language tag from the supported list (or default).
    pub tag: String,
    /// Which source produced the match (or `None` when fallback default was used).
    pub matched_source: Option<LanguageSource>,
    /// Whether `Vary: Accept-Language` must be emitted on the response.
    pub vary_accept_language: VaryPolicy,
}

/// Configurable multi-source language detection policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanguagePolicy {
    sources: Vec<LanguageSource>,
    supported: Vec<String>,
    default_lang: String,
}

impl LanguagePolicy {
    /// Creates a policy with `supported` tags, `default_lang`, and ordered `sources`.
    #[must_use]
    pub fn new(
        supported: Vec<String>,
        default_lang: impl Into<String>,
        sources: Vec<LanguageSource>,
    ) -> Self {
        Self {
            sources,
            supported,
            default_lang: default_lang.into(),
        }
    }

    /// Detects the best supported language across configured sources in priority order.
    #[must_use]
    pub fn detect(
        &self,
        path: &str,
        query: &BTreeMap<String, String>,
        headers: &BTreeMap<String, String>,
    ) -> DetectedLanguage {
        let mut vary = VaryPolicy::Omit;
        for source in &self.sources {
            match source {
                LanguageSource::PathPrefix => {
                    if let Some(first) = path.trim_start_matches('/').split('/').next()
                        && let Some(tag) = self.match_supported(first)
                    {
                        return DetectedLanguage {
                            tag,
                            matched_source: Some(source.clone()),
                            vary_accept_language: vary,
                        };
                    }
                }
                LanguageSource::QueryParam(key) => {
                    if let Some(val) = query.get(key)
                        && let Some(tag) = self.match_supported(val)
                    {
                        return DetectedLanguage {
                            tag,
                            matched_source: Some(source.clone()),
                            vary_accept_language: vary,
                        };
                    }
                }
                LanguageSource::Cookie(name) => {
                    if let Some(val) = find_cookie(headers, name)
                        && let Some(tag) = self.match_supported(val)
                    {
                        return DetectedLanguage {
                            tag,
                            matched_source: Some(source.clone()),
                            vary_accept_language: vary,
                        };
                    }
                }
                LanguageSource::AcceptLanguageHeader => {
                    vary = VaryPolicy::Emit;
                    if let Some(raw) = find_header_ci(headers, "accept-language") {
                        for candidate in parse_accept_language_ordered(raw) {
                            if let Some(tag) = self.match_supported(candidate) {
                                return DetectedLanguage {
                                    tag,
                                    matched_source: Some(source.clone()),
                                    vary_accept_language: VaryPolicy::Emit,
                                };
                            }
                        }
                    }
                }
            }
        }
        DetectedLanguage {
            tag: self.default_lang.clone(),
            matched_source: None,
            vary_accept_language: vary,
        }
    }

    fn match_supported(&self, candidate: &str) -> Option<String> {
        let trimmed = candidate.trim();
        if trimmed.is_empty() {
            return None;
        }
        if let Some(exact) = self.supported.iter().find(|s| s.eq_ignore_ascii_case(trimmed)) {
            return Some(exact.clone());
        }
        let primary = trimmed.split('-').next().unwrap_or("");
        self.supported
            .iter()
            .find(|s| s.eq_ignore_ascii_case(primary))
            .cloned()
    }
}

fn find_header_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn parse_accept_language_ordered(raw: &str) -> Vec<&str> {
    let mut ranked: Vec<(&str, u16, usize)> = Vec::new();
    for (idx, part) in raw.split(',').enumerate() {
        let mut iter = part.split(';');
        let tag = iter.next().unwrap_or("").trim();
        if tag.is_empty() {
            continue;
        }
        let mut q_milli: u16 = 1000;
        let mut valid_q = true;
        for param in iter {
            let trimmed = param.trim();
            if let Some((k, v)) = trimmed.split_once('=')
                && k.trim().eq_ignore_ascii_case("q")
            {
                match parse_q_milli(v.trim()) {
                    Some(q) => q_milli = q,
                    None => valid_q = false,
                }
            }
        }
        if valid_q && q_milli > 0 {
            ranked.push((tag, q_milli, idx));
        }
    }
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.2.cmp(&b.2)));
    ranked.into_iter().map(|(tag, _, _)| tag).collect()
}

fn parse_q_milli(raw: &str) -> Option<u16> {
    if raw == "1" {
        return Some(1000);
    }
    if let Some(frac) = raw.strip_prefix("1.") {
        if frac.len() <= 3 && frac.bytes().all(|b| b == b'0') {
            return Some(1000);
        }
        return None;
    }
    if raw == "0" {
        return Some(0);
    }
    if let Some(frac) = raw.strip_prefix("0.") {
        if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let mut val: u16 = 0;
        let mut mult: u16 = 100;
        for b in frac.bytes() {
            val += u16::from(b - b'0') * mult;
            mult /= 10;
        }
        return Some(val);
    }
    None
}

fn find_cookie<'a>(headers: &'a BTreeMap<String, String>, target: &str) -> Option<&'a str> {
    let raw = find_header_ci(headers, "cookie")?;
    for pair in raw.split(';') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim() == target
        {
            return Some(v.trim());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{LanguagePolicy, LanguageSource, VaryPolicy};
    use std::collections::BTreeMap;

    #[test]
    fn detects_across_path_query_cookie_and_header_with_q_values() {
        let policy = LanguagePolicy::new(
            vec![String::from("en"), String::from("es"), String::from("fr")],
            "en",
            vec![
                LanguageSource::PathPrefix,
                LanguageSource::QueryParam(String::from("lang")),
                LanguageSource::Cookie(String::from("lang")),
                LanguageSource::AcceptLanguageHeader,
            ],
        );
        let empty = BTreeMap::new();
        let by_path = policy.detect("/es/docs", &empty, &empty);
        assert_eq!(by_path.tag, "es");
        assert_eq!(by_path.vary_accept_language, VaryPolicy::Omit);

        let mut query = BTreeMap::new();
        query.insert(String::from("lang"), String::from("fr"));
        let by_query = policy.detect("/docs", &query, &empty);
        assert_eq!(by_query.tag, "fr");
        assert_eq!(by_query.matched_source, Some(LanguageSource::QueryParam(String::from("lang"))));

        let mut cookie_hdrs = BTreeMap::new();
        cookie_hdrs.insert(String::from("Cookie"), String::from("theme=dark; lang=es"));
        let by_cookie = policy.detect("/docs", &empty, &cookie_hdrs);
        assert_eq!(by_cookie.tag, "es");
        assert_eq!(by_cookie.matched_source, Some(LanguageSource::Cookie(String::from("lang"))));

        let mut q_hdrs = BTreeMap::new();
        q_hdrs.insert(
            String::from("Accept-Language"),
            String::from("es;q=0.1, fr-CA;q=0.9, en;q=0.8"),
        );
        let by_q = policy.detect("/docs", &empty, &q_hdrs);
        assert_eq!(by_q.tag, "fr");
        assert_eq!(by_q.vary_accept_language, VaryPolicy::Emit);

        let mut zero_q = BTreeMap::new();
        zero_q.insert(String::from("accept-language"), String::from("es;q=0, en;q=0.5"));
        let by_zero = policy.detect("/docs", &empty, &zero_q);
        assert_eq!(by_zero.tag, "en");

        let fallback = policy.detect("/docs", &empty, &empty);
        assert_eq!(fallback.tag, "en");
        assert_eq!(fallback.matched_source, None);
        assert_eq!(fallback.vary_accept_language, VaryPolicy::Emit);
    }
}
