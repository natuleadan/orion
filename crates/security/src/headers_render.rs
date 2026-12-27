//! Rendering and validation for [`SecurityHeadersPolicy`].

use alloc::string::String;
use alloc::vec::Vec;

use super::{SecurityHeadersPolicy, TransportPosture};

impl SecurityHeadersPolicy {
 /// Renders configured security headers as `(name, value)` pairs.
    pub fn render_headers(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if self.nosniff {
            out.push((String::from("X-Content-Type-Options"), String::from("nosniff")));
        }
        if !self.frame_options.is_empty() {
            out.push((String::from("X-Frame-Options"), self.frame_options.clone()));
        }
        if !self.coop.is_empty() {
            out.push((String::from("Cross-Origin-Opener-Policy"), self.coop.clone()));
        }
        if !self.coep.is_empty() {
            out.push((String::from("Cross-Origin-Embedder-Policy"), self.coep.clone()));
        }
        if !self.corp.is_empty() {
            out.push((String::from("Cross-Origin-Resource-Policy"), self.corp.clone()));
        }
        if let Some(ref csp) = self.csp {
            let name = if self.csp_report_only {
                "Content-Security-Policy-Report-Only"
            } else {
                "Content-Security-Policy"
            };
            out.push((String::from(name), csp.clone()));
        }
        if let Some(max_age) = self.hsts_max_age_secs {
            let mut val = alloc::format!("max-age={max_age}");
            if self.hsts_include_subdomains {
                val.push_str("; includeSubDomains");
            }
            if self.hsts_preload {
                val.push_str("; preload");
            }
            out.push((String::from("Strict-Transport-Security"), val));
        }
        if self.origin_agent_cluster {
            out.push((String::from("Origin-Agent-Cluster"), String::from("?1")));
        }
        if !self.expose_headers.is_empty() {
            out.push((
                String::from("Access-Control-Expose-Headers"),
                self.expose_headers.join(", "),
            ));
        }
        if !self.reporting_endpoints.is_empty() {
            let joined = self
                .reporting_endpoints
                .iter()
                .map(|(name, url)| alloc::format!("{name}=\"{url}\""))
                .collect::<alloc::vec::Vec<_>>()
                .join(", ");
            out.push((String::from("Reporting-Endpoints"), joined));
        }
        if let Some(ref referrer) = self.referrer_policy {
            out.push((String::from("Referrer-Policy"), String::from(referrer.as_header_value())));
        }
        if let Some(ref permissions) = self.permissions_policy {
            let value = permissions.build();
            if !value.is_empty() {
                out.push((String::from("Permissions-Policy"), value));
            }
        }
        out
    }

    /// Renders headers for a transport posture: plain omits HSTS unless
    /// `hsts_on_plain` is set; TLS supplements a missing max-age with the
    /// one-year default while preserving an explicit `Some(age)`.
    #[must_use]
    pub fn render_headers_for_transport(&self, posture: TransportPosture) -> alloc::vec::Vec<(String, String)> {
        match posture {
            TransportPosture::Plain => {
                if self.hsts_on_plain {
                    return self.render_headers();
                }
                let mut plain = self.clone();
                plain.hsts_max_age_secs = None;
                plain.render_headers()
            }
            TransportPosture::Tls => {
                if self.hsts_max_age_secs.is_none() {
                    let mut supplemented = self.clone();
                    supplemented.hsts_max_age_secs = Some(31_536_000);
                    supplemented.render_headers()
                } else {
                    self.render_headers()
                }
            }
        }
    }

  /// Validates the policy and returns boot-time warnings.
  ///
  /// `no_std` crates cannot log: the composition root must surface these at
  /// startup (e.g. fail-closed banner or startup checklist).
  ///
  /// # Examples
  ///
  /// ```
  /// use orion_security::SecurityHeadersPolicy;
  ///
  /// let policy = SecurityHeadersPolicy {
  ///     hsts_preload: true,
  ///     ..SecurityHeadersPolicy::default()
  /// };
  /// assert!(policy.validate().iter().any(|w| w.contains("preload")));
  /// ```
    #[must_use]
    pub fn validate(&self) -> alloc::vec::Vec<&'static str> {
        let mut warnings = alloc::vec::Vec::new();
        if self.hsts_preload {
            warnings.push(
                "hsts_preload is irreversible once browsers pin the domain: \
                 confirm full-HTTPS coverage and includeSubDomains before enabling",
            );
            if !self.hsts_include_subdomains {
                warnings.push("hsts_preload without includeSubDomains is ineligible for preload lists");
            }
            if self
                .hsts_max_age_secs
                .is_none_or(|max_age| max_age < 31_536_000)
            {
                warnings.push(
                    "hsts_preload with max-age under one year is ineligible for preload lists",
                );
            }
        }
        warnings
    }
}

