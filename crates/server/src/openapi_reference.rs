//! Native interactive `OpenAPI` reference page renderer (zero external assets).

use orion_codec::json::{JsonValue, parse_json};

const PAGE_HTML: &str = include_str!("reference_assets/page.html");
const CRITICAL_CSS: &str = include_str!("reference_assets/critical.css");
const COMPONENTS_CSS: &str = concat!(
    include_str!("reference_assets/components_content.css"),
    "\n",
    include_str!("reference_assets/components_dialog.css"),
);
const CRITICAL_JS: &str = include_str!("reference_assets/critical.js");
const INTERACTIVE_JS: &str = concat!(
    include_str!("reference_assets/interactive_core.js"),
    "\n",
    include_str!("reference_assets/interactive_clients.js"),
    "\n",
    include_str!("reference_assets/interactive_dialog.js"),
    "\n",
    include_str!("reference_assets/interactive_request.js"),
    "\n",
    include_str!("reference_assets/interactive_render.js"),
    "\n",
    include_str!("reference_assets/interactive_nav.js"),
    "\n",
    include_str!("reference_assets/interactive_popovers.js"),
);
const NATIVE_STRINGS: &str = include_str!("reference_assets/strings.json");

/// Minimal sovereign documentation page: no external assets, renders
/// the operation list from the sibling document at runtime.
pub const NEUTRAL_UI_HTML: &str = r#"<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>API documentation</title></head>
<body>
<h1>API documentation</h1>
<p id="status">Loading document…</p>
<ul id="operations"></ul>
<script>
fetch("openapi.json").then(function (r) { return r.json(); }).then(function (doc) {
  document.getElementById("status").textContent = doc.info.title + " v" + doc.info.version;
  var list = document.getElementById("operations");
  var verbs = ["get", "put", "post", "delete", "patch", "options", "head", "trace"];
  Object.keys(doc.paths || {}).sort().forEach(function (path) {
    Object.keys(doc.paths[path]).filter(function (m) { return verbs.indexOf(m.toLowerCase()) >= 0; }).sort().forEach(function (method) {
      var op = doc.paths[path][method];
      var li = document.createElement("li");
      li.textContent = method.toUpperCase() + " " + path + (op.summary ? " — " + op.summary : "");
      list.appendChild(li);
    });
  });
}).catch(function (err) {
  document.getElementById("status").textContent = "Failed to load document: " + err;
});
</script>
</body>
</html>
"#;

/// Opt-in configuration for the interactive reference UI renderer.
///
/// Browser `localStorage` persistence is disabled by default (`persist_preferences: false`,
/// `persist_auth: false`) to avoid storing client-side data without explicit opt-in.
/// To apply custom fonts without adding third-party font files to the core crate,
/// pass `@font-face` rules and `--font-sans`/`--font-mono` overrides via [`Self::custom_css`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReferenceUiConfig {
    /// Optional external logo URL (falls back to the inline constellation SVG when `None` or unreachable).
    pub logo_url: Option<String>,
    /// Optional extra CSS appended after component styles (e.g., custom `@font-face` or theme overrides).
    pub custom_css: Option<String>,
    /// Hides the Models section in sidebar and content when `true`.
    pub hide_models: bool,
    /// Optional default theme (`"light"`, `"dark"`, or `"system"`) when no user preference is saved.
    pub default_theme: Option<String>,
    /// Enables saving theme and language selection in browser `localStorage` (opt-in, `false` by default).
    pub persist_preferences: bool,
    /// Enables persisting session auth preferences client-side (opt-in, `false` by default).
    pub persist_auth: bool,
}

/// Renders the self-contained interactive reference HTML with `document_json` embedded
/// and `config` applied.
#[must_use]
pub(crate) fn render_reference_html(document_json: &str, config: &ReferenceUiConfig) -> String {
    let title = extract_title(document_json);
    let safe_title = escape_html(&format!("{title} · Reference"));
    let safe_doc = document_json.replace("</", "<\\/");
    let safe_logo = config
        .logo_url
        .as_deref()
        .map(str::trim)
        .filter(|u| !u.is_empty())
        .map(escape_js_str)
        .unwrap_or_default();
    let persist_flag = if config.persist_preferences { "true" } else { "false" };
    let interactive = INTERACTIVE_JS
        .replace("{{LOGO_URL}}", &safe_logo)
        .replace("{{PERSIST_PREFS}}", persist_flag);
    let mut components_css = String::from(COMPONENTS_CSS);
    if config.hide_models {
        components_css.push_str("\n#models,[data-group=\"__models\"]{display:none!important;}\n");
    }
    if let Some(extra) = config.custom_css.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
        components_css.push('\n');
        components_css.push_str(&extra.replace("</style", "<\\/style"));
    }
    let mut critical_js = CRITICAL_JS.replace("{{PERSIST_PREFS}}", persist_flag);
    if let Some(theme) = config
        .default_theme
        .as_deref()
        .filter(|t| matches!(*t, "light" | "dark" | "system"))
    {
        let fallback_var = if config.persist_preferences {
            format!(
                "try{{if(!localStorage.getItem(\"theme\"))localStorage.setItem(\"theme\",\"{theme}\");}}catch(_){{}}\n{critical_js}"
            )
        } else {
            format!(
                "try{{document.documentElement.setAttribute(\"data-theme\",\"{theme}\");}}catch(_){{}}\n{critical_js}"
            )
        };
        critical_js = fallback_var;
    }
    PAGE_HTML
        .replace("{{TITLE}}", &safe_title)
        .replace("{{CRITICAL_CSS}}", CRITICAL_CSS)
        .replace("{{COMPONENTS_CSS}}", &components_css)
        .replace("{{CRITICAL_JS}}", &critical_js)
        .replace("{{OPENAPI_DOC}}", &safe_doc)
        .replace("{{NATIVE_STRINGS}}", NATIVE_STRINGS)
        .replace("{{INTERACTIVE_JS}}", &interactive)
}

fn escape_js_str(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '<' => out.push_str("\\u003c"),
            '\n' | '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn extract_title(document_json: &str) -> String {
    if let Ok(JsonValue::Object(root)) = parse_json(document_json)
        && let Some(JsonValue::Object(info)) = root.get("info")
        && let Some(JsonValue::String(title)) = info.get("title")
        && !title.trim().is_empty()
    {
        return title.clone();
    }
    String::from("API")
}

fn escape_html(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}
