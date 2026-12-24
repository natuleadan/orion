//! Directory-backed template engine: reads `<root>/<name>.html`
//! files through a modification-time-validated cache and substitutes
//! `{{key}}` placeholders with HTML-escaped scalar values from the
//! data document. `{{{key}}}` substitutes raw. `{{helper key}}`
//! applies a registered helper to the named value. Layouts wrap
//! the inner output at their `{{body}}` placeholder.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::SystemTime;

use orion_codec::JsonValue;
use orion_transport_rest::error::RestError;
use orion_transport_rest::templates::{TemplateEngine, TemplateHelperFn};

/// How rendering treats a placeholder whose key is absent from
/// the data document. A key present with a `null` value is not
/// absent and renders empty under both policies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum MissingKeyPolicy {
    /// Substitute an empty string for absent keys (default).
    #[default]
    Empty,
    /// Fail the render when a placeholder key is absent.
    Error,
}

/// Template engine reading files from a root directory.
#[derive(Clone)]
pub struct DirTemplateEngine {
    root: PathBuf,
    cache: Arc<Mutex<BTreeMap<PathBuf, (SystemTime, String)>>>,
    helpers: Arc<RwLock<BTreeMap<String, TemplateHelperFn>>>,
    missing_key: MissingKeyPolicy,
}

impl std::fmt::Debug for DirTemplateEngine {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("DirTemplateEngine").field("root", &self.root).finish_non_exhaustive()
    }
}

impl DirTemplateEngine {
    /// Creates an engine rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            cache: Arc::new(Mutex::new(BTreeMap::new())),
            helpers: Arc::new(RwLock::new(BTreeMap::new())),
            missing_key: MissingKeyPolicy::Empty,
        }
    }

    /// Registers a helper callable as `{{name key}}` in templates.
    #[must_use]
    pub fn with_helper(self, name: impl Into<String>, helper: TemplateHelperFn) -> Self {
        if let Ok(mut slot) = self.helpers.write() {
            slot.insert(name.into(), helper);
        }
        self
    }

    /// Sets how absent placeholder keys are treated while rendering.
    #[must_use]
    pub fn with_missing_key_policy(mut self, policy: MissingKeyPolicy) -> Self {
        self.missing_key = policy;
        self
    }

    /// Returns the root directory.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn resolve(&self, name: &str) -> Result<PathBuf, RestError> {
        let relative = Path::new(name);
        if relative.is_absolute()
            || relative
                .components()
                .any(|component| matches!(component, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return Err(RestError::BadRequest("invalid template name"));
        }
        let root_canon = self
            .root
            .canonicalize()
            .map_err(|_err| RestError::BadRequest("template root unavailable"))?;
        let joined = root_canon.join(relative);
        let canon = joined.canonicalize().map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RestError::BadRequest("template not found")
            } else {
                RestError::BadRequest("template unreadable")
            }
        })?;
        if !canon.starts_with(&root_canon) {
            return Err(RestError::BadRequest("invalid template name"));
        }
        Ok(canon)
    }

    fn read_template(&self, name: &str) -> Result<String, RestError> {
        let path = self.resolve(name)?;
        let modified = std::fs::metadata(&path)
            .and_then(|meta| meta.modified())
            .map_err(|err| {
                if err.kind() == std::io::ErrorKind::NotFound {
                    RestError::BadRequest("template not found")
                } else {
                    RestError::BadRequest("template unreadable")
                }
            })?;
        if let Ok(cache) = self.cache.lock()
            && let Some((cached_at, text)) = cache.get(&path)
            && *cached_at == modified
        {
            return Ok(text.clone());
        }
        let text = std::fs::read_to_string(&path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RestError::BadRequest("template not found")
            } else {
                RestError::BadRequest("template unreadable")
            }
        })?;
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(path, (modified, text.clone()));
        }
        Ok(text)
    }
}

fn resolve_placeholder(
    key: &str,
    data: &BTreeMap<String, JsonValue>,
    helpers: &BTreeMap<String, TemplateHelperFn>,
    missing_key: MissingKeyPolicy,
) -> Result<String, RestError> {
    let mut parts = key.split_whitespace();
    if let (Some(helper_name), Some(argument_key)) = (parts.next(), parts.next())
        && parts.next().is_none()
        && let Some(helper) = helpers.get(helper_name)
    {
        return match data.get(argument_key) {
            Some(argument) => Ok(helper(argument)),
            None if missing_key == MissingKeyPolicy::Error => Err(RestError::BadRequest("template key missing")),
            None => Ok(helper(&JsonValue::Null)),
        };
    }
    match data.get(key) {
        Some(value) => Ok(scalar_string(value)),
        None if missing_key == MissingKeyPolicy::Error => Err(RestError::BadRequest("template key missing")),
        None => Ok(String::new()),
    }
}

fn escape_html(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

fn scalar_string(value: &JsonValue) -> String {
    match value {
        JsonValue::String(text) | JsonValue::RawNumber(text) => text.clone(),
        JsonValue::Null => String::new(),
        JsonValue::Bool(true) => String::from("true"),
        JsonValue::Bool(false) => String::from("false"),
        JsonValue::Integer(n) => n.to_string(),
        JsonValue::Float(f) => f.to_string(),
        JsonValue::Array(_) | JsonValue::Object(_) => orion_codec::to_json_string(value).unwrap_or_default(),
    }
}

#[expect(clippy::fn_params_excessive_bools, reason = "single layout-mode flag alongside template and data")]
fn substitute(
    template: &str,
    data: &BTreeMap<String, JsonValue>,
    raw_body: bool,
    helpers: &BTreeMap<String, TemplateHelperFn>,
    missing_key: MissingKeyPolicy,
) -> Result<String, RestError> {
    let mut out = String::with_capacity(template.len() + 64);
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 2..];
        let (raw, key_and_close) = match tail.strip_prefix('{') {
            Some(stripped) => (true, stripped),
            None => (false, tail),
        };
        let closer = if raw { "}}}" } else { "}}" };
        if let Some(end) = key_and_close.find(closer) {
            let key = key_and_close[..end].trim();
            if key.contains('{') || key.contains('}') {
                out.push_str("{{");
                rest = tail;
                continue;
            }
            let value = resolve_placeholder(key, data, helpers, missing_key)?;
            if raw || (raw_body && key == "body") {
                out.push_str(&value);
            } else {
                out.push_str(&escape_html(&value));
            }
            rest = &key_and_close[end + closer.len()..];
        } else {
            out.push_str("{{");
            rest = tail;
        }
    }
    out.push_str(rest);
    Ok(out)
}

impl TemplateEngine for DirTemplateEngine {
    fn present(&self, name: &str, data: &JsonValue, layouts: &[&str]) -> Result<String, RestError> {
        let template = self.read_template(&format!("{name}.html")).or_else(|_err| self.read_template(name))?;
        let empty = BTreeMap::new();
        let fields = match data {
            JsonValue::Object(map) => map,
            _ => &empty,
        };
        let helpers = self.helpers.read().map_or_else(|_e| BTreeMap::new(), |slot| slot.clone());
        let mut rendered = substitute(&template, fields, false, &helpers, self.missing_key)?;
        for layout in layouts {
            let layout_text = self.read_template(&format!("{layout}.html")).or_else(|_err| self.read_template(layout))?;
            let mut layout_fields = fields.clone();
            layout_fields.insert(String::from("body"), JsonValue::String(rendered));
            rendered = substitute(&layout_text, &layout_fields, true, &helpers, self.missing_key)?;
        }
        Ok(rendered)
    }

    fn load(&self) -> Result<(), RestError> {
        let root_canon = self
            .root
            .canonicalize()
            .map_err(|_err| RestError::BadRequest("template root unavailable"))?;
        let mut visited: std::collections::BTreeSet<PathBuf> = std::collections::BTreeSet::new();
        let mut stack = vec![root_canon.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(canonical) = dir.canonicalize() else { continue };
            if !canonical.starts_with(&root_canon) || !visited.insert(canonical.clone()) {
                continue;
            }
            let Ok(entries) = std::fs::read_dir(&canonical) else { continue };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.metadata().is_ok_and(|meta| meta.is_file()) {
                    // External symlinks and non-template files are
                    // not owned templates: preload is best-effort,
                    // present() still errors at render time.
                    if let Ok(relative_path) = path.strip_prefix(&root_canon) {
                        let relative_name = relative_path.to_string_lossy().into_owned();
                        if self.resolve(&relative_name).is_ok() {
                            let _ = self.read_template(&relative_name);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn refresh(&self) -> Result<(), RestError> {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::DirTemplateEngine;
    use orion_codec::JsonValue;
    use orion_transport_rest::templates::TemplateEngine;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn scratch_dir() -> std::path::PathBuf {
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let seq = COUNTER.fetch_add(1, Ordering::SeqCst);
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("orion-templates-{}-{seq}-{stamp}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp template dir");
        dir
    }

    #[test]
    fn renders_substitutions_layouts_and_rejects_traversal() {
        let dir = scratch_dir();
        std::fs::write(dir.join("page.html"), "<h1>{{title}}</h1><p>{{missing}}</p><div>{{{raw}}}</div>").expect("page");
        std::fs::write(dir.join("layout.html"), "<html><body>{{body}}</body></html>").expect("layout");
        let engine = DirTemplateEngine::new(&dir);
        let data = JsonValue::Object(BTreeMap::from([
            (String::from("title"), JsonValue::String(String::from("A & B"))),
            (String::from("raw"), JsonValue::String(String::from("<b>x</b>"))),
        ]));
        let rendered = engine.present("page", &data, &["layout"]).expect("render");
        assert_eq!(rendered, "<html><body><h1>A &amp; B</h1><p></p><div><b>x</b></div></body></html>");
        assert!(engine.present("../secret", &data, &[]).is_err(), "parent traversal rejected");
        assert!(engine.present("/abs", &data, &[]).is_err(), "absolute name rejected");
        assert!(engine.present("missing", &data, &[]).is_err(), "missing template errors");
        engine.refresh().expect("reload is a no-op");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_preloads_and_present_sees_edits_after_mtime_moves() {
        use orion_transport_rest::templates::TemplateEngine as _;
        let dir = scratch_dir();
        std::fs::write(dir.join("page.html"), "v1 {{name}}").expect("v1");
        let engine = DirTemplateEngine::new(&dir);
        engine.load().expect("load preloads cache");
        let data = JsonValue::Object(BTreeMap::from([(String::from("name"), JsonValue::String(String::from("ada")))]));
        assert_eq!(engine.present("page", &data, &[]).expect("v1 render"), "v1 ada");
        std::thread::sleep(std::time::Duration::from_millis(10));
        std::fs::write(dir.join("page.html"), "v2 {{name}}").expect("v2");
        assert_eq!(engine.present("page", &data, &[]).expect("v2 render"), "v2 ada", "mtime change invalidates cache");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn registered_helper_applies_to_named_value() {
        use orion_transport_rest::templates::TemplateEngine as _;
        let dir = scratch_dir();
        std::fs::write(dir.join("page.html"), "{{shout name}} / {{name}}").expect("page");
        let engine = DirTemplateEngine::new(&dir).with_helper("shout", std::sync::Arc::new(|value: &JsonValue| {
            match value {
                JsonValue::String(text) => text.to_uppercase(),
                _ => String::new(),
            }
        }));
        let data = JsonValue::Object(BTreeMap::from([(String::from("name"), JsonValue::String(String::from("ada")))]));
        assert_eq!(engine.present("page", &data, &[]).expect("render"), "ADA / ada");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn strict_missing_key_policy_errors_only_on_absent_keys() {
        use super::MissingKeyPolicy;
        let dir = scratch_dir();
        std::fs::write(dir.join("page.html"), "[{{present}}][{{absent}}]").expect("page");
        std::fs::write(dir.join("helper.html"), "{{shout absent}}").expect("helper page");
        let strict = DirTemplateEngine::new(&dir).with_missing_key_policy(MissingKeyPolicy::Error);
        let data = JsonValue::Object(BTreeMap::from([(String::from("present"), JsonValue::Null)]));
        assert!(strict.present("page", &data, &[]).is_err(), "absent key fails under strict policy");
        let lax = DirTemplateEngine::new(&dir);
        assert_eq!(lax.present("page", &data, &[]).expect("empty default"), "[][]", "default renders empty");
        let with_helper = strict.with_helper("shout", std::sync::Arc::new(|value: &JsonValue| match value {
            JsonValue::String(text) => text.to_uppercase(),
            _ => String::new(),
        }));
        assert!(with_helper.present("helper", &data, &[]).is_err(), "absent helper argument fails under strict policy");
        assert_eq!(lax.present("helper", &data, &[]).expect("helper without registry renders empty"), "");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
