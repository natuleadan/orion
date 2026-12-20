//! Directory-backed template engine: reads `<root>/<name>.html` files on
//! every render (no cache to invalidate) and substitutes `{{key}}`
//! placeholders with HTML-escaped scalar values from the data document.
//! `{{{key}}}` substitutes raw. Layouts wrap the inner output at their
//! `{{body}}` placeholder.

use std::collections::BTreeMap;
use std::path::{Component, Path, PathBuf};

use orion_codec::JsonValue;
use orion_transport_rest::error::RestError;
use orion_transport_rest::templates::TemplateEngine;

/// Template engine reading files from a root directory.
#[derive(Debug, Clone)]
pub struct DirTemplateEngine {
    root: PathBuf,
}

impl DirTemplateEngine {
    /// Creates an engine rooted at `root`.
    #[must_use]
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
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
        std::fs::read_to_string(&path).map_err(|err| {
            if err.kind() == std::io::ErrorKind::NotFound {
                RestError::BadRequest("template not found")
            } else {
                RestError::BadRequest("template unreadable")
            }
        })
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
fn substitute(template: &str, data: &BTreeMap<String, JsonValue>, raw_body: bool) -> String {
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
            let value = data.get(key).map(scalar_string).unwrap_or_default();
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
    out
}

impl TemplateEngine for DirTemplateEngine {
    fn present(&self, name: &str, data: &JsonValue, layouts: &[&str]) -> Result<String, RestError> {
        let template = self.read_template(&format!("{name}.html")).or_else(|_err| self.read_template(name))?;
        let empty = BTreeMap::new();
        let fields = match data {
            JsonValue::Object(map) => map,
            _ => &empty,
        };
        let mut rendered = substitute(&template, fields, false);
        for layout in layouts {
            let layout_text = self.read_template(&format!("{layout}.html")).or_else(|_err| self.read_template(layout))?;
            let mut layout_fields = fields.clone();
            layout_fields.insert(String::from("body"), JsonValue::String(rendered));
            rendered = substitute(&layout_text, &layout_fields, true);
        }
        Ok(rendered)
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
}
