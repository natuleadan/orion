//! Native ThirdPartyNotices.txt generator and verifier with full license extraction.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::Command;

struct CrateNotice {
    name: String,
    version: String,
    license: String,
    source: String,
    license_text: String,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum NoticesMode {
    Check,
    Write,
}

pub(crate) fn run(root: &Path, mode: NoticesMode) -> bool {
    // Download the whole lockfile first (no --target filter: target-scoped
    // fetches skip packages only needed by other platforms), so license
    // texts do not depend on which crates this host already cached.
    let _ = Command::new("cargo")
        .args(["fetch", "--locked"])
        .current_dir(root)
        .output();
    let out = Command::new("cargo")
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--all-features",
        ])
        .current_dir(root)
        .output();

    let Ok(res) = out else {
        println!("FAIL notices: unable to execute cargo metadata");
        return false;
    };
    if !res.status.success() {
        println!("FAIL notices: cargo metadata exited non-zero");
        return false;
    }

    let raw = String::from_utf8_lossy(&res.stdout);
    let crates = extract_external_crates(&raw);
    let generated = format_notices(&crates);

    let notices_path = root.join("ThirdPartyNotices.txt");
    if mode == NoticesMode::Check {
        let current = fs::read_to_string(&notices_path).unwrap_or_default();
        if current == generated {
            println!("PASS notices ({} external packages)", crates.len());
            true
        } else {
            println!(
                "FAIL notices: ThirdPartyNotices.txt is out of date (run cargo xtask notices)"
            );
            false
        }
    } else if fs::write(&notices_path, generated).is_ok() {
        println!(
            "PASS notices: updated ThirdPartyNotices.txt ({} external packages)",
            crates.len()
        );
        true
    } else {
        println!("FAIL notices: could not write ThirdPartyNotices.txt");
        false
    }
}

/// Minimal JSON value model sufficient for `cargo metadata` output.
/// Numbers and booleans surface as [`Json::Str`] since only string
/// fields, arrays, and objects are ever inspected.
enum Json {
    Null,
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        if let Json::Obj(entries) = self {
            entries.iter().find(|(name, _)| name == key).map(|(_, value)| value)
        } else {
            None
        }
    }

    fn as_str(&self) -> Option<&str> {
        if let Json::Str(text) = self {
            Some(text)
        } else {
            None
        }
    }

    fn as_array(&self) -> Option<&[Json]> {
        if let Json::Arr(items) = self {
            Some(items)
        } else {
            None
        }
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

fn parse_error() -> String {
    String::from("malformed cargo metadata JSON")
}

impl JsonParser<'_> {
    fn parse_value(&mut self) -> Result<Json, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(),
            Some(b'[') => self.parse_array(),
            Some(b'"') => Ok(Json::Str(self.parse_string()?)),
            Some(b't') => self.parse_literal("true"),
            Some(b'f') => self.parse_literal("false"),
            Some(b'n') => self.parse_literal("null"),
            Some(ch) if ch == b'-' || ch.is_ascii_digit() => self.parse_number(),
            _ => Err(parse_error()),
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.pos += 1;
        }
    }

    fn expect(&mut self, byte: u8) -> Result<(), String> {
        self.skip_ws();
        if self.peek() == Some(byte) {
            self.pos += 1;
            Ok(())
        } else {
            Err(parse_error())
        }
    }

    fn parse_literal(&mut self, word: &str) -> Result<Json, String> {
        if word == "null" {
            self.expect_literal("null")?;
            return Ok(Json::Null);
        }
        if self.bytes.get(self.pos..self.pos + word.len()) == Some(word.as_bytes()) {
            self.pos += word.len();
            Ok(Json::Str(word.to_owned()))
        } else {
            Err(parse_error())
        }
    }

    fn expect_literal(&mut self, word: &str) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + word.len()) == Some(word.as_bytes()) {
            self.pos += word.len();
            Ok(())
        } else {
            Err(parse_error())
        }
    }

    fn parse_hex4(&mut self) -> Result<u32, String> {
        let mut code = 0_u32;
        for _ in 0..4 {
            let digit = self.peek().ok_or_else(parse_error)?;
            let value = match digit {
                b'0'..=b'9' => u32::from(digit - b'0'),
                b'a'..=b'f' => u32::from(digit - b'a') + 10,
                b'A'..=b'F' => u32::from(digit - b'A') + 10,
                _ => return Err(parse_error()),
            };
            code = code * 16 + value;
            self.pos += 1;
        }
        Ok(code)
    }

    fn parse_number(&mut self) -> Result<Json, String> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        while matches!(self.peek(), Some(ch) if ch.is_ascii_digit() || matches!(ch, b'.' | b'e' | b'E' | b'+' | b'-')) {
            self.pos += 1;
        }
        if start == self.pos {
            return Err(parse_error());
        }
        match String::from_utf8(self.bytes[start..self.pos].to_vec()) {
            Ok(text) => Ok(Json::Str(text)),
            Err(_) => Err(parse_error()),
        }
    }

    fn parse_string(&mut self) -> Result<String, String> {
        self.expect(b'"')?;
        let mut out: Vec<u8> = Vec::new();
        loop {
            let byte = self.peek().ok_or_else(parse_error)?;
            match byte {
                b'"' => {
                    self.pos += 1;
                    match String::from_utf8(out) {
                        Ok(text) => return Ok(text),
                        Err(_) => return Err(parse_error()),
                    }
                }
                b'\\' => {
                    self.pos += 1;
                    match self.peek().ok_or_else(parse_error)? {
                        b'"' => out.push(b'"'),
                        b'\\' => out.push(b'\\'),
                        b'/' => out.push(b'/'),
                        b'b' => out.push(0x08),
                        b'f' => out.push(0x0C),
                        b'n' => out.push(b'\n'),
                        b'r' => out.push(b'\r'),
                        b't' => out.push(b'\t'),
                        b'u' => {
                            self.pos += 1;
                            let first = self.parse_hex4()?;
                            let code = if (0xD800..=0xDBFF).contains(&first) {
                                if self.peek() != Some(b'\\') {
                                    return Err(parse_error());
                                }
                                self.pos += 1;
                                if self.peek() != Some(b'u') {
                                    return Err(parse_error());
                                }
                                self.pos += 1;
                                let second = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&second) {
                                    return Err(parse_error());
                                }
                                0x1_0000
                                    + ((first - 0xD800) << 10)
                                    + (second - 0xDC00)
                            } else {
                                first
                            };
                            let ch = char::from_u32(code).ok_or_else(parse_error)?;
                            let mut buf = [0_u8; 4];
                            out.extend_from_slice(ch.encode_utf8(&mut buf).as_bytes());
                            continue;
                        }
                        _ => return Err(parse_error()),
                    }
                    self.pos += 1;
                }
                _ => {
                    out.push(byte);
                    self.pos += 1;
                }
            }
        }
    }

    fn parse_array(&mut self) -> Result<Json, String> {
        self.expect(b'[')?;
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(Json::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(parse_error()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, String> {
        self.expect(b'{')?;
        let mut entries = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(Json::Obj(entries));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.expect(b':')?;
            let value = self.parse_value()?;
            entries.push((key, value));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(Json::Obj(entries));
                }
                _ => return Err(parse_error()),
            }
        }
    }
}

fn parse_json_document(text: &str) -> Result<Json, String> {
    let mut parser = JsonParser {
        bytes: text.as_bytes(),
        pos: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(parse_error());
    }
    Ok(value)
}

fn extract_external_crates(metadata_json: &str) -> Vec<CrateNotice> {
    let mut entries: Vec<CrateNotice> = Vec::new();
    let Ok(root) = parse_json_document(metadata_json) else {
        return entries;
    };
    let Some(packages) = root.get("packages").and_then(Json::as_array) else {
        return entries;
    };
    for package in packages {
        let name = match package.get("name").and_then(Json::as_str) {
            Some(name) => name.to_owned(),
            None => continue,
        };
        let source = package.get("source").and_then(Json::as_str).unwrap_or("");
        if source.is_empty() {
            continue;
        }
        let version = package
            .get("version")
            .and_then(Json::as_str)
            .unwrap_or_default()
            .to_owned();
        if version.is_empty() {
            continue;
        }
        if entries
            .iter()
            .any(|entry: &CrateNotice| entry.name == name && entry.version == version)
        {
            continue;
        }
        let license = package
            .get("license")
            .and_then(Json::as_str)
            .unwrap_or("Unknown")
            .to_owned();
        let manifest_path = package
            .get("manifest_path")
            .and_then(Json::as_str)
            .unwrap_or_default();
        let repository = package
            .get("repository")
            .and_then(Json::as_str)
            .unwrap_or("");
        let source = if repository.is_empty() {
            format!("https://crates.io/crates/{name}/{version}")
        } else {
            repository.to_owned()
        };
        let license_text = read_crate_license(Path::new(&manifest_path));
        entries.push(CrateNotice {
            name,
            version,
            license,
            source,
            license_text,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name).then(a.version.cmp(&b.version)));
    entries
}

fn read_crate_license(manifest_path: &Path) -> String {
    let Some(dir) = manifest_path.parent() else {
        return String::new();
    };
    // Match case-insensitively: crates such as the windows family ship
    // `license-mit`/`license-apache-2.0`, which only matched the candidate
    // names above on case-insensitive filesystems (macOS/Windows) and
    // silently produced empty texts on Linux.
    let candidates = ["license-apache", "license-mit", "license", "license.md", "license.txt", "copying"];
    let Ok(entries) = fs::read_dir(dir) else {
        return String::new();
    };
    let mut names: Vec<(String, String)> = entries
        .flatten()
        .map(|entry| {
            let original = entry.file_name().to_string_lossy().into_owned();
            (original.to_ascii_lowercase(), original)
        })
        .collect();
    names.sort();
    for candidate in candidates {
        let Some((_, original)) = names.iter().find(|(lower, _)| lower == candidate) else {
            continue;
        };
        let Ok(text) = fs::read_to_string(dir.join(original)) else {
            continue;
        };
        let trimmed = text.replace("\r\n", "\n").trim().to_string();
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    String::new()
}

fn format_notices(crates: &[CrateNotice]) -> String {
    let mut out = String::from(
        "Third Party Notices\n\
         \n\
         Generated by cargo xtask notices. Do not edit by hand.\n\
         External third-party Cargo packages linked: ",
    );
    let _ = writeln!(out, "{}", crates.len());
    if !crates.is_empty() {
        out.push_str("\n| Package | Version | License | Source |\n|---|---|---|---|\n");
        let mut texts: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for c in crates {
            let _ = writeln!(
                out,
                "| {} | {} | {} | {} |",
                c.name, c.version, c.license, c.source
            );
            if !c.license_text.is_empty() {
                texts
                    .entry(c.license_text.clone())
                    .or_default()
                    .push(format!("{} {}", c.name, c.version));
            }
        }
        for (idx, (text, pkgs)) in texts.iter().enumerate() {
            let _ = write!(
                out,
                "\n## License Text {}\nApplies to: {}\n\n```text\n{}\n```\n",
                idx + 1,
                pkgs.join(", "),
                text
            );
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::parse_json_document;
    use super::Json;

    #[test]
    fn json_escape_decodes_utf16_surrogate_pairs() {
        let doc = parse_json_document(r#"{"name":"smile \uD83D\uDE00 \u00E9"}"#)
            .expect("surrogate pair must decode");
        let name = doc
            .get("name")
            .and_then(Json::as_str)
            .expect("name must be a string");
        assert_eq!(name, "smile 😀 é");
    }

    #[test]
    fn json_escape_rejects_unpaired_surrogates() {
        assert!(parse_json_document(r#""\uD83D""#).is_err());
        assert!(parse_json_document(r#""\uDE00""#).is_err());
        assert!(parse_json_document(r#""\uD83D\u0041""#).is_err());
    }
}
