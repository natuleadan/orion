
(function () {
  "use strict";
  var doc = JSON.parse(document.getElementById("openapi-doc").textContent);
  var STRINGS = JSON.parse(document.getElementById("native-strings").textContent);
  var schemas = (doc.components && doc.components.schemas) || {};
  var root = document.documentElement;

  /* UI section */
  var THEMES = ["light", "dark", "system"];

  var PERSIST_PREFS = {{PERSIST_PREFS}};
  function stored(key, values, fallback) {
    if (!PERSIST_PREFS) return fallback;
    try {
      var v = localStorage.getItem(key);
      if (values.indexOf(v) !== -1) return v;
    } catch (_) {}
    return fallback;
  }

  var LANGS = [
    { id: "en", label: "English" },
    { id: "es", label: "Español" },
    { id: "fr", label: "Français" },
    { id: "de", label: "Deutsch" },
    { id: "pt", label: "Português" },
    { id: "it", label: "Italiano" },
    { id: "nl", label: "Nederlands" },
    { id: "pl", label: "Polski" },
    { id: "tr", label: "Türkçe" },
    { id: "ru", label: "Русский" },
    { id: "uk", label: "Українська" },
    { id: "ar", label: "العربية" },
    { id: "hi", label: "हिन्दी" },
    { id: "ja", label: "日本語" },
    { id: "ko", label: "한국어" },
    { id: "zh-CN", label: "简体中文" },
    { id: "zh-TW", label: "繁體中文" },
    { id: "vi", label: "Tiếng Việt" }
  ];
  var LANG_IDS = LANGS.map(function (l) { return l.id; });
  function detectLang() {
    var s = stored("orion_ref_lang", LANG_IDS, "");
    if (s) return s;
    var nav = (navigator.language || "en").trim();
    if (LANG_IDS.indexOf(nav) !== -1) return nav;
    var base = nav.split("-")[0].toLowerCase();
    if (base === "zh") return nav.toLowerCase().indexOf("tw") !== -1 || nav.toLowerCase().indexOf("hk") !== -1 ? "zh-TW" : "zh-CN";
    if (LANG_IDS.indexOf(base) !== -1) return base;
    return "en";
  }
  var lang = detectLang();
  var LOGO_URL = "{{LOGO_URL}}";
  var ORION_LOGO_SVG = '<svg viewBox="0 0 32 32" fill="none" aria-hidden="true">' +
    '<path d="M9 7L22 9L18 16L16 17L14 18L10 25L23 23L18 16M9 7L14 18M22 9L14 18" stroke="currentColor" stroke-width="1.2" stroke-opacity="0.55" stroke-linecap="round" stroke-linejoin="round"/>' +
    '<circle cx="9" cy="7" r="1.9" fill="currentColor"/>' +
    '<circle cx="22" cy="9" r="1.6" fill="currentColor"/>' +
    '<circle cx="14" cy="18" r="1.4" fill="currentColor"/>' +
    '<circle class="constellation-star" cx="16" cy="17" r="2.1" fill="currentColor"/>' +
    '<circle cx="18" cy="16" r="1.4" fill="currentColor"/>' +
    '<circle cx="10" cy="25" r="1.5" fill="currentColor"/>' +
    '<circle cx="23" cy="23" r="1.9" fill="currentColor"/>' +
    '</svg>';
  function brandLogoHtml() {
    if (LOGO_URL && LOGO_URL.indexOf("{{") !== 0) {
      return '<img src="' + esc(LOGO_URL) + '" alt="" onerror="this.parentNode.innerHTML=window.__ORION_LOGO_SVG">';
    }
    return ORION_LOGO_SVG;
  }
  window.__ORION_LOGO_SVG = ORION_LOGO_SVG;
  var CHECK_SVG = '<svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg>';
  var CHEV_SVG = '<svg class="dgroup-chev" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M184.49,136.49l-80,80a12,12,0,0,1-17-17L159,128,87.51,56.49a12,12,0,1,1,17-17l80,80A12,12,0,0,1,184.49,136.49Z"></path></g></svg>';
  var INFO_SVG = '<svg viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M128,24A104,104,0,1,0,232,128,104.11,104.11,0,0,0,128,24Zm0,192a88,88,0,1,1,88-88A88.1,88.1,0,0,1,128,216Zm16-40a8,8,0,0,1-8,8,16,16,0,0,1-16-16V128a8,8,0,0,1,0-16,16,16,0,0,1,16,16v40A8,8,0,0,1,144,176ZM112,84a12,12,0,1,1,12,12A12,12,0,0,1,112,84Z"></path></g></svg>';
  var COPY_SVG = '<svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg>';
  var SEARCH_SVG = '<svg viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,218.34l-50.07-50.06a88.11,88.11,0,1,0-11.31,11.31l50.06,50.07a8,8,0,0,0,11.32-11.32ZM40,112a72,72,0,1,1,72,72A72.08,72.08,0,0,1,40,112Z"></path></g></svg>';
  var CHEV = '<svg viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M184.49,136.49l-80,80a12,12,0,0,1-17-17L159,128,87.51,56.49a12,12,0,1,1,17-17l80,80A12,12,0,0,1,184.49,136.49Z"></path></g></svg>';
  var theme = stored("theme", THEMES, "system");

  function t(key) {
    var pack = STRINGS[lang] || STRINGS.en;
    return pack[key] !== undefined ? pack[key] : key;
  }

  /* UI section */
  function applyI18n(el, key) {
    var label = el.querySelector(":scope > .i18n-label");
    if (label) { label.textContent = t(key); return; }
    for (var i = 0; i < el.childNodes.length; i++) {
      if (el.childNodes[i].nodeType === 3) { el.childNodes[i].nodeValue = t(key); return; }
    }
    el.setAttribute("title", t(key));
  }

  function copyText(text) {
    try { navigator.clipboard.writeText(text); return; } catch (_) {}
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    ta.remove();
  }
  /* UI section */
  function flashCopied(btn) {
    if (!btn) return;
    btn.classList.add("copied");
    setTimeout(function () { btn.classList.remove("copied"); }, 1200);
  }

  function esc(value) {
    return String(value == null ? "" : value)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function ref(name) { return schemas[name] || {}; }

  /* UI section */
  var refHops = {};
  function resolve(schema) {
    if (!schema || typeof schema !== "object") return {};
    if (typeof schema.$ref === "string") {
      var m = /^#\/components\/schemas\/([^/]+)$/.exec(schema.$ref);
      if (!m) return {};
      var name = m[1];
      var target = schemas[name];
      if (!target) return {};
      var hops = (refHops[name] || 0) + 1;
      refHops[name] = hops;
      if (hops > 2) return target;
      var out = resolve(target);
      refHops[name] = hops - 1;
      return out;
    }
    if (Array.isArray(schema.allOf) && schema.allOf.length) {
      var merged = {};
      var props = {};
      var req = [];
      schema.allOf.forEach(function (part) {
        var r = resolve(part);
        Object.keys(r).forEach(function (k) {
          if (k === "properties") {
            Object.keys(r.properties || {}).forEach(function (pk) { props[pk] = r.properties[pk]; });
          } else if (k === "required") {
            (r.required || []).forEach(function (rk) { if (req.indexOf(rk) === -1) req.push(rk); });
          } else if (merged[k] === undefined) {
            merged[k] = r[k];
          }
        });
      });
      Object.keys(schema).forEach(function (k) { if (k !== "allOf" && merged[k] === undefined) merged[k] = schema[k]; });
      merged.properties = props;
      if (req.length) merged.required = req;
      if (!merged.type && Object.keys(props).length) merged.type = "object";
      return merged;
    }
    return schema;
  }

  function exampleOf(schema, depth) {
    var s = resolve(schema);
    if (depth > 4) return null;
    if (s.example !== undefined) return s.example;
    if (Array.isArray(s.enum) && s.enum.length) return s.enum[0];
    if (s.default !== undefined) return s.default;
    // UI helper
    // UI helper
    switch (s.format) {
      case "email": return "ada@example.com";
      case "uri":
      case "url":
      case "uri-reference": return "https://example.com";
      case "uuid": return "3f1a9d2c-7b64-4e0f-9a11-2c8d5e6f7a83";
      case "date": return "2026-01-31";
      case "date-time": return "2026-01-31T12:00:00Z";
      case "hostname": return "example.com";
      case "ipv4": return "203.0.113.7";
      case "password": return "";
      case "byte": return "";
      default: break;
    }
    switch (s.type) {
      case "object": {
        var out = {};
        var props = s.properties || {};
        Object.keys(props).forEach(function (k) { out[k] = exampleOf(props[k], depth + 1); });
        return out;
      }
      case "array": return s.items ? [exampleOf(s.items, depth + 1)] : [];
      case "number":
      case "integer": return 0;
      case "boolean": return false;
      default: return "";
    }
  }

  function typeOf(schema) {
    var s = resolve(schema);
    if (s.type === "array" && s.items) return "array[" + (resolve(s.items).type || "?") + "]";
    return s.type || "?";
  }

  function slug(path, method) {
    return "op-" + method + "-" + path.replace(/[^a-z0-9]+/gi, "-").replace(/^-|-$/g, "").toLowerCase();
  }

  function buildCurl(method, url, headers, body) {
    var parts = ["curl -X " + method.toUpperCase() + " '" + url.replace(/'/g, "'\\''") + "'"];
    Object.keys(headers).forEach(function (k) {
      parts.push("  -H '" + k + ": " + headers[k].replace(/'/g, "'\\''") + "'");
    });
    if (body) parts.push("  -d '" + body.replace(/'/g, "'\\''") + "'");
    return parts.join(" \\\n");
  }

  function buildFetch(method, url, headers, body) {
    var h = Object.keys(headers).length ? ",\n  headers: " + JSON.stringify(headers, null, 2) : "";
    var b = body ? ",\n  body: '" + body.replace(/'/g, "\\'") + "'" : "";
    return "fetch('" + url + "', {\n  method: '" + method.toUpperCase() + "'" + h + b + "\n});";
  }

  function buildRuby(method, url, headers, body) {
    var lines = ["require 'net/http'", "require 'uri'", "uri = URI('" + url.replace(/'/g, "\'") + "')"];
    lines.push("req = Net::HTTP::" + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ".new(uri)");
    Object.keys(headers).forEach(function (k) { lines.push("req['" + k.replace(/'/g, "\'") + "'] = '" + headers[k].replace(/'/g, "\'") + "'"); });
    if (body) lines.push("req.body = '" + body.replace(/'/g, "\'") + "'");
    lines.push("res = Net::HTTP.start(uri.hostname, uri.port, use_ssl: uri.scheme == 'https') { |http| http.request(req) }");
    lines.push("puts res.code");
    lines.push("puts res.body");
    return lines.join("\n");
  }

  function buildPhp(method, url, headers, body) {
    var lines = ["$ch = curl_init('" + url.replace(/'/g, "\'") + "');", "curl_setopt($ch, CURLOPT_CUSTOMREQUEST, '" + method.toUpperCase() + "');"];
    if (Object.keys(headers).length) {
      var hs = Object.keys(headers).map(function (k) { return "'" + k + ": " + headers[k].replace(/'/g, "\'") + "'"; }).join(", ");
      lines.push("curl_setopt($ch, CURLOPT_HTTPHEADER, [" + hs + "]);");
    }
    if (body) lines.push("curl_setopt($ch, CURLOPT_POSTFIELDS, '" + body.replace(/'/g, "\'") + "');");
    lines.push("curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);");
    lines.push("$resp = curl_exec($ch);");
    lines.push('echo curl_getinfo($ch, CURLINFO_HTTP_CODE) . "\n" . $resp;');
    return lines.join("\n");
  }

  function buildGo(method, url, headers, body) {
    var NL = String.fromCharCode(10), TAB = String.fromCharCode(9), Q = String.fromCharCode(34);
    var out = "package main" + NL + NL + "import (" + NL + TAB + Q + "fmt" + Q + NL + TAB + Q + "io" + Q + NL + TAB + Q + "net/http" + Q + NL + TAB + Q + "strings" + Q + NL + ")" + NL + NL + "func main() {" + NL;
    out += TAB + "body := strings.NewReader(" + JSON.stringify(body || "") + ")" + NL;
    out += TAB + "req, _ := http.NewRequest(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", body)" + NL;
    Object.keys(headers).forEach(function (k) {
      out += TAB + "req.Header.Set(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ")" + NL;
    });
    out += TAB + "resp, err := http.DefaultClient.Do(req)" + NL + TAB + "if err != nil { panic(err) }" + NL + TAB + "defer resp.Body.Close()" + NL + TAB + "b, _ := io.ReadAll(resp.Body)" + NL + TAB + "fmt.Println(resp.Status)" + NL + TAB + "fmt.Println(string(b))" + NL + "}" + NL;
    return out;
  }

  function buildJava(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "import java.net.URI;" + NL + "import java.net.http.*;" + NL + NL + "var client = HttpClient.newHttpClient();" + NL;
    out += "var req = HttpRequest.newBuilder(URI.create(" + JSON.stringify(url) + "))" + NL;
    out += "  .method(" + JSON.stringify(method.toUpperCase()) + ", HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + "))" + NL;
    Object.keys(headers).forEach(function (k) {
      out += "  .header(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ")" + NL;
    });
    out += "  .build();" + NL + "var resp = client.send(req, HttpResponse.BodyHandlers.ofString());" + NL + "System.out.println(resp.statusCode());" + NL + "System.out.println(resp.body());" + NL;
    return out;
  }

  function buildWget(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "wget --method=" + method.toUpperCase() + " " + JSON.stringify(url);
    Object.keys(headers).forEach(function (k) { out += " " + NL + "  --header=" + JSON.stringify(k + ": " + headers[k]); });
    if (body) out += " " + NL + "  --body-data=" + JSON.stringify(body);
    return out;
  }

  function buildHttp11(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var p = url.replace(/^https?:\/\/[^/]+/, "") || "/";
    var out = method.toUpperCase() + " " + p + " HTTP/1.1" + NL;
    Object.keys(headers).forEach(function (k) { out += k + ": " + headers[k] + NL; });
    if (body) out += NL + body;
    return out;
  }

  function buildCsharp(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "using var client = new HttpClient();" + NL;
    out += "var req = new HttpRequestMessage(HttpMethod." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ", " + JSON.stringify(url) + ");" + NL;
    Object.keys(headers).forEach(function (k) { out += "req.Headers.Add(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");" + NL; });
    if (body) out += "req.Content = new StringContent(" + JSON.stringify(body) + ");" + NL;
    out += "var resp = await client.SendAsync(req);";
    return out;
  }

  function buildFsharp(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "open System.Net.Http" + NL + "use client = new HttpClient()" + NL + "let resp = client." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + "Async(" + JSON.stringify(url) + ") |> Async.AwaitTask |> Async.RunSynchronously";
  }

  function buildDart(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "import 'package:http/http.dart' as http;" + NL + NL;
    out += "final req = http.Request(" + JSON.stringify(method.toUpperCase()) + ", Uri.parse(" + JSON.stringify(url) + "));" + NL;
    Object.keys(headers).forEach(function (k) { out += "req.headers[" + JSON.stringify(k) + "] = " + JSON.stringify(headers[k]) + ";" + NL; });
    out += "final resp = await req.send();";
    return out;
  }

  function buildXhr(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "const xhr = new XMLHttpRequest();" + NL + "xhr.open(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");" + NL;
    Object.keys(headers).forEach(function (k) { out += "xhr.setRequestHeader(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");" + NL; });
    out += "xhr.send(" + JSON.stringify(body || "") + ");";
    return out;
  }

  function buildPowershell(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "Invoke-RestMethod -Method " + method.toUpperCase() + " -Uri " + JSON.stringify(url);
    if (Object.keys(headers).length) out += " -Headers " + JSON.stringify(headers).replace(/"/g, "'");
    if (body) out += " -Body " + JSON.stringify(body).replace(/"/g, "'");
    return out + NL;
  }

  function buildHttpclientPy(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "import http.client, urllib.parse" + NL + "u = urllib.parse.urlparse(" + JSON.stringify(url) + ")" + NL + "c = http.client.HTTPSConnection(u.hostname)" + NL + "c.request(" + JSON.stringify(method.toUpperCase()) + ", u.path or \"/\")" + NL + "print(c.getresponse().status)";
  }

  function buildSwift(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var req = URLRequest(url: URL(string: " + JSON.stringify(url) + ")!)" + NL;
    out += "req.httpMethod = " + JSON.stringify(method.toUpperCase()) + NL;
    Object.keys(headers).forEach(function (k) { out += "req.setValue(" + JSON.stringify(headers[k]) + ", forHTTPHeaderField: " + JSON.stringify(k) + ")" + NL; });
    out += "let (data, _) = try await URLSession.shared.data(for: req)";
    return out;
  }

  function buildObjc(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "NSURL *u = [NSURL URLWithString:@" + JSON.stringify(url).slice(1, -1) + "];" + NL + "NSMutableURLRequest *req = [NSMutableURLRequest requestWithURL:u];" + NL + "req.HTTPMethod = @" + JSON.stringify(method.toUpperCase()).slice(1, -1) + ";";
  }

  function buildAsynchttpJava(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "AsyncHttpClient client = Dsl.asyncHttpClient();" + NL + "BoundRequestBuilder req = client.prepare(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");" + NL + "Response resp = req.execute().toCompletableFuture().join();";
  }

  function buildCLib(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "CURL *h = curl_easy_init();" + NL + "curl_easy_setopt(h, CURLOPT_URL, " + JSON.stringify(url) + ");" + NL;
    out += "curl_easy_setopt(h, CURLOPT_CUSTOMREQUEST, " + JSON.stringify(method.toUpperCase()) + ");" + NL;
    if (body) out += "curl_easy_setopt(h, CURLOPT_POSTFIELDS, " + JSON.stringify(body) + ");" + NL;
    return out + "curl_easy_perform(h); curl_easy_cleanup(h);";
  }

  function buildCsharpAlt(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var client = new System.Net.Http.HttpClient();" + NL;
    out += "var request = new System.Net.Http.HttpRequestMessage(System.Net.Http.HttpMethod." + method.charAt(0).toUpperCase() + method.slice(1).toLowerCase() + ", " + JSON.stringify(url) + ");" + NL;
    if (body) out += "request.Content = new StringContent(" + JSON.stringify(body) + ");" + NL;
    return out + "var response = await client.SendAsync(request);";
  }

  function buildClojure(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "(require '[clojure.java.io :as io])" + NL + "(let [u (java.net.URI/create " + JSON.stringify(url) + ")" + NL;
    out += "      conn (java.net.HttpURLConnection/.openConnection (.toURL u))]" + NL;
    return out + "  (.setRequestMethod conn " + JSON.stringify(method.toUpperCase()) + ") (.connect conn))";
  }

  function buildJavaClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var request = HttpRequest.newBuilder(URI.create(" + JSON.stringify(url) + "))" + NL;
    out += "  .method(" + JSON.stringify(method.toUpperCase()) + ", HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + "))" + NL;
    return out + "  .build(); var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.ofString());";
  }

  function buildJavaClientAlt(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "var conn = (HttpURLConnection) new URL(" + JSON.stringify(url) + ").openConnection();" + NL;
    return out + "conn.setRequestMethod(" + JSON.stringify(method.toUpperCase()) + "); conn.connect();";
  }

  function buildJsClient(method, url, headers, body) {
    return "await " + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " };";
  }

  function buildDomClient(method, url, headers, body) {
    var out = "const req = new XMLHttpRequest(); req.open(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ");";
    Object.keys(headers).forEach(function (k) { out += " req.setRequestHeader(" + JSON.stringify(k) + ", " + JSON.stringify(headers[k]) + ");"; });
    return out + " req.send(" + JSON.stringify(body || "") + ");";
  }

  function buildFetchWrapper(method, url, headers, body) {
    return "const res = await fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " });";
  }

  function buildJulia(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "using HTTP" + NL + "resp = HTTP.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", [" + Object.keys(headers).map(function (k) { return JSON.stringify(k + " => " + headers[k]); }).join(", ") + "]" + (body ? ", " + JSON.stringify(body) : "") + ")";
  }

  function buildKotlin(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "val client = java.net.http.HttpClient.newHttpClient()" + NL;
    out += "val req = java.net.http.HttpRequest.newBuilder(java.net.URI.create(" + JSON.stringify(url) + "))" + NL;
    return out + "  .method(" + JSON.stringify(method.toUpperCase()) + ", java.net.http.HttpRequest.BodyPublishers.ofString(" + JSON.stringify(body || "") + ")).build()" + NL + "val res = client.send(req, java.net.http.HttpResponse.BodyHandlers.ofString())";
  }

  function buildNodeClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "const res = await fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + (body ? ", body: " + JSON.stringify(body) : "") + " });" + NL + "console.log(res.status, await res.text());";
  }

  function buildNodeNative(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "const http = require('node:http');" + NL + "const req = http.request(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase()) + ", headers: " + JSON.stringify(headers) + " }," + NL;
    return out + "  function (res) { let data = ''; res.on('data', function (c) { data += c; }); });" + NL + (body ? "req.write(" + JSON.stringify(body) + ");" + NL : "") + "req.end();";
  }

  function buildOcaml(method, url, headers, body) {
    return "let response = Http_client.call " + JSON.stringify(method.toUpperCase()) + " (Uri.of_string " + JSON.stringify(url) + ") in";
  }

  function buildPhpClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "$ctx = stream_context_create(['http' => ['method' => " + JSON.stringify(method.toUpperCase()) + ", 'header' => " + JSON.stringify(Object.keys(headers).map(function (k) { return k + ": " + headers[k]; }).join("\r\n")) + "]]);" + NL + "$out = file_get_contents(" + JSON.stringify(url) + ", false, $ctx);";
  }

  function buildPhpFramework(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "$response = $http->request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", ['headers' => " + JSON.stringify(headers) + (body ? ", 'body' => " + JSON.stringify(body) : "") + "]);" + NL + "echo $response->getStatusCode();";
  }

  function buildPythonClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "import urllib.request" + NL + "req = urllib.request.Request(" + JSON.stringify(url) + ", data=" + (body ? JSON.stringify(body).replace(/^"|"$/g, '').replace(/\\"/g, '"') + ".encode()" : "None") + ", headers=" + JSON.stringify(headers) + ", method=" + JSON.stringify(method.toUpperCase()) + ")" + NL + "with urllib.request.urlopen(req) as res: print(res.status, res.read().decode())";
  }

  function buildPythonSync(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "with http.client.HTTPSConnection(" + JSON.stringify(url.split('/')[2] || "localhost") + ") as conn:" + NL + "    conn.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url.replace(/^https?:\/\/[^/]+/, '') || '/') + ", " + (body ? JSON.stringify(body) : "None") + ", " + JSON.stringify(headers) + ")" + NL + "    res = conn.getresponse(); print(res.status, res.read().decode())";
  }

  function buildPythonAsync(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "async with AsyncSession() as session:" + NL + "    async with session.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", headers=" + JSON.stringify(headers) + ") as res:" + NL + "        print(res.status, await res.text())";
  }

  function buildPythonAio(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "async with AsyncApiClient() as client:" + NL + "    res = await client.request(" + JSON.stringify(method.toUpperCase()) + ", " + JSON.stringify(url) + ", headers=" + JSON.stringify(headers) + ")" + NL + "    print(res.status_code, res.text)";
  }

  function buildR(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "library(http_client)" + NL + "req <- request(" + JSON.stringify(url) + ") |> req_method(" + JSON.stringify(method.toUpperCase()) + ")" + NL + "resp <- req_perform(req); cat(resp_status_code(resp))";
  }

  function buildRustClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    return "let client = Client::new();" + NL + "let resp = client.request(Method::" + method.toUpperCase() + ", " + JSON.stringify(url) + ")" + NL + "    .headers(headers).body(" + JSON.stringify(body || "") + ").send().await?;";
  }

  function buildShellClient(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "http " + method.toUpperCase() + " " + JSON.stringify(url);
    Object.keys(headers).forEach(function (k) { out += " " + JSON.stringify(k + ":" + headers[k]); });
    if (body) out += " " + JSON.stringify(body);
    return out;
  }

  var CLIENTS = [
    { group: "C#", id: "csharp/httpclient", label: "HttpClient", build: buildCsharp },
    { group: "Dart", id: "dart/http", label: "Http", build: buildDart },
    { group: "F#", id: "fsharp/httpclient", label: "HttpClient", build: buildFsharp },
    { group: "Go", id: "go/native", label: "NewRequest", build: buildGo },
    { group: "HTTP", id: "http/http1.1", label: "HTTP/1.1", build: buildHttp11 },
    { group: "Java", id: "java/asynchttp", label: "AsyncHttp", build: buildAsynchttpJava },
    { group: "Java", id: "java/nethttp", label: "java.net.http", build: buildJava },
    { group: "JavaScript", id: "js/fetch", label: "Fetch", build: buildFetch },
    { group: "JavaScript", id: "js/xhr", label: "XHR", build: buildXhr },
    { group: "Node.js", id: "node/fetch", label: "Fetch", build: buildFetch },
    { group: "Objective-C", id: "objc/http-client", label: "HTTP client (Objective-C)", build: buildObjc },
    { group: "PHP", id: "php/curl", label: "cURL", build: buildPhp },
    { group: "PowerShell", id: "powershell/http-client", label: "HTTP client (PowerShell)", build: buildWebrequest },
    { group: "PowerShell", id: "powershell/http-client-alt", label: "HTTP client (PowerShell) alt", build: buildPowershell },
    { group: "Python", id: "python/python3", label: "http.client", build: buildHttpclientPy },
    { group: "Ruby", id: "ruby/native", label: "net::http", build: buildRuby },
    { group: "Shell", id: "shell/curl", label: "Curl", build: buildCurl },
    { group: "Shell", id: "shell/wget", label: "Wget", build: buildWget },
    { group: "Swift", id: "swift/http-client", label: "HTTP client (Swift)", build: buildSwift },
    { group: "C", id: "c/http-client", label: "HTTP client (C)", build: buildCLib },
    { group: "C#", id: "csharp/http-client-alt", label: "HTTP client (C#) alt", build: buildCsharpAlt },
    { group: "Clojure", id: "clojure/http-client", label: "HTTP client (Clojure)", build: buildClojure },
    { group: "Java", id: "java/http-client", label: "HTTP client (Java)", build: buildJavaClient },
    { group: "Java", id: "java/http-client-alt", label: "HTTP client (Java) alt", build: buildJavaClientAlt },
    { group: "JavaScript", id: "js/http-client", label: "HTTP client (JavaScript)", build: buildJsClient },
    { group: "JavaScript", id: "js/dom-client", label: "HTTP client (DOM)", build: buildDomClient },
    { group: "JavaScript", id: "js/fetch-wrapper", label: "Fetch wrapper", build: buildFetchWrapper },
    { group: "Julia", id: "julia/http-client", label: "HTTP client (Julia)", build: buildJulia },
    { group: "Kotlin", id: "kotlin/http-client", label: "HTTP client (Kotlin)", build: buildKotlin },
    { group: "Node.js", id: "node/http-client", label: "HTTP client (Node.js)", build: buildNodeClient },
    { group: "Node.js", id: "node/fetch-wrapper", label: "Fetch wrapper (Node.js)", build: buildFetchWrapper },
    { group: "Node.js", id: "node/native-client", label: "HTTP client (Node.js) alt", build: buildNodeNative },
    { group: "OCaml", id: "ocaml/http-client", label: "HTTP client (OCaml)", build: buildOcaml },
    { group: "PHP", id: "php/http-client", label: "HTTP client (PHP)", build: buildPhpClient },
    { group: "PHP", id: "php/http-framework", label: "HTTP client (PHP) framework", build: buildPhpFramework },
    { group: "Python", id: "python/http-client", label: "HTTP client (Python)", build: buildPythonClient },
    { group: "Python", id: "python/http-client-sync", label: "HTTP client (Python) sync", build: buildPythonSync },
    { group: "Python", id: "python/http-client-async", label: "HTTP client (Python) async", build: buildPythonAsync },
    { group: "Python", id: "python/aio-client", label: "HTTP client (Python) aio", build: buildPythonAio },
    { group: "R", id: "r/http-client", label: "HTTP client (R)", build: buildR },
    { group: "Rust", id: "rust/http-client", label: "HTTP client (Rust)", build: buildRustClient },
    { group: "Shell", id: "shell/http-client", label: "HTTP client (Shell)", build: buildShellClient },
  ];

  function buildJsAlt3(method, url, headers, body) {
    var out = "const data = await $fetch(" + JSON.stringify(url) + ", { method: " + JSON.stringify(method.toUpperCase());
    if (Object.keys(headers).length) out += ", headers: " + JSON.stringify(headers);
    if (body) out += ", body: " + JSON.stringify(body);
    return out + " });";
  }

  function buildWebrequest(method, url, headers, body) {
    var NL = String.fromCharCode(10);
    var out = "$resp = Invoke-WebRequest -Method " + method.toUpperCase() + " -Uri " + JSON.stringify(url);
    if (Object.keys(headers).length) out += " -Headers " + JSON.stringify(headers).replace(/"/g, "'");
    if (body) out += " -Body " + JSON.stringify(body).replace(/"/g, "'");
    return out + NL;
  }

  function openDialog(path, method, op) {
    currentOp = { path: path, method: method, op: op };
    // UI helper
    authSelected = authRequiredNames(op)[0] || "";
    var dlg = document.getElementById("try-dialog");
    document.getElementById("dialog-method").textContent = method;
    document.getElementById("dialog-path").textContent = path;
    document.getElementById("try-dialog-title").textContent = op.summary || (method.toUpperCase() + " " + path);
    document.getElementById("dialog-op").innerHTML = dialogForm(path, method, op);
    document.getElementById("dialog-response-empty").hidden = false;
    document.getElementById("dialog-response-content").hidden = true;
    // UI helper
    Array.prototype.forEach.call(document.querySelectorAll("#dialog-response-content .dgroup"), function (g) {
      g.hidden = true;
      g.querySelector(".dbody").hidden = true;
      g.querySelector(".dgroup-head").setAttribute("aria-expanded", "false");
    });
    var bodyHead = document.querySelector('#dialog-response-content [data-rgroup="resp-body"]');
    if (bodyHead) {
      bodyHead.closest(".dgroup").hidden = false;
      bodyHead.parentElement.querySelector(".dbody").hidden = false;
      bodyHead.setAttribute("aria-expanded", "true");
      var bodyChev = bodyHead.querySelector(".dgroup-chev");
      if (bodyChev) bodyChev.classList.add("open");
    }
    var codeBody = document.querySelector("#dialog-code .dbody");
    if (codeBody) codeBody.hidden = true;
    var codeHead = document.querySelector('[data-dgroup="code"]');
    if (codeHead) {
      codeHead.setAttribute("aria-expanded", "false");
      var cc = codeHead.querySelector(".dgroup-chev");
      if (cc) cc.classList.remove("open");
    }
    dlg.showModal();
    // UI helper
    // UI helper
    bindCodeEditor(document.querySelector("#dialog-op .code-area"));
  }

  function closeDialog() {
    var dlg = document.getElementById("try-dialog");
    if (dlg.open) dlg.close();
    closeInfo();
    closeValues();
    closePicker();
  }

  /* UI section */
  function fieldValue(el) {
    if (!el) return "";
    if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") return el.value.trim();
    return (el.textContent || "").trim();
  }

  /* UI section */
  function beginEdit(span) {
    if (!span || span.dataset.editing === "1") return;
    span.dataset.editing = "1";
    var input = document.createElement("input");
    // UI helper
    // UI helper
    input.className = span.classList.contains("pkey") ? "pinput pkey" : "pinput";
    input.value = span.textContent;
    input.setAttribute("aria-label", span.getAttribute("aria-label") || "Value");
    // UI helper
    // UI helper
    // UI helper
    var af = span.getAttribute("data-afield");
    if (af) input.setAttribute("data-afield", af);
    // UI helper
    // UI helper
    var mf = span.getAttribute("data-mfield");
    if (mf) input.setAttribute("data-mfield", mf);
    span.replaceWith(input);
    input.focus();
    input.select();
    var done = false;
    var commit = function () {
      if (done) return;
      done = true;
      var back = document.createElement("span");
      back.className = "pvalue";
      back.tabIndex = 0;
      back.setAttribute("role", "textbox");
      var aria = span.getAttribute("aria-label");
      if (aria) back.setAttribute("aria-label", aria);
      back.setAttribute("data-pname", span.getAttribute("data-pname") || "");
      back.setAttribute("data-pwhere", span.getAttribute("data-pwhere") || "");
      back.setAttribute("data-role", span.getAttribute("data-role") || "");
      // UI helper
      // UI helper
      back.setAttribute("data-afield", span.getAttribute("data-afield") || "");
      back.setAttribute("data-mfield", span.getAttribute("data-mfield") || "");
      if (span.classList.contains("pkey")) back.classList.add("pkey");
      if (!input.value.trim()) back.setAttribute("data-empty", "1");
      back.textContent = input.value;
      input.replaceWith(back);
      // UI helper
      var val = back.closest("tr[data-pwrap]") ? back.closest("tr[data-pwrap]").querySelector(".pcell-value .pvalue") : null;
      if (val && back.classList.contains("pkey")) val.setAttribute("data-pname", input.value.trim());
    };
    input.addEventListener("blur", commit);
    input.addEventListener("keydown", function (ev) {
      if (ev.key === "Enter") { ev.preventDefault(); commit(); }
      if (ev.key === "Escape") { ev.preventDefault(); input.value = span.textContent; commit(); }
    });
  }

  function itemCount(n) { return n === 1 ? "1 Item" : n + " Items"; }

  /* UI section */
  function addParamRow(where) {
    var titles = { query: "Query Parameters", header: "Headers", cookie: "Cookies", path: "Path Parameters" };
    var table = document.querySelector('#dialog-op [data-pgroup="' + where + '"] .ptable tbody');
    if (!table) return;
    var n = table.querySelectorAll("tr.prow").length;
    var row = document.createElement("tr");
    row.className = "prow";
    row.setAttribute("data-pwrap", where);
    row.setAttribute("data-custom", "1");
    row.innerHTML = '<td class="pcell pcell-check"><input type="checkbox" data-penabled checked aria-label="' +
      esc(t("req.include")) + '"><span class="pcheck">' + CHECK_SVG + "</span></td>" +
      '<td class="pcell pcell-key"><div class="pinner"><span class="pvalue pkey" tabindex="0" role="textbox" aria-label="' + esc(t("req.key")) + '" data-empty="1"></span></div></td>' +
      '<td class="pcell pcell-value"><div class="pinner"><span class="pvalue" tabindex="0" role="textbox" data-pname="" data-pwhere="' + esc(where) + '" data-empty="1"></span>' +
      '<button type="button" class="pinfo" aria-label="' + esc(t("req.info")) + '" data-pinfo="' +
      esc(JSON.stringify({ type: "string", required: false, desc: "", name: t("req.newParam") })) + '">' + INFO_SVG + "</button></div></td>";
    // UI helper
    table.appendChild(row);
    countGroupIn(where, n);
    var key = row.querySelector(".pkey");
    if (key) {
      // UI helper
      var name2 = function () {
        var val = row.querySelector(".pvalue[data-pname]");
        if (val) val.setAttribute("data-pname", (key.textContent || "").trim());
      };
      key.addEventListener("blur", name2);
      beginEdit(key);
    }
  }
  function countGroupIn(where, n) {
    var meta = document.querySelector('#dialog-op [data-pgroup="' + where + '"] .dgroup-meta');
    if (meta) { meta.textContent = itemCount(n); meta.setAttribute("data-count", String(n)); }
  }

  /* UI section */
  function groupHtml(id, title, body, open, tag, badge, aside) {
    // UI helper
    // UI helper
    // valid HTML fallback.
    var n = (body.match(/data-pname|data-role|data-afield|data-mfield/g) || []).length;
    var h = tag || "h3";
    var head = '<button type="button" class="dgroup-head" data-dgroup="' + esc(id) + '" aria-expanded="' + (open ? "true" : "false") + '">' +
      CHEV_SVG.replace('class="dgroup-chev"', 'class="dgroup-chev' + (open ? " open" : "") + '"') +
      "<" + h + ' class="dgroup-title">' + esc(title) +
      (badge || "") +
      '<span class="dgroup-meta" data-count="' + n + '">' + esc(itemCount(n)) + "</span></" + h + "></button>";
    if (aside) head = '<div class="dgroup-row">' + head + aside + "</div>";
    return '<div class="dgroup" data-pgroup="' + esc(id) + '">' + head +
      '<div class="dbody"' + (open ? "" : " hidden") + ">" + body + "</div></div>";
  }

  /* UI section */
  function paramRow(where, p, i) {
    var ps = resolve(p.schema);
    var value = ps.example !== undefined ? String(ps.example) : (where === "header" || where === "cookie" ? "" : "k-" + i);
    var meta = ps.type || refName(p.schema) || "";
    var examples = [];
    if (ps.example !== undefined) examples.push(String(ps.example));
    if (Array.isArray(ps.enum)) ps.enum.forEach(function (e) { examples.push(String(e)); });
    return '<tr class="prow" id="param-' + esc(where + "-" + p.name + "-" + i) + '" data-pwrap="' + esc(where) + '">' +
      '<td class="pcell pcell-check"><input type="checkbox" data-penabled checked aria-label="' + esc(t("req.include") + " " + p.name) + '"><span class="pcheck">' + CHECK_SVG + "</span></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(p.name) + "</span>" +
      (p.required ? '<span class="preq">' + esc(t("params.required")) + "</span>" : "") + "</div></td>" +
      '<td class="pcell pcell-value"><div class="pinner"><span class="pvalue" tabindex="0" role="textbox" aria-label="' + esc(p.name) + '" data-pname="' + esc(p.name) + '" data-pwhere="' + esc(where) + '" data-empty="' + (value === "" ? "1" : "") + '">' + esc(value) + "</span>" +
      '<button type="button" class="pinfo" aria-label="' + esc(t("req.info")) + '" data-pinfo="' +
      esc(JSON.stringify({ type: meta, required: !!p.required, desc: p.description || "", name: p.name, values: examples })) + '">' + INFO_SVG + "</button></div></td></tr>";
  }

  /* UI section */
  function paramHead() {
    return '<tr class="prow phead">' +
      '<td class="pcell"><div class="pinner pinner-center"><span class="phead-check" aria-label="' + esc(t("req.enabled")) + '">' + CHECK_SVG + "</span></div></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(t("req.key")) + "</span></div></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(t("req.value")) + "</span></div></td></tr>";
  }

  function paramTable(rows) {
    return '<table class="ptable"><tbody>' + paramHead() + rows.join("") + "</tbody></table>";
  }

  /* UI section */
  function bodyEditor(example) {
    var lines = String(example || "").split("\n").length;
    var gutter = "";
    for (var i = 1; i <= lines; i++) gutter += "<span>" + i + "</span>";
    return '<div class="code-edit">' +
      '<div class="code-gutter" aria-hidden="true">' + gutter + "</div>" +
      '<textarea class="code-area" data-role="body" spellcheck="false" wrap="off">' + esc(example) + "</textarea>" +
      "</div>";
  }

  /* UI section */
  function syncGutter(area) {
    var g = area.parentElement && area.parentElement.querySelector(".code-gutter");
    area.style.height = "auto";
    var h = area.scrollHeight;
    // UI helper
    // avoid using 0 as the final height.
    if (h > 0) area.style.height = h + "px";
    if (!g) return;
    var n = area.value.split("\n").length;
    if (g.childElementCount !== n) {
      var build = "";
      for (var i = 1; i <= n; i++) build += "<span>" + i + "</span>";
      g.innerHTML = build;
    }
    // UI helper
    // UI helper
    // UI helper
    g.style.transform = "translateX(" + -area.scrollLeft + "px)";
  }

  function bindCodeEditor(area) {
    if (!area) return;
    syncGutter(area);
    area.addEventListener("input", function () { syncGutter(area); });
    area.addEventListener("scroll", function () { syncGutter(area); });
  }

  /* UI section */

  function allSchemes() {
    return (doc.components && doc.components.securitySchemes) || {};
  }

  /* UI section */
  function authRequiredNames(op) {
    var list = [];
    var sec = op.security || doc.security;
    if (Array.isArray(sec)) {
      sec.forEach(function (req) {
        Object.keys(req || {}).forEach(function (n) {
          if (list.indexOf(n) === -1) list.push(n);
        });
      });
    }
    var schemes = allSchemes();
    return list.filter(function (n) { return !!schemes[n]; });
  }

  /* UI section */
  function authSchemes(op) {
    var list = authRequiredNames(op);
    Object.keys(allSchemes()).forEach(function (n) {
      if (list.indexOf(n) === -1) list.push(n);
    });
    return list;
  }

  /* UI section */
  function authHeader(sch) {
    if (!sch) return "";
    if (sch.type === "apiKey") return sch.name || "";
    if (sch.type === "openIdConnect") return "Authorization";
    if (sch.type === "oauth2") {
      var flows = sch.flows || {};
      var f = flows.implicit || flows.password || flows.clientCredentials || flows.authorizationCode;
      return (f && f.authorizationUrl) || "Authorization";
    }
    if (sch.type === "http") return "Authorization";
    return "";
  }

  function authIsRequired(op) {
    return authRequiredNames(op).length > 0;
  }

  /* UI section */
  function authKind(sch) {
    if (!sch) return "";
    var bits = [sch.type || ""];
    if (sch.scheme) bits.push(sch.scheme);
    if (sch.in) bits.push("in " + sch.in);
    return bits.filter(Boolean).join(" · ");
  }

  /* UI section */
  function authFields(sch) {
    if (sch && sch.type === "apiKey") {
      return [{ id: "name", label: "auth.name", key: true }, { id: "value", label: "auth.value" }];
    }
    if ((sch && sch.scheme || "").toLowerCase() === "basic") {
      return [{ id: "user", label: "auth.username" }, { id: "pass", label: "auth.password" }];
    }
    return [{ id: "value", label: "auth.value" }];
  }

  /* UI section */
  function authRow(name, field) {
    var sch = allSchemes()[name] || {};
    var init = field.key ? (authHeader(sch) || name) : "";
    var input = '<span class="pvalue' + (field.key ? " pkey" : "") + '" tabindex="0" role="textbox" aria-label="' +
      esc(t(field.label)) + '" data-afield="' + esc(field.id) + '">' + esc(init) + "</span>";
    return '<tr class="prow" data-pwrap="auth" data-auth="' + esc(name) + '">' +
      '<td class="pcell pcell-key"><div class="pinner"><span class="pname">' + esc(t(field.label)) + "</span></div></td>" +
      '<td class="pcell pcell-value"><div class="pinner">' + input + "</div></td></tr>";
  }

  /* UI section */
  function authTrigger(op, selected) {
    var label = selected ? selected : t("auth.pick");
    return '<button type="button" class="auth-trigger" data-auth-open aria-expanded="false" aria-haspopup="listbox">' +
      "<span>" + esc(label) + "</span>" + CHEV_SVG.replace('class="dgroup-chev"', 'class="auth-chev"') + "</button>";
  }

  /* UI section */
  function authFieldsHtml(op, selected) {
    var schemes = allSchemes();
    if (!Object.keys(schemes).length) return '<p class="auth-empty">' + esc(t("auth.none")) + "</p>";
    if (!selected || !schemes[selected]) return "";
    var rows = authFields(schemes[selected]).map(function (f) { return authRow(selected, f); }).join("");
    // UI helper
    // UI helper
    return '<table class="ptable ptable-kv auth-table"><tbody>' + rows + "</tbody></table>";
  }

  function authBox(op, selected) {
    return authTrigger(op, selected) + authFieldsHtml(op, selected);
  }

  /* UI section */
  function multipartRow(name, ps, required) {
    var fmt = ps.format || "";
    var isFile = fmt === "binary" || (ps.type === "string" && /file/i.test(fmt));
    var type = ps.type === "array"
      ? "array[" + ((ps.items && (resolve(ps.items).type || "")) || "?") + "]"
      : (ps.type || "");
    if (fmt && fmt !== "binary") type = type ? type + " · " + fmt : fmt;
    if (isFile) type = "file";
    var value = ps.example !== undefined ? String(ps.example) : "";
    var valCell = isFile
      ? '<div class="mfile-wrap"><input type="file" class="mfile" data-mfield="' + esc(name) + '" aria-label="' + esc(t("body.chooseFile") + " " + name) + '">' +
        '<span class="mfile-name" data-mfilename="' + esc(name) + '">' + esc(t("body.noFile")) + "</span></div>"
      : '<span class="pvalue" tabindex="0" role="textbox" aria-label="' + esc(name) + '" data-mfield="' + esc(name) + '" data-empty="' + (value === "" ? "1" : "") + '">' + esc(value) + "</span>";
    return '<tr class="prow" data-pwrap="multipart">' +
      '<td class="pcell pcell-check"><input type="checkbox" data-penabled checked aria-label="' + esc(t("req.include") + " " + name) + '"><span class="pcheck">' + CHECK_SVG + "</span></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(name) + "</span>" +
      (required ? '<span class="preq">' + esc(t("params.required")) + "</span>" : "") + "</div></td>" +
      '<td class="pcell pcell-value"><div class="pinner">' + valCell +
      '<button type="button" class="pinfo" aria-label="' + esc(t("req.info")) + '" data-pinfo="' +
      esc(JSON.stringify({ type: type || "string", required: !!required, desc: ps.description || "", name: name })) + '">' + INFO_SVG + "</button></div></td></tr>";
  }

  /* UI section */
  function multipartForm(schema) {
    var s = resolve(schema);
    var props = s.properties || {};
    var req = s.required || [];
    var rows = Object.keys(props).map(function (k) {
      return multipartRow(k, resolve(props[k]), req.indexOf(k) !== -1);
    });
    return '<table class="ptable" data-role="multipart"><tbody>' + paramHead() + rows.join("") + "</tbody></table>";
  }

  function dialogForm(path, method, op) {
    var params = op.parameters || [];
    var bodyContent = (op.requestBody && op.requestBody.content) || {};
    var bodyMimes = Object.keys(bodyContent);
    var bodyMime = bodyMimes[0] || "";
    var bodySchema = bodyMime && bodyContent[bodyMime].schema;
    var bodyExample = bodySchema ? JSON.stringify(exampleOf(bodySchema, 0), null, 2) : "";
    var buckets = { query: [], header: [], cookie: [], path: [] };
    params.forEach(function (p, i) {
      var where = buckets[p.in] ? p.in : "query";
      buckets[where].push(paramRow(where, p, i));
    });
    var titles = { query: "Query Parameters", header: "Headers", cookie: "Cookies", path: "Path Parameters" };
    var servers = (doc.servers || []).filter(function (x) { return x && x.url; });
    var html = "";
    if (servers.length > 1) {
      var rows = servers.map(function (sv) {
        return '<tr class="prow" data-pwrap="server"><td class="pcell pcell-check"><input type="checkbox" data-penabled checked aria-label="' + esc(t("req.include") + " " + sv.url) + '"><span class="pcheck">' + CHECK_SVG + "</span></td>" +
          '<td class="pcell"><div class="pinner"><span class="pname">' + esc(sv.url) + "</span></div></td>" +
          '<td class="pcell"><div class="pinner"><span class="pvalue" tabindex="0" role="textbox" data-role="base">' + esc(sv.url) + "</span></div></td></tr>";
      });
      html += groupHtml("server", t("try.server"), paramTable(rows), false);
    }
    if (buckets.path.length) {
      html += groupHtml("path", titles.path, paramTable(buckets.path), true);
    }
    // UI helper
    // UI helper
    // UI helper
    var reqFirst = authRequiredNames(op)[0] || "";
    html += groupHtml("auth", t("auth.title"),
      '<div class="auth-box" data-auth-box>' + authFieldsHtml(op, reqFirst) + "</div>", true,
      null, authIsRequired(op) ? '<span class="auth-chip">' + esc(t("auth.required")) + "</span>" : "",
      '<span class="auth-slot" data-auth-slot>' + authTrigger(op, reqFirst) + "</span>");
    // UI helper
    // UI helper
    // UI helper
    // UI helper
    function addBtn(where) {
      return '<button type="button" class="env-add env-add-inline" data-padd="' + where + '">+ Key / Value</button>';
    }
    html += groupHtml("header", titles.header, paramTable(buckets.header), true, null, null, addBtn("header"));
    html += groupHtml("query", titles.query, paramTable(buckets.query), true, null, null, addBtn("query"));
    if (buckets.cookie.length) {
      html += groupHtml("cookie", titles.cookie, paramTable(buckets.cookie), false);
    }
    // UI helper
// UI helper
    if (bodySchema) {
      html += groupHtml("body", t("body.title"),
        bodyMime.indexOf("multipart/") === 0 ? multipartForm(bodySchema) : bodyEditor(bodyExample), true);
    }
    return html;
  }

  /* UI section */
  function implicitHeaders(op, hasBody) {
    var out = { accept: "*/*" };
    var responses = (op && op.responses) || {};
    Object.keys(responses).forEach(function (code) {
      if (out.accept !== "*/*") return;
      if (code.charAt(0) !== "2") return;
      var content = responses[code] && responses[code].content;
      var mimes = content ? Object.keys(content) : [];
      if (mimes.length) out.accept = mimes[0];
    });
    if (!hasBody) return out;
    var req = op.requestBody && op.requestBody.content;
    var mime = req && Object.keys(req).length ? Object.keys(req)[0] : "application/json";
    if (mime.indexOf("multipart/") === 0) return out;
    out["Content-Type"] = mime;
    return out;
  }

  /* UI section */
  function applyCookies(url, cookies) {
    var names = Object.keys(cookies || {});
    if (!names.length) return;
    var same;
    try { same = new URL(url, location.href).origin === location.origin; } catch (_) { same = false; }
    if (!same) return;
    names.forEach(function (n) {
      try { document.cookie = encodeURIComponent(n) + "=" + encodeURIComponent(cookies[n]) + "; path=/"; } catch (_) {}
    });
  }

  function collectRequest() {
    var section = document.getElementById("dialog-op");
    // UI helper
    // UI helper
    var baseEl = section.querySelector('[data-role="base"]');
    var base = (baseEl ? fieldValue(baseEl) : "") || location.origin;
    var inputs = section.querySelectorAll("[data-pname]");
    var bodyEl = section.querySelector('[data-role="body"]');
    var url = base.replace(/\/+$/, "") + currentOp.path;
    var query = [];
    var headers = {};
    var cookies = {};
    Array.prototype.forEach.call(inputs, function (input) {
      // UI helper
      var row = input.closest("tr[data-pwrap]");
      var on = row ? row.querySelector("[data-penabled]") : null;
      if (on && !on.checked) return;
      // UI helper
      // UI helper
      // UI helper
      var keyEl = row ? row.querySelector(".pcell-key .pkey") : null;
      var name = input.getAttribute("data-pname") || (keyEl ? fieldValue(keyEl) : "");
      if (!name) return;
      var where = input.getAttribute("data-pwhere");
      var value = fieldValue(input);
      if (where === "query" && value !== "") query.push(encodeURIComponent(name) + "=" + encodeURIComponent(value));
      else if (where === "header" && value !== "") headers[name] = value;
      else if (where === "cookie" && value !== "") cookies[name] = value;
      else if (where === "path") url = url.split("{" + name + "}").join(encodeURIComponent(value));
    });
    /* UI section */
    var authBlocks = {};
    Array.prototype.forEach.call(section.querySelectorAll('tr[data-pwrap="auth"]'), function (row) {
      var who = row.getAttribute("data-auth");
      (authBlocks[who] = authBlocks[who] || []).push(row);
    });
    Object.keys(authBlocks).forEach(function (who) {
      var sch = allSchemes()[who] || {};
      var rows = authBlocks[who];
      var val = function (f) {
        for (var i = 0; i < rows.length; i++) {
          var el = rows[i].querySelector('[data-afield="' + f + '"]');
          if (el) return fieldValue(el);
        }
        return "";
      };
      if (sch.type === "apiKey") {
        // UI helper
        var head2 = val("name");
        var v = val("value");
        if (!head2 || !v) return;
        // UI helper
        if (sch.in === "cookie") cookies[head2] = v;
        else headers[head2] = v;
        return;
      }
      if ((sch.scheme || "").toLowerCase() === "basic") {
        var u = val("user");
        var pw = val("pass");
        if (!u && !pw) return;
        headers.Authorization = "Basic " + btoa(u + ":" + pw);
        return;
      }
      var v2 = val("value");
      if (v2) headers.Authorization = v2;
    });
    if (query.length) url += (url.indexOf("?") === -1 ? "?" : "&") + query.join("&");
    var body = bodyEl ? bodyEl.value : "";
    if (body && body.trim() === "") body = "";
    /* UI section */
    var multipart = null;
    var mpTable = section.querySelector('[data-role="multipart"]');
    if (mpTable) {
      var mpProps = {};
      try {
        var mpContent = currentOp.op.requestBody && currentOp.op.requestBody.content;
        var mpMime = mpContent && Object.keys(mpContent)[0];
        var mpSchema = mpMime && mpContent[mpMime].schema;
        mpProps = (resolve(mpSchema) || {}).properties || {};
      } catch (_) {}
      var fd = new FormData();
      Array.prototype.forEach.call(mpTable.querySelectorAll('tr[data-pwrap="multipart"]'), function (row) {
        var on = row.querySelector("[data-penabled]");
        if (on && !on.checked) return;
        var fi = row.querySelector("input[type=file][data-mfield]");
        if (fi) {
          if (fi.files && fi.files[0]) fd.append(fi.getAttribute("data-mfield"), fi.files[0]);
          return;
        }
        var cell = row.querySelector("[data-mfield]");
        if (!cell) return;
        var fname = cell.getAttribute("data-mfield");
        var fval = fieldValue(cell);
        if (!fname || fval === "") return;
        var fps = resolve(mpProps[fname] || {});
        if (fps.type === "array") {
          fval.split(",").forEach(function (tok) {
            var v = tok.trim();
            if (v !== "") fd.append(fname, v);
          });
        } else fd.append(fname, fval);
      });
      multipart = fd;
    }
    return { url: url, method: currentOp.method, headers: headers, cookies: cookies, body: body, multipart: multipart };
  }

  /* UI section */

  document.addEventListener("click", function (ev) {
    var cc = ev.target.closest ? ev.target.closest("#client-picker-portal [data-card-code]") : null;
    if (!cc) return;
    var mode2 = cc.getAttribute("data-card-code");
    var trigger = pickerFor;
    var picked = null;
    CLIENTS.forEach(function (c) { if (c.id === mode2) picked = c; });
    if (trigger) trigger.setAttribute("data-current", mode2);
    if (trigger && trigger.hasAttribute("data-dialog-picker")) {
      closePicker();
      return;
    }
    if (trigger && trigger.hasAttribute("data-intro-picker")) {
      var base = location.origin;
      var ireq = { method: "get", url: base + "/openapi.json", headers: {}, body: "" };
      if (picked) document.getElementById("intro-code-pre").textContent = picked.build(ireq.method, ireq.url, ireq.headers, ireq.body);
      var ilbl = trigger.querySelector("[data-picker-label]");
      if (ilbl && picked) ilbl.textContent = picked.group + ' · ' + picked.label;
      closePicker();
      return;
    }
    var card2 = trigger ? trigger.closest(".request-card") : null;
    if (!card2) { closePicker(); return; }
    var cpath = card2.getAttribute("data-card-path") || (trigger.getAttribute("data-path") || "");
    var cmethod = card2.getAttribute("data-card-method") || (trigger.getAttribute("data-method") || "get");
    var picked = null;
    CLIENTS.forEach(function (c) { if (c.id === mode2) picked = c; });
    if (!picked) picked = CLIENTS[0];
    var pane2 = card2.querySelector("[data-card-pane]");
    if (pane2) {
      pane2.setAttribute("data-card-pane", picked.id);
      var pre2 = pane2.querySelector("pre");
      if (pre2) pre2.textContent = buildSample(picked.id, cpath, cmethod);
    }
    trigger.setAttribute("data-current", picked.id);
    var lbl = card2.querySelector("[data-picker-label]");
    if (lbl) lbl.textContent = picked.group + ' · ' + picked.label;
    closePicker();
  });
  document.getElementById("content").addEventListener("change", function (ev) {
    var chk = ev.target.closest ? ev.target.closest("[data-schema-check]") : null;
    if (chk) {
      var card = chk.closest(".response-card");
      var show = chk.checked;
      Array.prototype.forEach.call(card.querySelectorAll("[data-example-pre]"), function (w) {
        w.closest(".code-wrap").hidden = show;
      });
      Array.prototype.forEach.call(card.querySelectorAll("[data-schema-pre-wrap]"), function (w) {
        w.hidden = !show;
      });
    }
  });
  document.getElementById("content").addEventListener("click", function (ev) {
    var all = ev.target.closest("[data-copy-all]");
    if (all) {
      var parts = ["# " + ((doc.info && doc.info.title) || "API") + " · Reference", ""];
      Object.keys(doc.paths || {}).forEach(function (p) {
        var item = doc.paths[p] || {};
        Object.keys(item).forEach(function (m) {
          if (m === "parameters" || m.charAt(0) === "x") return;
          parts.push(mdOperation(p, m, item[m] || {}));
        });
      });
      try { navigator.clipboard.writeText(parts.join("\n\n---\n\n")); } catch (_) {}
      all.classList.add("copied");
      var albl = all.querySelector("span:last-child");
      var aorig = albl ? albl.textContent : "";
      if (albl) albl.textContent = t("code.copied");
      setTimeout(function () { if (albl) albl.textContent = aorig; all.classList.remove("copied"); }, 1200);
      return;
    }
    var eplink = ev.target.closest ? ev.target.closest("a.endpoint") : null;
    if (eplink) {
      var ehref = eplink.getAttribute("href");
      if (ehref && ehref.indexOf("#op-") === 0) { opCollapsed[ehref.slice(1)] = false; paint(); }
    }
    var ot = ev.target.closest("[data-op-toggle]");
    if (ot) {
      var oid = ot.getAttribute("data-op-toggle");
      opCollapsed[oid] = !opCollapsed[oid];
      paint();
      return;
    }
    var md = ev.target.closest("[data-md-copy]");
    if (md) {
      var parts = md.getAttribute("data-md-copy").split("|");
      var mp = parts[0], mm = parts[1];
      var mop = null;
      Object.keys(doc.paths || {}).forEach(function (pp) {
        if (pp === mp && doc.paths[pp][mm]) mop = doc.paths[pp][mm];
      });
      if (mop) {
        try { navigator.clipboard.writeText(mdOperation(mp, mm, mop)); } catch (_) {}
        var lbl = md.querySelector("span");
        if (lbl) {
          var orig = lbl.textContent;
          lbl.textContent = "Copied";
          setTimeout(function () { lbl.textContent = orig; }, 1200);
        }
      }
      return;
    }
    var dl = ev.target.closest("#dl-json, #dl-yaml");
    if (dl) {
      var isJson = dl.id === "dl-json";
      var text = isJson ? JSON.stringify(doc, null, 2) : JSON.stringify(doc, null, 2);
      var blob = new Blob([text], { type: isJson ? "application/json" : "text/yaml" });
      var a = document.createElement("a");
      a.href = URL.createObjectURL(blob);
      a.download = isJson ? "openapi.json" : "openapi.yaml";
      a.click();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
      return;
    }

    var cbb = ev.target.closest("[data-copy-block]");
    if (cbb) {
      var wrap = cbb.closest(".code-wrap");
      var txt = wrap ? wrap.querySelector("pre") : null;
      try { navigator.clipboard.writeText(txt ? txt.textContent : ""); } catch (_) {}
      var orig2 = cbb.getAttribute("aria-label") || "Copy";
      cbb.setAttribute("aria-label", "Copied");
      cbb.classList.add("copied");
      setTimeout(function () { cbb.setAttribute("aria-label", orig2); cbb.classList.remove("copied"); }, 1200);
      return;
    }
    var pt = ev.target.closest("[data-picker-trigger]");
    if (pt) {
      var portal = document.getElementById("client-picker-portal");
      if (portal && !portal.hidden && pickerFor === pt) closePicker();
      else openPicker(pt);
      ev.stopPropagation();
      return;
    }
    var cpy = ev.target.closest("[data-card-copy]");
    if (cpy) {
      var card3 = cpy.closest(".request-card");
      var vis = card3.querySelector("[data-card-pane]:not([hidden])");
      try { navigator.clipboard.writeText(vis ? vis.textContent : ""); } catch (_) {}
      cpy.classList.add("copied");
      setTimeout(function () { cpy.classList.remove("copied"); }, 1200);
      return;
    }
    var rt = ev.target.closest("[data-resp-code]");
    if (rt) {
      var card = rt.closest(".response-card");
      var code = rt.getAttribute("data-resp-code");
      Array.prototype.forEach.call(card.querySelectorAll("[data-resp-code]"), function (b) {
        b.setAttribute("aria-selected", b.getAttribute("data-resp-code") === code ? "true" : "false");
      });
      Array.prototype.forEach.call(card.querySelectorAll("[data-resp-pane]"), function (pane) {
        pane.hidden = pane.getAttribute("data-resp-pane") !== code;
      });
      return;
    }
    var rh = ev.target.closest("[data-resp-toggle]");
    if (rh) {
      var body = rh.parentElement.querySelector(".resp-body");
      var open = body.hidden;
      body.hidden = !open;
      rh.setAttribute("aria-expanded", open ? "true" : "false");
      return;
    }
    var sh = ev.target.closest("[data-schema-toggle]");
    if (sh) {
      var kids = sh.parentElement.querySelector(".schema-children");
      if (kids) {
        var open2 = kids.hidden;
        kids.hidden = !open2;
        sh.setAttribute("aria-expanded", open2 ? "true" : "false");
      }
      return;
    }
    var btn = ev.target.closest("[data-group-toggle]");
    if (!btn) return;
    var g = btn.getAttribute("data-group-toggle");
    if (g === "__models_main") modelsCollapsed = !modelsCollapsed;
    else groupCollapsed[g] = !groupCollapsed[g];
    paint();
  });

  function applyStrings() {
    var input = document.getElementById("search");
    if (input) {
      input.setAttribute("aria-label", t("search.label"));
      input.setAttribute("placeholder", t("search.placeholder"));
    }
    var themeMenu = document.getElementById("theme-menu");
    if (themeMenu) themeMenu.querySelector(".menu-trigger").setAttribute("aria-label", t("theme.label"));
    var drawerBtn = document.getElementById("drawer-open");
    if (drawerBtn) {
      drawerBtn.textContent = t("drawer.open");
      drawerBtn.setAttribute("aria-label", t("drawer.open"));
    }
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n]"), function (el) {
      applyI18n(el, el.getAttribute("data-i18n"));
    });
    Array.prototype.forEach.call(document.querySelectorAll("[data-i18n-attr]"), function (el) {
      var raw = el.getAttribute("data-i18n-attr");
      raw.split(",").forEach(function (pair) {
        var parts = pair.split(":");
        var attr = parts[0].trim();
        var key = parts[1].trim();
        if (attr && key) el.setAttribute(attr, t(key));
      });
    });
  }

  function paramItem(p) {
    var s = resolve(p.schema);
    var type = s.type || "?";
    if (type === "array" && s.items) type = "array of " + (resolve(s.items).type || "?");
    var constraints = [];
    if (s.minimum !== undefined) constraints.push("min: " + s.minimum);
    if (s.maximum !== undefined) constraints.push("max: " + s.maximum);
    if (s.minLength !== undefined) constraints.push("minLength: " + s.minLength);
    if (s.maxLength !== undefined) constraints.push("maxLength: " + s.maxLength);
    if (s.pattern !== undefined) constraints.push("pattern: " + s.pattern);
    if (Array.isArray(s.enum)) constraints.push("enum: " + s.enum.join(" | "));
    var ex = s.example !== undefined ? s.example : s.default;
    return '<li class="schema-prop"><div class="schema-head-static"><span class="schema-name">' + esc(p.name) + '</span>' +
      '<code class="schema-type">' + esc(type) + "</code>" +
      (p.required ? '<span class="schema-req">required</span>' : "") +
      constraints.map(function (c) { return '<span class="schema-constraint">' + esc(c) + "</span>"; }).join("") +
      (ex !== undefined ? '<span class="schema-ex">Example: <code>' + esc(String(ex)) + "</code></span>" : "") + "</div>" +
      (p.description ? '<p class="schema-desc">' + esc(p.description) + "</p>" : "") + "</li>";
  }

  function paramsTable(params) {
    if (!params || !params.length) return "";
    var groups = {};
    var order = [];
    params.forEach(function (p) {
      var k = p.in || "query";
      if (!groups[k]) { groups[k] = []; order.push(k); }
      groups[k].push(p);
    });
    var titles = { query: "Query Parameters", header: "Headers", path: "Path Parameters", cookie: "Cookies" };
    return order.map(function (k) {
      return "<h4>" + esc(titles[k] || k) + '</h4><ul class="schema-tree param-group">' +
        groups[k].map(paramItem).join("") + "</ul>";
    }).join("");
  }

  function bodyHtml(body) {
    if (!body || !body.content) return "";
    var out = "";
    // UI helper
    // UI helper
    // UI helper
    Object.keys(body.content).forEach(function (mime) {
      var schema = body.content[mime].schema;
      var ref = refName(schema);
      out += '<div class="schema-body-head"><h3>' + esc(t("body.title")) + "</h3>" +
        (ref ? '<span class="schema-sep" aria-hidden="true">·</span><a class="schema-ref" href="#model-' + esc(ref) + '">' + esc(ref) + "</a>" : "") +
        '<span class="schema-body-meta">' +
        (body.required ? '<span class="schema-req">required</span>' : "") +
        '<span class="schema-mime">' + esc(mime) + "</span></span></div>";
      out += schemaTree(schema, 0);
    });
    return out;
  }

  function refName(schema) {
    if (!schema || typeof schema !== "object") return "";
    if (typeof schema.$ref === "string") {
      var m = /^#\/components\/schemas\/([^/]+)$/.exec(schema.$ref);
      if (m) return m[1];
    }
    if (schema.items && typeof schema.items.$ref === "string") {
      var m2 = /^#\/components\/schemas\/([^/]+)$/.exec(schema.items.$ref);
      if (m2) return "array of " + m2[1];
    }
    if (Array.isArray(schema.allOf)) {
      for (var i = 0; i < schema.allOf.length; i++) {
        var n = refName(schema.allOf[i]);
        if (n) return n;
      }
    }
    return "";
  }

  function childPreview(schema) {
    var s = resolve(schema);
    var props = s.properties || {};
    var names = Object.keys(props);
    if (!names.length && s.items) {
      var ri = resolve(s.items);
      names = Object.keys(ri.properties || {});
    }
    if (!names.length) return "";
    var shown = names.slice(0, 3).join(", ");
    if (names.length > 3) shown += ", +" + (names.length - 3);
    return "{ " + shown + " }";
  }

  var MAX_SCHEMA_DEPTH = 12;

  /* UI section */
  function schemaTree(schema, depth, seen) {
    var path = seen || [];
    if (depth > MAX_SCHEMA_DEPTH) return "";
    var s = resolve(schema);
    if (!s || typeof s !== "object") return "";
    var props = s.properties || {};
    var names = Object.keys(props);
    if (!names.length) {
      if (s.type === "array" && s.items) return schemaTree(s.items, depth, path);
      return "";
    }
    return '<ul class="schema-tree">' + names.map(function (k) {
      var raw = props[k];
      var ps = resolve(raw);
      var ref = refName(raw);
      var req = (s.required || []).indexOf(k) !== -1;
      // UI helper
      // UI helper
      var type = ref || ps.type || "?";
      if (!ref && Array.isArray(ps.enum)) {
        type = ps.enum.map(function (e) { return typeof e === "string" ? '"' + e + '"' : String(e); }).join(" or ");
      } else if (!ref && type === "array" && ps.items) {
        type = "array of " + (resolve(ps.items).type || refName(ps.items) || "?");
      }
      // Already inside this $ref: avoid infinite recursion.
      var cyclic = !!ref && path.indexOf(ref) !== -1;
      var hasKids = !cyclic && !!(ps.properties || (ps.items && resolve(ps.items).properties));
      var preview = hasKids ? childPreview(raw) : "";
      var nextPath = ref && !path.includes(ref) ? path.concat(ref) : path;
      // UI helper
      var limits = [];
      if (ps.minLength !== undefined) limits.push("min length: " + ps.minLength);
      if (ps.maxLength !== undefined) limits.push("max length: " + ps.maxLength);
      if (ps.minimum !== undefined) limits.push("min: " + ps.minimum);
      if (ps.maximum !== undefined) limits.push("max: " + ps.maximum);
      if (ps.pattern !== undefined) limits.push("pattern: " + ps.pattern);
      if (ps.minItems !== undefined) limits.push("min items: " + ps.minItems);
      if (ps.maxItems !== undefined) limits.push("max items: " + ps.maxItems);
      var ex = ps.example !== undefined ? ps.example : undefined;
      var exText = ex !== undefined ? (typeof ex === "object" ? JSON.stringify(ex) : String(ex)) : "";
      return '<li class="schema-prop">' +
        (hasKids ? '<button type="button" class="schema-head" data-schema-toggle aria-expanded="false">' : '<div class="schema-head-static">') +
        '<span class="schema-name">' + esc(k) + "</span>" +
        ((ref && ref.indexOf("array of ") !== 0) ? '<a class="schema-ref" href="#model-' + esc(ref) + '">' + esc(ref) + "</a>" : '<code class="schema-type">' + esc(type) + "</code>") +
        (ps.format ? '<span class="schema-format">' + esc(ps.format) + "</span>" : "") +
        limits.map(function (c) { return '<span class="schema-constraint">' + esc(c) + "</span>"; }).join("") +
        (Array.isArray(ps.enum) ? '<span class="schema-enum">enum</span>' : "") +
        (req ? '<span class="schema-req">required</span>' : "") +
        (cyclic ? '<span class="schema-cyclic">recursive</span>' : "") +
        (preview ? '<span class="schema-preview">' + esc(preview) + "</span>" : "") +
        (hasKids ? "</button>" : "</div>") +
        (ps.description ? '<p class="schema-desc">' + esc(ps.description) + "</p>" : "") +
        (ex !== undefined ? '<p class="schema-ex">Example: <code>' + esc(exText) + "</code></p>" : "") +
        (ps.default !== undefined ? '<p class="schema-default">Default: <code>' + esc(String(ps.default)) + "</code></p>" : "") +
        (hasKids ? '<div class="schema-children" hidden>' + schemaTree(raw, depth + 1, nextPath) + "</div>" : "") +
        "</li>";
    }).join("") + "</ul>";
  }

  function responsesHtml(responses) {
    var codes = Object.keys(responses || {});
    if (!codes.length) return "";
    return "<h3>" + esc(t("responses.title")) + "</h3>" + codes.map(function (code) {
      var r = responses[code] || {};
      var schema = r.content && Object.keys(r.content).map(function (m) { return r.content[m].schema; })[0];
      var mime = r.content ? Object.keys(r.content)[0] : "";
      return '<div class="resp" data-resp-item="' + esc(code) + '"><button type="button" class="resp-head" data-resp-toggle aria-expanded="false">' +
        "<code>" + esc(code) + "</code><span>" + esc(r.description || "") + "</span>" +
        (mime ? '<span class="resp-mime">' + esc(mime) + "</span>" : "") + "</button>" +
        '<div class="resp-body" hidden>' +
        (schema ? schemaTree(schema, 0) : "") + "</div></div>";
    }).join("");
  }

  function sampleRequest(path, method, op) {
    var query = [];
    var headers = {};
    (op.parameters || []).forEach(function (par) {
      var ps = resolve(par.schema);
      var v = ps.example !== undefined ? String(ps.example) : (ps.default !== undefined ? String(ps.default) : "");
      if (par.in === "query" && v !== "") query.push(encodeURIComponent(par.name) + "=" + encodeURIComponent(v));
      else if (par.in === "header") headers[par.name] = v;
    });
    var url = path + (query.length ? "?" + query.join("&") : "");
    var bodySchema = op.requestBody && op.requestBody.content && Object.values(op.requestBody.content)[0] && Object.values(op.requestBody.content)[0].schema;
    var body = bodySchema ? JSON.stringify(exampleOf(bodySchema, 0)) : "";
    return { method: method, url: url, headers: headers, body: body };
  }

  var pickerFor = null;

  function pickerOptions(selected) {
    var lastGroup = "";
    return CLIENTS.map(function (c) {
      var head = "";
      if (c.group !== lastGroup) { head = '<div class="picker-group">' + esc(c.group) + "</div>"; lastGroup = c.group; }
      return head + '<button type="button" role="option" class="menu-item" aria-selected="' + (c.id === selected) + '" data-card-code="' + c.id + '" data-search="' + esc(c.group + " " + c.label) + '"><span class="opt-dot">' + CHECK_SVG + "</span>" + esc(c.label) + "</button>";
    }).join("");
  }

  function pickerPortal() {
    var el = document.getElementById("client-picker-portal");
    if (!el) {
      el = document.createElement("div");
      el.id = "client-picker-portal";
      el.className = "picker-portal";
      el.innerHTML = '<div class="picker-panel" role="dialog" aria-label="Select client"><span class="picker-search"><svg viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,218.34l-50.07-50.06a88.11,88.11,0,1,0-11.31,11.31l50.06,50.07a8,8,0,0,0,11.32-11.32ZM40,112a72,72,0,1,1,72,72A72.08,72.08,0,0,1,40,112Z"></path></g></svg><input type="search" data-picker-search aria-label="Search clients"></span><div class="picker-list" role="listbox"></div></div>';
      document.body.appendChild(el);
    }
    return el;
  }

  function closePicker() {
    var el = document.getElementById("client-picker-portal");
    if (el) el.hidden = true;
    pickerFor = null;
    Array.prototype.forEach.call(document.querySelectorAll("[data-picker-trigger]"), function (t) { t.setAttribute("aria-expanded", "false"); });
  }

  function openPicker(trigger) {
    var portal = pickerPortal();
    pickerFor = trigger;
    portal.querySelector(".picker-list").innerHTML = pickerOptions(trigger.getAttribute("data-current") || "shell/curl");
    portal.querySelector("[data-picker-search]").value = "";
    portal.hidden = false;
    var card = trigger.closest(".request-card");
    var current = trigger.getAttribute("data-current") || "shell/curl";
    portal.querySelector(".picker-list").innerHTML = pickerOptions(current);
    portal.querySelector("[data-picker-search]").value = "";
    portal.hidden = false;
    trigger.setAttribute("aria-expanded", "true");
    var r = trigger.getBoundingClientRect();
    var panel = portal.querySelector(".picker-panel");
    var W = 288, H = Math.min(320, window.innerHeight - 16);
    var left = Math.max(8, Math.min(r.right - W, window.innerWidth - W - 8));
    var top = r.bottom + 4;
    if (top + H > window.innerHeight - 8) top = Math.max(8, r.top - H - 4);
    panel.style.width = W + "px";
    panel.style.maxHeight = H + "px";
    portal.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
    var input = portal.querySelector("[data-picker-search]");
    if (input) input.focus();
  }

  function findOp(path, method) {
    var item = (doc.paths || {})[path] || {};
    return item[method] || {};
  }
  function buildSample(clientId, path, method) {
    var op = findOp(path, method);
    var req = sampleRequest(path, method, op);
    var c = null;
    CLIENTS.forEach(function (x) { if (x.id === clientId) c = x; });
    if (!c) c = CLIENTS[0];
    return c.build(req.method, req.url, req.headers, req.body);
  }
  function requestCard(path, method, op) {
    var req = sampleRequest(path, method, op);
    var first = null;
    CLIENTS.forEach(function (c) { if (c.id === "shell/curl") first = c; });
    if (!first) first = CLIENTS[0];
    var pane = '<div class="code-wrap" data-card-pane="' + first.id + '"><button type="button" class="code-copy code-copy-float" data-copy-block aria-label="Copy"><svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg><svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg></button><pre>' + esc(first.build(req.method, req.url, req.headers, req.body)) + "</pre></div>";
    return '<div class="request-card" data-card-path="' + esc(path) + '" data-card-method="' + esc(method) + '"><div class="request-card-head"><span><span class="method">' + esc(method) + "</span> <code>" + esc(path) + '</code></span><span class="menu client-picker"><button type="button" class="menu-trigger" data-picker-trigger data-path="' + esc(path) + '" data-method="' + esc(method) + '" aria-haspopup="listbox" aria-expanded="false" data-current="shell/curl"><span data-picker-label>Shell · Curl</span><span class="nav-chev">' + CHEV + '</span></button></span></div>' +
      pane +
      '<div class="request-card-foot"><button type="button" class="code-copy" data-card-copy aria-label="Copy"><svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg><svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg></button>' +
      '<button type="button" class="try-btn" data-path="' + esc(path) + '" data-method="' + esc(method) + '" data-i18n="try.label">' + esc(t("try.label")) + "</button></div></div>";
  }

  function mdSchemaProps(schema, depth, seen) {
    var s = resolve(schema);
    if (!s || typeof s !== "object") return [];
    var props = s.properties || {};
    var names = Object.keys(props);
    if (!names.length && s.items) return mdSchemaProps(s.items, depth, seen);
    var out = [];
    names.forEach(function (k) {
      var raw = props[k];
      var ps = resolve(raw);
      var ref = (typeof refName === "function") ? refName(raw) : "";
      var type = ref || ps.type || "?";
      var req = (s.required || []).indexOf(k) !== -1;
      var line = "- **" + String.fromCharCode(96) + "" + k + "" + String.fromCharCode(96) + "" + (req ? " (required)" : "") + "**: " + String.fromCharCode(96) + "" + type + "" + String.fromCharCode(96) + "";
      if (ref && ref.indexOf("array of ") !== 0) line += ", schema: " + String.fromCharCode(96) + "" + ref + "" + String.fromCharCode(96) + "";
      out.push(line);
      if (ps.description) out.push("  " + ps.description);
      var sub = resolve(raw);
      var hasKids = !!(sub.properties || (sub.items && resolve(sub.items).properties));
      if (hasKids && seen.indexOf(ref || (k + depth)) === -1) {
        seen.push(ref || (k + depth));
        mdSchemaProps(raw, depth + 1, seen).forEach(function (l) { out.push("  " + l); });
      }
    });
    return out;
  }

  function mdOperation(mp, mm, mop) {
    var lines = ["# " + (mop.summary || (mm.toUpperCase() + " " + mp)), ""];
    lines.push("- **Method:** " + String.fromCharCode(96) + "" + mm.toUpperCase() + "" + String.fromCharCode(96) + "");
    lines.push("- **Path:** " + String.fromCharCode(96) + "" + mp + "" + String.fromCharCode(96) + "");
    if (mop.operationId) lines.push("- **Operation ID:** " + String.fromCharCode(96) + "" + mop.operationId + "" + String.fromCharCode(96) + "");
    lines.push("- **Tags:** " + ((mop.tags && mop.tags.length) ? mop.tags.join(", ") : ""));
    lines.push("");
    var servers = (doc.servers && doc.servers.length ? doc.servers : [{ url: "/" }]);
    lines.push("## Effective servers", "");
    servers.forEach(function (sv) { lines.push("- " + String.fromCharCode(96) + "" + (sv.url || "/") + "" + String.fromCharCode(96) + ""); });
    lines.push("");
    var seen = [];
    Object.keys(mop.responses || {}).forEach(function (code) {
      var r = mop.responses[code] || {};
      lines.push("## Responses", "");
      lines.push("### " + code + " " + (r.description || ""), "");
      var mimes = r.content ? Object.keys(r.content) : [];
      if (mimes.length) lines.push("**Content type:** " + String.fromCharCode(96) + "" + mimes[0] + "" + String.fromCharCode(96) + "", "");
      var schema = mimes.length ? r.content[mimes[0]].schema : null;
      if (schema) {
        var rs = resolve(schema);
        var rref = (typeof refName === "function") ? refName(schema) : "";
        lines.push("schema: " + String.fromCharCode(96) + "" + (rref || rs.type || "?") + "" + String.fromCharCode(96) + "", "");
        mdSchemaProps(schema, 0, seen).forEach(function (l) { lines.push(l); });
        lines.push("");
        lines.push("**Example:**", "", "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "json", JSON.stringify(exampleOf(schema, 0), null, 2), "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "", "");
      }
    });
    lines.push("## Schemas", "");
    Object.keys(schemas).forEach(function (name) {
      var sc = schemas[name];
      lines.push("### " + name, "", "**Type:** " + String.fromCharCode(96) + "" + (sc.type || "object") + "" + String.fromCharCode(96) + "", "");
      mdSchemaProps(sc, 0, seen).forEach(function (l) { lines.push(l); });
      lines.push("", "**Example:**", "", "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "json", JSON.stringify(exampleOf(sc, 0), null, 2), "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "" + String.fromCharCode(96) + "", "");
    });
    return lines.join("\n");
  }

  function responseCard(op) {
    var codes = Object.keys(op.responses || {});
    if (!codes.length) return "";
    var tabs = codes.map(function (c, i) {
      return '<button type="button" role="tab" aria-selected="' + (i === 0) + '" data-resp-code="' + esc(c) + '">' + esc(c) + "</button>";
    }).join("");
    var panes = codes.map(function (c, i) {
      var r = op.responses[c] || {};
      var schema = r.content && Object.keys(r.content).map(function (m) { return r.content[m].schema; })[0];
      return '<div data-resp-pane="' + esc(c) + '"' + (i === 0 ? "" : " hidden") + ">" +
        "<p>" + esc(r.description || "") + "</p>" +
        '<div class="code-wrap"><button type="button" class="code-copy code-copy-float" data-copy-block aria-label="Copy"><svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg><svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg></button><pre data-example-pre>' + esc(schema ? JSON.stringify(exampleOf(schema, 0), null, 2) : "{}") + "</pre></div>" +
        (schema ? '<div class="code-wrap" data-schema-pre-wrap hidden><button type="button" class="code-copy code-copy-float" data-copy-block aria-label="Copy"><svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg><svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg></button><pre data-schema-pre>' + esc(JSON.stringify(resolve(schema), null, 2)) + "</pre></div>" : "") + "</div>";
    }).join("");
    return '<div class="response-card"><div class="request-card-head"><span>Example Responses</span><label class="schema-check">Show Schema <input type="checkbox" data-schema-check></label></div>' +
      '<div class="tabs" role="tablist">' + tabs + "</div>" + panes + "</div>";
  }
  function operationHtml(path, method, op) {
    var id = slug(path, method);
    if (opCollapsed[id] === undefined) opCollapsed[id] = true;
    var ocollapsed = opCollapsed[id];
    var title = op.summary || (method.toUpperCase() + " " + path);
    // UI helper
    // UI helper
    // UI helper
    var dep = op.deprecated === true;
    var badge = dep ? '<span class="op-badge op-badge-deprecated">' + esc(t("op.deprecated")) + "</span>" : "";
    return '<section class="op" id="' + id + '" data-search="' + esc(method + " " + path + " " + (op.summary || "") + (dep ? " deprecated" : "")) + '">' +
      '<button type="button" class="op-toggle" aria-expanded="' + (!ocollapsed) + '" data-op-toggle="' + id + '"><h3' + (dep ? ' class="deprecated"' : "") + '>' + esc(title) + "</h3>" + badge + '<span class="method">' + esc(method) + '</span><code>' + esc(path) + '</code><span class="group-toggle-icon">' + (ocollapsed ? "›" : "⌄") + "</span></button>" +
      '<div class="op-body"' + (ocollapsed ? " hidden" : "") + '><div class="operation-layout">' +
      '<div class="operation-main">' +
      '<div class="operation-auth"><button type="button" class="md-copy" data-md-copy="' + esc(path) + "|" + esc(method) + '">⧉ <span>Copy as Markdown</span></button></div>' +
      (op.operationId ? '<p class="opid">' + esc(op.operationId) + "</p>" : "") +
      (op.description ? '<p class="desc">' + esc(op.description) + "</p>" : "") +
      paramsTable(op.parameters) + bodyHtml(op.requestBody) + responsesHtml(op.responses) + "</div>" +
      '<div class="operation-examples">' +
      requestCard(path, method, op) +
      responseCard(op) +
      "</div></div></div></section>";
  }

  function modelHtml(name, schema) {
    var collapsed = modelCollapsed[name] !== false;
    var type = schema.type || "object";
    var icon = type === "object" ? "{}" : type;
    return '<section class="model" id="model-' + esc(name) + '" data-search="' + esc(t("models.title") + " " + name) + '">' +
      '<button type="button" class="model-head" data-model-toggle="' + esc(name) + '" aria-expanded="' + (!collapsed) + '"><span class="schema-type-icon" title="' + esc(type) + '">' + esc(icon) + '</span><h2>' + esc(name) + '</h2><span class="group-toggle-icon">' + (collapsed ? "›" : "⌄") + "</span></button>" +
      '<div class="model-body"' + (collapsed ? " hidden" : "") + ">" +
      (schema.description ? "<p>" + esc(schema.description) + "</p>" : "") +
      schemaTree(schema, 0) +
      "</div></section>";
  }

  var groupCollapsed = {};
  var navCollapsed = {};
  var opCollapsed = {};
  order.forEach(function (tag) { groupCollapsed[tag] = true; navCollapsed[tag] = true; });
  var modelNames0 = Object.keys(schemas);
  var modelCollapsed = {};
  modelNames0.forEach(function (n, i) { modelCollapsed[n] = i !== 0; });
  var modelsCollapsed = true;
  var navModelsCollapsed = true;

  /* UI section */
  function paint() {
    document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    applyStrings();

    var navHtml = '<div class="brand"><span class="brand-logo">' + brandLogoHtml() + '</span><span class="brand-name">' + esc((doc.info && doc.info.title) || "API") + '</span></div><ul class="nav-list">';
    navHtml += '<li class="nav-item" data-group="__top"><a class="nav-link" href="#top" data-search="Introduction Inicio"><span class="nav-label">Introduction</span></a></li>';
    order.forEach(function (tag) {
      var collapsed = navCollapsed[tag];
      navHtml += '<li class="nav-item" data-group="' + esc(tag) + '">';
      navHtml += '<div class="nav-group-row"><a class="nav-link nav-group-link" href="#tag-' + esc(tag) + '"><span class="nav-label">' + esc(tag) + '</span></a>';
      navHtml += '<button type="button" class="nav-toggle" aria-expanded="' + (!collapsed) + '" data-nav-toggle="' + esc(tag) + '" aria-label="' + esc((collapsed ? "Open Group - " : "Close Group - ") + tag) + '"><span class="nav-chev' + (collapsed ? "" : " open") + '">' + CHEV + '<span class="sr-only">' + esc((collapsed ? "Open Group - " : "Close Group - ") + tag) + "</span></span></button></div>";
      navHtml += '<ul class="nav-sub"' + (collapsed ? " hidden" : "") + ">";
      groups[tag].forEach(function (e) {
        var label = e.op.summary || e.path;
        navHtml += '<li class="nav-item"><a class="nav-link" href="#' + slug(e.path, e.method) + '" data-tag="' + esc(tag) + '" data-search="' +
          esc(e.method + " " + e.path + " " + (e.op.summary || "")) + '" title="' + esc(e.method.toUpperCase() + " " + e.path) + '">' +
          '<span class="nav-indent"><span class="nav-indent-box"><span class="nav-indent-border"></span><span class="nav-indent-hover"></span></span></span><span class="nav-label">' + esc(label) + '</span><span class="method">' + esc(e.method) + "</span></a></li>";
      });
      navHtml += "</ul></li>";
    });
    var modelNames = Object.keys(schemas);
    if (modelNames.length) {
      navHtml += '<li class="nav-item" data-group="__models">';
      navHtml += '<div class="nav-group-row"><a class="nav-link nav-group-link" href="#models"><span class="nav-label">' + esc(t("models.title")) + "</span></a>";
      navHtml += '<button type="button" class="nav-toggle" aria-expanded="' + (!navModelsCollapsed) + '" data-nav-toggle="__models" aria-label="Models"><span class="nav-chev' + (navModelsCollapsed ? "" : " open") + '">' + CHEV + "</span></button></div>";
      navHtml += '<ul class="nav-sub"' + (navModelsCollapsed ? " hidden" : "") + ">";
      modelNames.forEach(function (name) {
        navHtml += '<li class="nav-item"><a class="nav-link" href="#model-' + esc(name) + '" data-tag="__models" data-search="' + esc(t("models.title") + " " + name) + '">' +
          '<span class="nav-indent"><span class="nav-indent-box"><span class="nav-indent-border"></span><span class="nav-indent-hover"></span></span></span><span class="nav-label"><code>' + esc(name) + "</code></span></a></li>";
      });
      navHtml += "</ul></li>";
    }
    navHtml += "</ul>";
    document.getElementById("side-nav-list").innerHTML = navHtml;

    var html = "";
    html += '<div class="group" data-group="__intro" id="top"><div class="intro-tools"><h1 class="intro-title">' + esc((doc.info && doc.info.title) || "API") + '</h1>' +
      '<span class="spacer"></span>' +
      '<button type="button" class="code-copy" data-copy-all aria-label="Copy API">' + COPY_SVG + CHECK_SVG + '<span data-i18n="copyall.label">' + esc(t("copyall.label")) + "</span></button>" +
      '<button type="button" class="menu-trigger" data-search-open aria-label="Search">' + SEARCH_SVG + '<kbd>⌃K</kbd></button>' +
      '<div class="menu" id="lang-menu"><button type="button" class="menu-trigger" data-i18n-attr="aria-label:lang.label" aria-label="Language" aria-haspopup="menu" aria-expanded="false"><span class="lang-code">' + esc(lang.toUpperCase()) + '</span></button><div class="menu-content" role="menu" hidden></div></div><div class="menu" id="theme-menu"><button type="button" class="menu-trigger" aria-label="Theme" aria-haspopup="menu" aria-expanded="false">' + ICONS.light + ICONS.dark + ICONS.system +
      '</button><div class="menu-content" role="menu" hidden></div></div>' +
      // UI helper
      // UI helper
      '<button type="button" class="menu-trigger drawer-btn" id="drawer-open" aria-label="' + esc(t("drawer.open")) + '" aria-controls="side-nav" aria-expanded="false">' + esc(t("drawer.open")) + "</button></div>";
    html += '<div class="intro-badges"><span class="badge">v' + esc((doc.info && doc.info.version) || "0.0.0") + '</span><span class="badge">OpenAPI ' + esc(doc.openapi || "") + "</span></div>";
    if (doc.info && doc.info.description) html += '<p class="intro-desc">' + esc(doc.info.description) + "</p>";
    html += '<div class="download-row"><button type="button" class="code-copy" id="dl-json">Download OpenAPI · json</button><button type="button" class="code-copy" id="dl-yaml">Download OpenAPI · yaml</button></div>';
    html += '<div class="client-card"><div class="client-card-head"><span>Client Libraries</span><span class="menu client-picker"><button type="button" class="menu-trigger" data-picker-trigger data-intro-picker aria-haspopup="listbox" aria-expanded="false"><span data-picker-label>Shell · Curl</span><span class="nav-chev">' + CHEV + '</span></button></span></div>' +
      '<div class="code-wrap" style="margin:0.4rem 0.75rem 0.75rem"><button type="button" class="code-copy code-copy-float" data-copy-block aria-label="Copy"><svg class="icon-copy" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M216,32H88a8,8,0,0,0-8,8V80H40a8,8,0,0,0-8,8V216a8,8,0,0,0,8,8H168a8,8,0,0,0,8-8V176h40a8,8,0,0,0,8-8V40A8,8,0,0,0,216,32ZM160,208H48V96H160Zm48-48H176V88a8,8,0,0,0-8-8H96V48H208Z"></path></g></svg><svg class="icon-check" viewBox="0 0 256 256" fill="currentColor" width="1em" height="1em" aria-hidden="true"><g><path d="M229.66,77.66l-128,128a8,8,0,0,1-11.32,0l-56-56a8,8,0,0,1,11.32-11.32L96,188.69,218.34,66.34a8,8,0,0,1,11.32,11.32Z"></path></g></svg></button><pre id="intro-code-pre"></pre></div></div></div>';
    order.forEach(function (tag) {
      var collapsed = groupCollapsed[tag];
      html += '<div class="group" data-group="' + esc(tag) + '" id="tag-' + esc(tag) + '">';
      html += '<button type="button" class="group-head" aria-expanded="' + (!collapsed) + '" data-group-toggle="' + esc(tag) + '"><h2 class="section-title" data-search="' + esc(tag) + '">' + esc(tag) + '</h2><span class="group-toggle-icon">' + (collapsed ? "›" : "⌄") + '</span></button>';
      html += '<div class="group-body"' + (collapsed ? ' hidden' : '') + '>';
      html += '<div class="endpoints-card"><div class="endpoints-card-head">' + esc(tag) + ' · Operations</div><ul class="endpoints" aria-label="' + esc(tag) + ' endpoints">';
      groups[tag].forEach(function (e) {
        html += '<li><a class="endpoint" href="#' + slug(e.path, e.method) + '"><span class="endpoint-method">' + esc(e.method) + '</span><span class="endpoint-path">' + esc(e.path) + '</span><span class="endpoint-summary">' + esc(e.op.summary || "") + "</span></a></li>";
      });
      html += "</ul></div>";
      groups[tag].forEach(function (e) { html += operationHtml(e.path, e.method, e.op); });
      html += '</div></div>';
    });
    if (modelNames.length) {
      html += '<div class="group" data-group="__models_main" id="models">';
      html += '<button type="button" class="group-head" aria-expanded="' + (!modelsCollapsed) + '" data-group-toggle="__models_main"><h2 class="section-title">' + esc(t("models.title")) + '</h2><span class="group-toggle-icon">' + (modelsCollapsed ? "›" : "⌄") + '</span></button>';
      html += '<div class="group-body"' + (modelsCollapsed ? ' hidden' : '') + '>';
      modelNames.forEach(function (name) { html += modelHtml(name, schemas[name]); });
      html += '</div></div>';
    }
    document.getElementById("content").innerHTML =
      html || '<p class="empty">' + esc(t("empty")) + "</p>";
    var introPre = document.getElementById("intro-code-pre");
    if (introPre && !introPre.textContent) {
      introPre.textContent = "curl " + String.fromCharCode(34) + location.origin + "/openapi.json" + String.fromCharCode(34);
    }

    runSearch(document.getElementById("search").value);
    markNavCurrent();
    setupIntroMenus();
    applyStrings();
  }

  function markNavCurrent() {
    var hash = location.hash ? location.hash.slice(1) : "";
    Array.prototype.forEach.call(document.querySelectorAll("#side-nav a"), function (a) {
      if (hash && a.getAttribute("href") === "#" + hash) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }

  function applyHash(scroll, expand) {
    var hash = location.hash ? location.hash.slice(1) : "";
    if (!hash) return;
    var el = document.getElementById(hash);
    if (!el) {
      var dec = null;
      try { dec = decodeURIComponent(hash); } catch (_) {}
      if (dec) el = document.getElementById(dec);
    }
    if (!el) return;
    var group = el.closest ? el.closest(".group") : null;
    var needPaint = false;
    if (group && expand !== false) {
      var g = group.getAttribute("data-group");
      if (g === "__models_main") { if (modelsCollapsed) { modelsCollapsed = false; needPaint = true; } if (navModelsCollapsed) { navModelsCollapsed = false; needPaint = true; } }
      else if (groupCollapsed[g] || navCollapsed[g]) { groupCollapsed[g] = false; navCollapsed[g] = false; needPaint = true; }
      var sec = el.closest ? el.closest("section") : null;
      if (sec && sec.classList.contains("model") && modelCollapsed[sec.id.replace("model-", "")]) {
        modelCollapsed[sec.id.replace("model-", "")] = false;
        needPaint = true;
      }
      var opsec = el.closest ? el.closest("section.op") : null;
      if (expand !== false && opsec && opCollapsed[opsec.id] !== false) { opCollapsed[opsec.id] = false; needPaint = true; }
    }
    if (needPaint) paint();
    var target = document.getElementById(hash) || el;
    markNavCurrent();
    if (scroll !== false && target && target.scrollIntoView) {
      try { target.scrollIntoView({ block: "start" }); } catch (_) {}
    }
  }

  window.addEventListener("hashchange", function () { applyHash(true, true); });

  function renderResults(q) {
    var results = document.getElementById("search-results");
    if (!results) return;
    var out = "";
    var shown = 0;
    var more = 0;
    Array.prototype.forEach.call(document.querySelectorAll("#side-nav-list a[data-search]"), function (a) {
      var hay = (a.getAttribute("data-search") || "").toLowerCase();
      if (hay.indexOf(q) === -1) return;
      if (shown >= 5) { more++; return; }
      shown++;
      var labelEl = a.querySelector(".nav-label");
      var methodEl = a.querySelector(".method");
      var label = labelEl ? labelEl.textContent.trim() : a.textContent.trim().slice(0, 60);
      var method = methodEl ? '<span class="method">' + esc(methodEl.textContent.trim()) + "</span>" : "";
      out += '<a role="option" href="' + a.getAttribute("href") + '"' + (a.getAttribute("title") ? ' title="' + esc(a.getAttribute("title")) + '"' : "") + '><span class="nav-label">' + esc(label) + "</span>" + method + "</a>";
    });
    if (more) out += '<p class="more-count">+' + more + "</p>";
    results.innerHTML = out || '<p class="muted">—</p>';
  }

  /* UI section */
  function runSearch(query) {
    renderResults((query || "").trim().toLowerCase());
  }
  document.getElementById("search").addEventListener("input", function (ev) { runSearch(ev.target.value); });

  function openSearch() {
    var dlg = document.getElementById("search-dialog");
    if (!dlg.open) dlg.showModal();
    runSearch(document.getElementById("search").value);
    document.getElementById("search").focus();
  }
  function closeSearch() {
    var dlg = document.getElementById("search-dialog");
    if (dlg.open) dlg.close();
  }
  document.getElementById("content").addEventListener("click", function (ev) {
    if (ev.target.closest("[data-search-open]")) { openSearch(); return; }
  });
  document.addEventListener("keydown", function (ev) {
    if ((ev.ctrlKey || ev.metaKey) && ev.key.toLowerCase() === "k") { ev.preventDefault(); openSearch(); }
  });
  document.getElementById("search-results").addEventListener("click", function (ev) {
    if (ev.target.closest("a")) closeSearch();
  });
  document.getElementById("search-dialog").addEventListener("click", function (ev) {
    if (ev.target === document.getElementById("search-dialog")) closeSearch();
  });

  /* UI section */
  function applyTheme(next) {
    theme = next;
    if (PERSIST_PREFS) { try { localStorage.setItem("theme", next); } catch (_) {} }
    var dark = next === "dark" ||
      (next === "system" && window.matchMedia("(prefers-color-scheme: dark)").matches);
    root.classList.add("disable-transitions");
    root.setAttribute("data-theme", next);
    root.classList.toggle("dark", dark);
    requestAnimationFrame(function () {
      requestAnimationFrame(function () { root.classList.remove("disable-transitions"); });
    });
    themeItems.forEach(function (item) {
      item.setAttribute("aria-checked", item.getAttribute("data-value") === next ? "true" : "false");
    });
  }

  /* UI section */
  var ICONS = {
    light: '<svg class="theme-icon theme-icon-light" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.5v2.2M12 19.3v2.2M2.5 12h2.2M19.3 12h2.2M5.2 5.2l1.6 1.6M17.2 17.2l1.6 1.6M18.8 5.2l-1.6 1.6M6.8 17.2l-1.6 1.6"/></svg>',
    dark: '<svg class="theme-icon theme-icon-dark" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><path d="M20 14.5A8.5 8.5 0 1 1 9.5 4a6.8 6.8 0 0 0 10.5 10.5z"/></svg>',
    system: '<svg class="theme-icon theme-icon-system" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" aria-hidden="true"><rect x="2.8" y="4.5" width="18.4" height="12.5" rx="2"/><path d="M8.5 20.5h7M12 17v3.5"/></svg>'
  };

  var themeItems = [];
  var syncThemeItems = function () {};

  function setupIntroMenus() {
  themeItems = THEMES.map(function (value) {
    var item = document.createElement("button");
    item.type = "button";
    item.className = "menu-item";
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", "false");
    item.setAttribute("data-value", value);
    item.innerHTML = ICONS[value] + '<span data-i18n="theme.' + value + '">' + esc(t("theme." + value)) + "</span>";
    item.addEventListener("click", function () {
      applyTheme(value);
      closeMenus();
    });
    return item;
  });

  syncThemeItems = wireMenu("theme-menu", themeItems, function () { return theme; });
  syncThemeItems();
  var langItems = LANGS.map(function (entry) {
    var item = document.createElement("button");
    item.type = "button";
    item.className = "menu-item";
    item.setAttribute("role", "menuitemradio");
    item.setAttribute("aria-checked", "false");
    item.setAttribute("data-value", entry.id);
    item.textContent = entry.label;
    item.addEventListener("click", function () {
      lang = entry.id;
      if (PERSIST_PREFS) { try { localStorage.setItem("orion_ref_lang", lang); } catch (_) {} }
      closeMenus();
      paint();
    });
    return item;
  });
  var syncLangItems = wireMenu("lang-menu", langItems, function () { return lang; });
  syncLangItems();
  }

  function closeMenus() {
    Array.prototype.forEach.call(document.querySelectorAll(".menu-content"), function (content) {
      content.hidden = true;
    });
    Array.prototype.forEach.call(document.querySelectorAll(".menu-trigger"), function (trigger) {
      // UI helper
      // UI helper
      // UI helper
      if (trigger.id === "drawer-open") return;
      trigger.setAttribute("aria-expanded", "false");
    });
  }

  function wireMenu(id, items, current) {
    var menu = document.getElementById(id);
    var trigger = menu.querySelector(".menu-trigger");
    var content = menu.querySelector(".menu-content");
    items.forEach(function (item) { content.appendChild(item); });
    trigger.addEventListener("click", function (event) {
      event.stopPropagation();
      var wasOpen = !content.hidden;
      closeMenus();
      if (!wasOpen) {
        content.hidden = false;
        trigger.setAttribute("aria-expanded", "true");
      }
    });
    return function sync() {
      items.forEach(function (item) {
        item.setAttribute("aria-checked", item.getAttribute("data-value") === current() ? "true" : "false");
      });
    };
  }

  document.addEventListener("click", closeMenus);
  document.addEventListener("keydown", function (event) {
    if (event.key === "Escape") { closeMenus(); closeDrawer(); closePicker(); }
  });
  document.addEventListener("click", function (event) {
    var portal = document.getElementById("client-picker-portal");
    if (portal && !portal.hidden && !event.target.closest("#client-picker-portal") && !event.target.closest("[data-picker-trigger]")) closePicker();
  }, true);
  window.addEventListener("scroll", function (ev) { if (ev.target && ev.target.closest && ev.target.closest("#client-picker-portal")) return; closePicker(); }, true);
  window.addEventListener("resize", function () { closePicker(); });


  try {
    window.matchMedia("(prefers-color-scheme: dark)").addEventListener("change", function () {
      if (theme === "system") applyTheme("system");
    });
  } catch (_) {}

  /* ---- drawer ---------------------------------------------------------- */
  var drawerOpen = false;
  function openDrawer() {
    document.getElementById("side-nav").classList.add("open");
    document.getElementById("drawer-backdrop").hidden = false;
    document.getElementById("drawer-backdrop").classList.add("open");
    document.getElementById("drawer-open").setAttribute("aria-expanded", "true");
    drawerOpen = true;
  }
  function closeDrawer() {
    document.getElementById("side-nav").classList.remove("open");
    document.getElementById("drawer-backdrop").hidden = true;
    document.getElementById("drawer-backdrop").classList.remove("open");
    document.getElementById("drawer-open").setAttribute("aria-expanded", "false");
    drawerOpen = false;
  }
  document.getElementById("drawer-backdrop").addEventListener("click", closeDrawer);
  document.getElementById("side-nav").addEventListener("click", function (ev) {
    // UI helper
    // UI helper
    var nt = ev.target.closest ? ev.target.closest("[data-nav-toggle]") : null;
    if (nt) {
      var tag = nt.getAttribute("data-nav-toggle");
      if (tag === "__models") navModelsCollapsed = !navModelsCollapsed;
      else if (navCollapsed.hasOwnProperty(tag)) navCollapsed[tag] = !navCollapsed[tag];
      paint();
      return;
    }
    if (ev.target.closest("a")) closeDrawer();
  });

  /* UI section */
  var dlg = document.getElementById("try-dialog");
  document.getElementById("dialog-close").addEventListener("click", closeDialog);
  document.getElementById("dialog-cancel").addEventListener("click", closeDialog);
  dlg.addEventListener("click", function (ev) {
    if (ev.target === dlg) closeDialog();
  });
  // UI helper
  // UI helper
  var authPanel = null;
  var authTriggerFor = null;
  // UI helper
  var authSelected = "";
  function closeAuth() {
    if (authPanel) { authPanel.remove(); authPanel = null; }
    if (authTriggerFor) authTriggerFor.setAttribute("aria-expanded", "false");
    authTriggerFor = null;
  }
  function renderAuth() {
    var op = currentOp && currentOp.op;
    if (!op) return;
    var slot = document.querySelector("#dialog-op [data-auth-slot]");
    if (slot) slot.innerHTML = authTrigger(op, authSelected);
    var box = document.querySelector("#dialog-op [data-auth-box]");
    if (box) box.innerHTML = authFieldsHtml(op, authSelected);
  }
  function openAuth(trigger) {
    closeAuth();
    if (!currentOp || !currentOp.op) return;
    authTriggerFor = trigger;
    trigger.setAttribute("aria-expanded", "true");
    var schemes = allSchemes();
    var req = authRequiredNames(currentOp.op);
    var rest = Object.keys(schemes).filter(function (n) { return req.indexOf(n) === -1; });
    function item(n) {
      var on = authSelected === n;
      // UI helper
        // UI helper
        return "<li class='auth-item" + (on ? " on" : "") + "' role='option' aria-selected='" + (on ? "true" : "false") + "'>" +
          "<button type='button' class='auth-item-main' data-auth-toggle='" + esc(n) + "' title='" + esc(authKind(schemes[n])) + "'>" +
          "<span class='auth-mark'>" + (on ? CHECK_SVG : "") + "</span>" +
          "<span class='auth-item-name'>" + esc(n) + "</span></button></li>";
    }
    function group(title, names) {
      return "<p class='auth-group'>" + esc(title) + "</p><ul class='auth-list' role='group'>" + names.map(item).join("") + "</ul>";
    }
    var groups = "";
    if (req.length) groups += group(t("auth.requiredGroup"), req);
    if (rest.length) groups += group(t("auth.availableGroup"), rest);
    var el = document.createElement("div");
    el.className = "info-pop auth-pop";
    el.setAttribute("role", "listbox");
    el.innerHTML = "<div class='auth-search'><span class='auth-search-icon'>" + SEARCH_SVG + "</span>" +
      "<input type='text' class='auth-search-input' data-auth-search placeholder='" + esc(t("auth.search")) + "' aria-label='" + esc(t("auth.search")) + "'></div>" +
      "<div class='auth-items' data-auth-items>" + groups + "</div>";
    popoverHost().appendChild(el);
    authPanel = el;
    var r = trigger.getBoundingClientRect();
    var W = Math.min(288, window.innerWidth - 16);
    var H = el.getBoundingClientRect().height;
    var left = Math.max(8, Math.min(r.left, window.innerWidth - W - 8));
    var top = r.bottom + 4;
    if (top + H > window.innerHeight - 8) top = Math.max(8, r.top - H - 4);
    el.style.width = W + "px";
    el.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
    var input = el.querySelector(".auth-search-input");
    if (input) input.focus();
  }

  document.addEventListener("input", function (ev) {
    var si = ev.target.closest ? ev.target.closest("[data-picker-search]") : null;
    if (!si) return;
    var q = si.value.trim().toLowerCase();
    var menu = si.closest("#client-picker-portal");
    var lastHead = null;
    Array.prototype.forEach.call(menu.querySelectorAll(".picker-group, [data-card-code]"), function (el) {
      if (el.classList.contains("picker-group")) { lastHead = el; el.style.display = "none"; return; }
      if (!el.hasAttribute || !el.hasAttribute("data-card-code")) return;
      var vis = !q || (el.getAttribute("data-search") || "").toLowerCase().indexOf(q) !== -1;
      el.style.display = vis ? "" : "none";
      if (vis && lastHead && lastHead.style.display === "none") lastHead.style.display = "";
    });
  });

  document.getElementById("url-copy").addEventListener("click", function () {
    var btn = document.getElementById("url-copy");
    copyText(collectRequest().url);
    flashCopied(btn, "code.copied");
  });

  /* UI section */
  function mdnLink(name) {
    if (!/^[A-Za-z0-9-]+$/.test(name)) return esc(name);
    return '<a class="pkey-link" target="_blank" rel="noopener noreferrer" href="https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/' + encodeURIComponent(name) + '">' + esc(name) + "</a>";
  }
  function kvTable(obj) {
    var keys = Object.keys(obj || {});
    if (!keys.length) return '<p class="muted">—</p>';
    var rows = keys.map(function (k) {
      return '<tr class="prow"><td class="pcell pcell-key"><div class="pinner"><span class="pname">' + mdnLink(k) + "</span></div></td>" +
        '<td class="pcell"><div class="pinner"><span class="pv-read" data-empty="' + (obj[k] === "" ? "1" : "") + '">' + esc(String(obj[k])) + "</span></div></td></tr>";
    }).join("");
    return '<table class="ptable ptable-kv"><tbody>' + rows + "</tbody></table>";
  }
  function parseHdrs(text) {
    var obj = {};
    String(text || "").split("\n").forEach(function (line) {
      var i = line.indexOf(":");
      if (i > 0) obj[line.slice(0, i).trim()] = line.slice(i + 1).trim();
    });
    return obj;
  }
  var bodyMode = "preview";
  function setBodyMode(mode) {
    bodyMode = mode;
    var pre = document.getElementById("resp-body");
    if (!pre) return;
    pre.textContent = mode === "raw" ? (pre.getAttribute("data-raw") || "") : (pre.getAttribute("data-pretty") || "");
    Array.prototype.forEach.call(document.querySelectorAll("[data-bodymode]"), function (b) {
      b.setAttribute("aria-selected", b.getAttribute("data-bodymode") === mode ? "true" : "false");
    });
  }
  function countGroup(gid, n) {
    var el = document.getElementById(gid + "-count");
    if (!el) return;
    el.textContent = itemCount(n);
    el.setAttribute("data-count", String(n));
    el.setAttribute("data-fixed", "1");
  }
  function fillResponse(status, ms, bytes, reqHdrs, resHdrText, prettyBody, rawBody, sentCookies) {
    document.getElementById("dialog-response-empty").hidden = true;
    document.getElementById("dialog-response-content").hidden = false;
    var code = parseInt(status, 10) || 0;
    var dot = document.getElementById("resp-dot");
    if (dot) dot.style.background = code >= 500 ? "var(--red)" : code >= 400 ? "var(--warn)" : code >= 200 ? "var(--ok)" : "var(--muted)";
    document.getElementById("resp-status").textContent = status;
    document.getElementById("resp-time").textContent = ms;
    document.getElementById("resp-size").textContent = bytes;
    var rh = parseHdrs(resHdrText);
    // UI helper
    // UI helper
    var ck = sentCookies || {};
    var ckNames = Object.keys(ck);
    var cookiesBox = document.getElementById("resp-cookies");
    var cookiesGroup = document.querySelector("#dialog-response-content [data-rfilter='cookies']");
    if (cookiesBox) cookiesBox.innerHTML = kvTable(ck);
    countGroup("resp-cookies", ckNames.length);
    document.getElementById("resp-req-headers").innerHTML = kvTable(reqHdrs);
    document.getElementById("resp-res-headers").innerHTML = kvTable(rh);
    countGroup("resp-req", Object.keys(reqHdrs || {}).length);
    countGroup("resp-res", Object.keys(rh).length);
    countGroup("resp-body", 1);
    Array.prototype.forEach.call(document.querySelectorAll("#dialog-response-content .dgroup"), function (g) {
      g.hidden = false;
    });
    // UI helper
    // UI helper
    if (cookiesGroup) cookiesGroup.hidden = ckNames.length === 0;
    // UI helper
    var pre = document.getElementById("resp-body");
    if (pre) {
      pre.setAttribute("data-raw", rawBody);
      pre.setAttribute("data-pretty", prettyBody);
      setBodyMode("preview");
    }
  }

  /* UI section */
  var infoPanel = null;
  var infoFor = null;
  function closeInfo() {
    if (infoPanel) { infoPanel.remove(); infoPanel = null; }
    infoFor = null;
  }
  /* UI section */
  function popoverHost() {
    return document.getElementById("try-dialog") || document.body;
  }
  function openInfo(trigger, data) {
    closeInfo();
    infoFor = trigger;
    var d = data || {};
    var rows = [];
    rows.push('<p class="pinfo-type">' + esc(d.type || "string") + "</p>");
    if (d.required) rows.push('<p class="pinfo-line">' + esc(t("params.required")) + "</p>");
    if (d.desc) rows.push('<p class="pinfo-desc">' + esc(d.desc) + "</p>");
    // UI helper
    var values = d.values || [];
    if (values.length) {
      rows.push('<p class="pinfo-line">' + esc(t("req.values")) + "</p>");
      rows.push('<div class="pinfo-values">' + values.map(function (v) {
        return '<button type="button" class="menu-item" data-pvalue="' + esc(v) + '">' + esc(v) + "</button>";
      }).join("") + "</div>");
    }
    if (d.readonly) rows.push('<p class="pinfo-desc">' + esc(t("req.readonly")) + "</p>");
    var el = document.createElement("div");
    el.className = "info-pop";
    el.setAttribute("role", "tooltip");
    el.innerHTML = rows.join("");
    popoverHost().appendChild(el);
    infoPanel = el;
    var r = trigger.getBoundingClientRect();
    var W = Math.min(320, window.innerWidth - 16);
    var H = el.getBoundingClientRect().height;
    var left = Math.max(8, Math.min(r.right - W, window.innerWidth - W - 8));
    var top = r.bottom + 4;
    if (top + H > window.innerHeight - 8) top = Math.max(8, r.top - H - 4);
    el.style.width = W + "px";
    el.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
  }

  /* UI section */
  var valuePanel = null;
  function closeValues() {
    if (valuePanel) { valuePanel.remove(); valuePanel = null; }
  }
  function openValues(trigger, values) {
    closeValues();
    var list = (values && values.length ? values : []).map(function (v) {
      return '<button type="button" class="menu-item" data-pvalue="' + esc(v) + '">' + esc(v) + "</button>";
    }).join("");
    var el = document.createElement("div");
    el.className = "info-pop value-pop";
    el.setAttribute("role", "menu");
    el.innerHTML = (list || '<p class="pinfo-desc">' + esc(t("req.noExamples")) + "</p>") +
      '<button type="button" class="env-add" data-pvalue="">' + esc(t("req.addValue")) + "</button>";
    popoverHost().appendChild(el);
    valuePanel = el;
    var r = trigger.getBoundingClientRect();
    var W = Math.min(320, window.innerWidth - 16);
    var H = el.getBoundingClientRect().height;
    var left = Math.max(8, Math.min(r.right - W, window.innerWidth - W - 8));
    var top = r.bottom + 4;
    if (top + H > window.innerHeight - 8) top = Math.max(8, r.top - H - 4);
    el.style.width = W + "px";
    el.style.transform = "translate(" + Math.round(left) + "px," + Math.round(top) + "px)";
  }
  function closeFloating() { closeInfo(); closeValues(); closeAuth(); }

  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") closeFloating();
  });

  /* UI section */
  document.addEventListener("click", function (ev) {
    var pv = ev.target.closest ? ev.target.closest("[data-pvalue]") : null;
    if (!pv) return;
    var tr = pv.closest("tr[data-pwrap]") || (infoFor ? infoFor.closest("tr[data-pwrap]") : null);
    var field = tr ? tr.querySelector(".pcell-value .pvalue") : null;
    if (field) {
      field.textContent = pv.getAttribute("data-pvalue");
      field.removeAttribute("data-empty");
    }
    closeInfo();
    closeValues();
  });

  /* UI section */
  document.addEventListener("click", function (ev) {
    var on = ev.target.closest ? ev.target.closest("[data-auth-toggle]") : null;
    if (!on) return;
    authSelected = on.getAttribute("data-auth-toggle");
    closeAuth();
    renderAuth();
  });

  document.addEventListener("input", function (ev) {
    var search = ev.target.closest ? ev.target.closest("[data-auth-search]") : null;
    if (!search || !authPanel) return;
    var box = authPanel.querySelector("[data-auth-items]");
    if (!box) return;
    var q = (search.value || "").trim().toLowerCase();
    Array.prototype.forEach.call(box.querySelectorAll(".auth-item"), function (li) {
      var n = (li.querySelector(".auth-item-name") || {}).textContent || "";
      li.style.display = !q || n.toLowerCase().indexOf(q) !== -1 ? "" : "none";
    });
  });

  document.getElementById("try-dialog").addEventListener("click", function (ev) {
    // UI helper
    var openBtn = ev.target.closest ? ev.target.closest("[data-auth-open]") : null;
    if (openBtn) {
      if (authPanel) closeAuth(); else openAuth(openBtn);
      return;
    }
    // UI helper
    var cell = ev.target.closest ? ev.target.closest(".pcell-value, .pcell-key") : null;
    if (cell && !ev.target.closest("button")) {
      var span = cell.querySelector(".pvalue");
      if (span) beginEdit(span);
      return;
    }
    var ib = ev.target.closest ? ev.target.closest("[data-pinfo]") : null;
    if (ib) {
      var raw = ib.getAttribute("data-pinfo") || "{}";
      var data = {};
      try { data = JSON.parse(raw); } catch (_) {}
      if (infoPanel) closeInfo(); else openInfo(ib, data);
      return;
    }
    var vb = ev.target.closest ? ev.target.closest("[data-pvalues]") : null;
    if (vb) {
      var vals = [];
      try { vals = JSON.parse(vb.getAttribute("data-pvalues") || "[]"); } catch (_) {}
      if (valuePanel) closeValues(); else openValues(vb, vals);
      return;
    }
    var pv = ev.target.closest ? ev.target.closest("[data-pvalue]") : null;
    if (pv) return;
    var add = ev.target.closest ? ev.target.closest("[data-padd]") : null;
    if (add) {
      addParamRow(add.getAttribute("data-padd"));
      return;
    }
    var head = ev.target.closest ? ev.target.closest("[data-dgroup],[data-rgroup]") : null;
    if (!head) return;
    var bodyEl = head.parentElement.querySelector(".dbody");
    if (!bodyEl) return;
    var open = bodyEl.hidden;
    bodyEl.hidden = !open;
    head.setAttribute("aria-expanded", open ? "true" : "false");
    var chev = head.querySelector(".dgroup-chev");
    if (chev) chev.classList.toggle("open", open);
    var meta = head.querySelector(".dgroup-meta");
    if (meta) {
      var saved = meta.getAttribute("data-count");
      if (saved === null) {
        saved = String(bodyEl.querySelectorAll("[data-pname],[data-role]").length);
        meta.setAttribute("data-count", saved);
      }
      meta.textContent = itemCount(Number(saved));
    }
    // UI helper
    // re-measure as soon as expanded.
    if (open) {
      var area2 = bodyEl.querySelector(".code-area");
      if (area2) syncGutter(area2);
    }
  });

  document.getElementById("dialog-response").addEventListener("click", function (ev) {
    var bm = ev.target.closest ? ev.target.closest("[data-bodymode]") : null;
    if (bm) { setBodyMode(bm.getAttribute("data-bodymode")); return; }
  });

  /* UI section */
  document.getElementById("try-dialog").addEventListener("change", function (ev) {
    var f = ev.target.closest ? ev.target.closest("input[type=file][data-mfield]") : null;
    if (!f) return;
    var lab = f.parentElement ? f.parentElement.querySelector('[data-mfilename="' + f.getAttribute("data-mfield") + '"]') : null;
    if (lab) lab.textContent = (f.files && f.files[0]) ? f.files[0].name : t("body.noFile");
  });
  document.getElementById("resp-copy").addEventListener("click", function () {
    var btn = document.getElementById("resp-copy");
    copyText(document.getElementById("resp-body").textContent);
    flashCopied(btn, "code.copied");
  });
  document.getElementById("resp-download").addEventListener("click", function () {
    var pre = document.getElementById("resp-body");
    var raw = pre.getAttribute("data-raw") || "";
    var pretty = pre.getAttribute("data-pretty") || "";
    var text = bodyMode === "raw" ? raw : pretty;
    var json = false;
    try { JSON.parse(text); json = true; } catch (_) {}
    var blob = new Blob([text], { type: json ? "application/json" : "text/plain;charset=utf-8" });
    var url = URL.createObjectURL(blob);
    var a = document.createElement("a");
    a.href = url;
    a.download = "response" + (json ? ".json" : ".txt");
    a.rel = "noopener";
    document.body.appendChild(a);
    a.click();
    a.remove();
    // UI helper
    flashCopied(document.getElementById("resp-download"));
    setTimeout(function () { URL.revokeObjectURL(url); }, 1000);
  });

  document.getElementById("dialog-send").addEventListener("click", function () {
    var req = collectRequest();
    var btn = document.getElementById("dialog-send");
    btn.textContent = t("try.sending");
    btn.disabled = true;
    var started = Date.now();
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, 15000);
    // UI helper
    // UI helper
    var mp = req.multipart;
    var body = mp || req.body || undefined;
    // UI helper
    // UI helper
    // avoid staying at 0 Items when nothing was filled manually.
    var headers = implicitHeaders(currentOp.op, !!body);
    // UI helper
    Object.keys(req.headers).forEach(function (k) { headers[k] = req.headers[k]; });
    // UI helper
    // UI helper
    // UI helper
    applyCookies(req.url, req.cookies || {});
    // UI helper
    // UI helper
    // UI helper
    var shown = Object.assign({}, headers);
    var ck = Object.keys(req.cookies || {});
    if (ck.length) shown.Cookie = ck.map(function (k) { return k + "=" + req.cookies[k]; }).join("; ");
    // UI helper
    // UI helper
    if (mp) shown["Content-Type"] = "multipart/form-data";
    // UI helper
    // UI helper
    var streamRaw = "";
    var streamStatus = "";
    var streamHdrs = "";
    fetch(req.url, { method: req.method.toUpperCase(), headers: headers, body: body, signal: ctrl.signal })
      .then(function (res) {
        streamStatus = res.status + " " + res.statusText;
        streamHdrs = "";
        res.headers.forEach(function (v, k) { streamHdrs += k + ": " + v + "\n"; });
        // UI helper
        // UI helper
        fillResponse(streamStatus, "", "0 B", shown, streamHdrs, "", "", req.cookies || {});
        if (!res.body || !res.body.getReader) {
          return res.text().then(function (text) {
            streamRaw = text;
            var pretty;
            try { pretty = JSON.stringify(JSON.parse(text), null, 2); } catch (_) { pretty = text; }
            clearTimeout(timer);
            fillResponse(streamStatus, (Date.now() - started) + " ms", text.length + " B", shown, streamHdrs, pretty, text, req.cookies || {});
          });
        }
        var reader = res.body.getReader();
        var decoder = new TextDecoder();
        function paintLive() {
          var el = document.getElementById("resp-body");
          if (el) {
            el.setAttribute("data-raw", streamRaw);
            el.textContent = streamRaw;
            var size = document.getElementById("resp-size");
            if (size) size.textContent = streamRaw.length + " B";
          }
          // UI helper
          // headers do not drag layout.
          var c = document.getElementById("dialog-response");
          if (c && c.scrollHeight - c.scrollTop - c.clientHeight < 40) c.scrollTop = c.scrollHeight;
        }
        function pump() {
          return reader.read().then(function (r) {
            if (r.done) {
              streamRaw += decoder.decode();
              var pretty;
              try { pretty = JSON.stringify(JSON.parse(streamRaw), null, 2); } catch (_) { pretty = streamRaw; }
              clearTimeout(timer);
              fillResponse(streamStatus, (Date.now() - started) + " ms", streamRaw.length + " B", shown, streamHdrs, pretty, streamRaw, req.cookies || {});
              return;
            }
            streamRaw += decoder.decode(r.value, { stream: true });
            paintLive();
            return pump();
          });
        }
        return pump();
      })
      .catch(function (err) {
        clearTimeout(timer);
        // UI helper
        // UI helper
        if (streamRaw) {
          var note = "\n— " + (err && err.name === "AbortError" ? t("try.timeout") : (err && err.message || String(err)));
          fillResponse(streamStatus || t("try.noResponse"), (Date.now() - started) + " ms", streamRaw.length + " B", shown, streamHdrs, streamRaw + note, streamRaw + note, req.cookies || {});
          return;
        }
        var msg = (err && err.message || String(err)) + "\n" + t("try.cors");
        fillResponse(t("try.noResponse"), err && err.name === "AbortError" ? t("try.timeout") : "", "0 B", shown, "", msg, msg, req.cookies || {});
      })
      .finally(function () {
        btn.textContent = t("try.send");
        btn.disabled = false;
      });
  });

  document.getElementById("content").addEventListener("click", function (ev) {
    // UI helper
    // UI helper
    var dw = ev.target.closest ? ev.target.closest("#drawer-open") : null;
    if (dw) {
      if (drawerOpen) closeDrawer(); else openDrawer();
      return;
    }
    var btn = ev.target.closest ? ev.target.closest(".try-btn") : null;
    if (!btn) return;
    var path = btn.getAttribute("data-path");
    var method = btn.getAttribute("data-method");
    var op = null;
    Object.keys(doc.paths || {}).forEach(function (p) {
      if (p === path && doc.paths[p][method]) op = doc.paths[p][method];
    });
    if (op) openDialog(path, method, op);
  });

  applyTheme(theme);
  paint();
  if (location.hash) applyHash(true, true);
  syncThemeItems();
})();
