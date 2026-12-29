
(function () {
  "use strict";
  var doc = JSON.parse(document.getElementById("openapi-doc").textContent);
  var STRINGS = JSON.parse(document.getElementById("native-strings").textContent);
  var schemas = (doc.components && doc.components.schemas) || {};
  var root = document.documentElement;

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
    { id: "ja", label: "\u65e5\u672c\u8a9e" },
    { id: "ko", label: "\ud55c\uad6d\uc5b4" },
    { id: "zh-CN", label: "\u7b80\u4f53\u4e2d\u6587" },
    { id: "zh-TW", label: "\u7e41\u9ad4\u4e2d\u6587" },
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
