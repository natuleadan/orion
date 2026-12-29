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
