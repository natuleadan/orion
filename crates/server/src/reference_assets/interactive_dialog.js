  var currentOp = null;

  function openDialog(path, method, op) {
    currentOp = { path: path, method: method, op: op };
    authSelected = authRequiredNames(op)[0] || "";
    var dlg = document.getElementById("try-dialog");
    document.getElementById("dialog-method").textContent = method;
    document.getElementById("dialog-path").textContent = path;
    document.getElementById("try-dialog-title").textContent = op.summary || (method.toUpperCase() + " " + path);
    document.getElementById("dialog-op").innerHTML = dialogForm(path, method, op);
    document.getElementById("dialog-response-empty").hidden = false;
    document.getElementById("dialog-response-content").hidden = true;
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
    bindCodeEditor(document.querySelector("#dialog-op .code-area"));
  }

  function closeDialog() {
    var dlg = document.getElementById("try-dialog");
    if (dlg.open) dlg.close();
    closeInfo();
    closeValues();
    closePicker();
  }

  function fieldValue(el) {
    if (!el) return "";
    if (el.tagName === "INPUT" || el.tagName === "TEXTAREA") return el.value.trim();
    return (el.textContent || "").trim();
  }

  function beginEdit(span) {
    if (!span || span.dataset.editing === "1") return;
    span.dataset.editing = "1";
    var input = document.createElement("input");
    input.className = span.classList.contains("pkey") ? "pinput pkey" : "pinput";
    input.value = span.textContent;
    input.setAttribute("aria-label", span.getAttribute("aria-label") || "Value");
    var af = span.getAttribute("data-afield");
    if (af) input.setAttribute("data-afield", af);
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
      back.setAttribute("data-afield", span.getAttribute("data-afield") || "");
      back.setAttribute("data-mfield", span.getAttribute("data-mfield") || "");
      if (span.classList.contains("pkey")) back.classList.add("pkey");
      if (!input.value.trim()) back.setAttribute("data-empty", "1");
      back.textContent = input.value;
      input.replaceWith(back);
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
    table.appendChild(row);
    countGroupIn(where, n);
    var key = row.querySelector(".pkey");
    if (key) {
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

  function groupHtml(id, title, body, open, tag, badge, aside) {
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

  function paramHead() {
    return '<tr class="prow phead">' +
      '<td class="pcell"><div class="pinner pinner-center"><span class="phead-check" aria-label="' + esc(t("req.enabled")) + '">' + CHECK_SVG + "</span></div></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(t("req.key")) + "</span></div></td>" +
      '<td class="pcell"><div class="pinner"><span class="pname">' + esc(t("req.value")) + "</span></div></td></tr>";
  }

  function paramTable(rows) {
    return '<table class="ptable"><tbody>' + paramHead() + rows.join("") + "</tbody></table>";
  }

  function bodyEditor(example) {
    var lines = String(example || "").split("\n").length;
    var gutter = "";
    for (var i = 1; i <= lines; i++) gutter += "<span>" + i + "</span>";
    return '<div class="code-edit">' +
      '<div class="code-gutter" aria-hidden="true">' + gutter + "</div>" +
      '<textarea class="code-area" data-role="body" spellcheck="false" wrap="off">' + esc(example) + "</textarea>" +
      "</div>";
  }

  function syncGutter(area) {
    var g = area.parentElement && area.parentElement.querySelector(".code-gutter");
    area.style.height = "auto";
    var h = area.scrollHeight;
    // avoid using 0 as the final height.
    if (h > 0) area.style.height = h + "px";
    if (!g) return;
    var n = area.value.split("\n").length;
    if (g.childElementCount !== n) {
      var build = "";
      for (var i = 1; i <= n; i++) build += "<span>" + i + "</span>";
      g.innerHTML = build;
    }
    g.style.transform = "translateX(" + -area.scrollLeft + "px)";
  }

  function bindCodeEditor(area) {
    if (!area) return;
    syncGutter(area);
    area.addEventListener("input", function () { syncGutter(area); });
    area.addEventListener("scroll", function () { syncGutter(area); });
  }


  function allSchemes() {
    return (doc.components && doc.components.securitySchemes) || {};
  }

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

  function authSchemes(op) {
    var list = authRequiredNames(op);
    Object.keys(allSchemes()).forEach(function (n) {
      if (list.indexOf(n) === -1) list.push(n);
    });
    return list;
  }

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

  function authKind(sch) {
    if (!sch) return "";
    var bits = [sch.type || ""];
    if (sch.scheme) bits.push(sch.scheme);
    if (sch.in) bits.push("in " + sch.in);
    return bits.filter(Boolean).join(" · ");
  }

  function authFields(sch) {
    if (sch && sch.type === "apiKey") {
      return [{ id: "name", label: "auth.name", key: true }, { id: "value", label: "auth.value" }];
    }
    if ((sch && sch.scheme || "").toLowerCase() === "basic") {
      return [{ id: "user", label: "auth.username" }, { id: "pass", label: "auth.password" }];
    }
    return [{ id: "value", label: "auth.value" }];
  }

  function authRow(name, field) {
    var sch = allSchemes()[name] || {};
    var init = field.key ? (authHeader(sch) || name) : "";
    var input = '<span class="pvalue' + (field.key ? " pkey" : "") + '" tabindex="0" role="textbox" aria-label="' +
      esc(t(field.label)) + '" data-afield="' + esc(field.id) + '">' + esc(init) + "</span>";
    return '<tr class="prow" data-pwrap="auth" data-auth="' + esc(name) + '">' +
      '<td class="pcell pcell-key"><div class="pinner"><span class="pname">' + esc(t(field.label)) + "</span></div></td>" +
      '<td class="pcell pcell-value"><div class="pinner">' + input + "</div></td></tr>";
  }

  function authTrigger(op, selected) {
    var label = selected ? selected : t("auth.pick");
    return '<button type="button" class="auth-trigger" data-auth-open aria-expanded="false" aria-haspopup="listbox">' +
      "<span>" + esc(label) + "</span>" + CHEV_SVG.replace('class="dgroup-chev"', 'class="auth-chev"') + "</button>";
  }

  function authFieldsHtml(op, selected) {
    var schemes = allSchemes();
    if (!Object.keys(schemes).length) return '<p class="auth-empty">' + esc(t("auth.none")) + "</p>";
    if (!selected || !schemes[selected]) return "";
    var rows = authFields(schemes[selected]).map(function (f) { return authRow(selected, f); }).join("");
    return '<table class="ptable ptable-kv auth-table"><tbody>' + rows + "</tbody></table>";
  }

  function authBox(op, selected) {
    return authTrigger(op, selected) + authFieldsHtml(op, selected);
  }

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
    var reqFirst = authRequiredNames(op)[0] || "";
    html += groupHtml("auth", t("auth.title"),
      '<div class="auth-box" data-auth-box>' + authFieldsHtml(op, reqFirst) + "</div>", true,
      null, authIsRequired(op) ? '<span class="auth-chip">' + esc(t("auth.required")) + "</span>" : "",
      '<span class="auth-slot" data-auth-slot>' + authTrigger(op, reqFirst) + "</span>");
    function addBtn(where) {
      return '<button type="button" class="env-add env-add-inline" data-padd="' + where + '">+ Key / Value</button>';
    }
    html += groupHtml("header", titles.header, paramTable(buckets.header), true, null, null, addBtn("header"));
    html += groupHtml("query", titles.query, paramTable(buckets.query), true, null, null, addBtn("query"));
    if (buckets.cookie.length) {
      html += groupHtml("cookie", titles.cookie, paramTable(buckets.cookie), false);
    }
    if (bodySchema) {
      html += groupHtml("body", t("body.title"),
        bodyMime.indexOf("multipart/") === 0 ? multipartForm(bodySchema) : bodyEditor(bodyExample), true);
    }
    return html;
  }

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
