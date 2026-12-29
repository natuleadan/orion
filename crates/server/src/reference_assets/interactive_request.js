  function collectRequest() {
    var section = document.getElementById("dialog-op");
    var baseEl = section.querySelector('[data-role="base"]');
    var base = (baseEl ? fieldValue(baseEl) : "") || location.origin;
    var inputs = section.querySelectorAll("[data-pname]");
    var bodyEl = section.querySelector('[data-role="body"]');
    var url = base.replace(/\/+$/, "") + currentOp.path;
    var query = [];
    var headers = {};
    var cookies = {};
    Array.prototype.forEach.call(inputs, function (input) {
      var row = input.closest("tr[data-pwrap]");
      var on = row ? row.querySelector("[data-penabled]") : null;
      if (on && !on.checked) return;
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
        var head2 = val("name");
        var v = val("value");
        if (!head2 || !v) return;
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
