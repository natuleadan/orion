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
    if (cookiesGroup) cookiesGroup.hidden = ckNames.length === 0;
    var pre = document.getElementById("resp-body");
    if (pre) {
      pre.setAttribute("data-raw", rawBody);
      pre.setAttribute("data-pretty", prettyBody);
      setBodyMode("preview");
    }
  }

  var infoPanel = null;
  var infoFor = null;
  function closeInfo() {
    if (infoPanel) { infoPanel.remove(); infoPanel = null; }
    infoFor = null;
  }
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
    var openBtn = ev.target.closest ? ev.target.closest("[data-auth-open]") : null;
    if (openBtn) {
      if (authPanel) closeAuth(); else openAuth(openBtn);
      return;
    }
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
    var mp = req.multipart;
    var body = mp || req.body || undefined;
    // avoid staying at 0 Items when nothing was filled manually.
    var headers = implicitHeaders(currentOp.op, !!body);
    Object.keys(req.headers).forEach(function (k) { headers[k] = req.headers[k]; });
    applyCookies(req.url, req.cookies || {});
    var shown = Object.assign({}, headers);
    var ck = Object.keys(req.cookies || {});
    if (ck.length) shown.Cookie = ck.map(function (k) { return k + "=" + req.cookies[k]; }).join("; ");
    if (mp) shown["Content-Type"] = "multipart/form-data";
    var streamRaw = "";
    var streamStatus = "";
    var streamHdrs = "";
    fetch(req.url, { method: req.method.toUpperCase(), headers: headers, body: body, signal: ctrl.signal })
      .then(function (res) {
        streamStatus = res.status + " " + res.statusText;
        streamHdrs = "";
        res.headers.forEach(function (v, k) { streamHdrs += k + ": " + v + "\n"; });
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
