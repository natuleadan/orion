  var HTTP_VERBS = ["get", "put", "post", "delete", "patch", "options", "head", "trace"];
  var groups = {};
  var order = [];
  (doc.tags || []).forEach(function (tObj) {
    if (tObj && tObj.name && !groups[tObj.name]) {
      groups[tObj.name] = [];
      order.push(tObj.name);
    }
  });
  Object.keys(doc.paths || {}).forEach(function (path) {
    var item = doc.paths[path] || {};
    HTTP_VERBS.forEach(function (method) {
      var op = item[method];
      if (!op) return;
      var tag = (op.tags && op.tags[0]) || "General";
      if (!groups[tag]) {
        groups[tag] = [];
        order.push(tag);
      }
      groups[tag].push({ path: path, method: method, op: op });
    });
  });
  var groupCollapsed = {};
  var navCollapsed = {};
  var opCollapsed = {};
  order.forEach(function (tag) { groupCollapsed[tag] = true; navCollapsed[tag] = true; });
  var modelNames0 = Object.keys(schemas);
  var modelCollapsed = {};
  modelNames0.forEach(function (n, i) { modelCollapsed[n] = i !== 0; });
  var modelsCollapsed = true;
  var navModelsCollapsed = true;

  function paint() {
    document.documentElement.lang = lang; document.documentElement.dir = lang === "ar" ? "rtl" : "ltr";
    applyStrings();

    var navHtml = '<div class="brand"><span class="brand-logo">' + brandLogoHtml() + '</span><span class="brand-name">' + esc((doc.info && doc.info.title) || "API") + '</span></div><ul class="nav-list">';
    navHtml += '<li class="nav-item" data-group="__top"><a class="nav-link" href="#top" data-search="Introduction"><span class="nav-label">Introduction</span></a></li>';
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

  var dlg = document.getElementById("try-dialog");
  document.getElementById("dialog-close").addEventListener("click", closeDialog);
  document.getElementById("dialog-cancel").addEventListener("click", closeDialog);
  dlg.addEventListener("click", function (ev) {
    if (ev.target === dlg) closeDialog();
  });
  var authPanel = null;
  var authTriggerFor = null;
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
