/* Critical boot script: runs before first paint to prevent FOUC and set language/theme/RTL. */
(function () {
  "use strict";
  var THEMES = ["light", "dark", "system"];
  var LANG_IDS = ["en","es","fr","de","pt","it","nl","pl","tr","ru","uk","ar","hi","ja","ko","zh-CN","zh-TW","vi"];
  var root = document.documentElement;
  var theme = "system";
  var lang = "en";
  var PERSIST_PREFS = {{PERSIST_PREFS}};
  try {
    var t = PERSIST_PREFS ? localStorage.getItem("theme") : null;
    if (THEMES.indexOf(t) !== -1) theme = t;
    var l = PERSIST_PREFS ? localStorage.getItem("orion_ref_lang") : null;
    if (LANG_IDS.indexOf(l) !== -1) lang = l;
    else if (navigator.language) {
      var nav = navigator.language.trim();
      if (LANG_IDS.indexOf(nav) !== -1) lang = nav;
      else {
        var b = nav.split("-")[0].toLowerCase();
        if (b === "zh") lang = (nav.toLowerCase().indexOf("tw") !== -1 || nav.toLowerCase().indexOf("hk") !== -1) ? "zh-TW" : "zh-CN";
        else if (LANG_IDS.indexOf(b) !== -1) lang = b;
      }
    }
  } catch (_) {}
  var dark = theme === "dark" || (theme === "system" && window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches);
  root.setAttribute("data-theme", theme);
  root.classList.toggle("dark", dark);
  root.lang = lang;
  root.dir = lang === "ar" ? "rtl" : "ltr";
})();
