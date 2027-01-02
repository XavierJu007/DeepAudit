"""Inline JavaScript controller for the offline interactive HTML report."""

from __future__ import annotations

REPORT_JS = """(function () {
  "use strict";
  var dataEl = document.getElementById("shadowlens-data");
  if (!dataEl) return;
  var payload;
  try {
    payload = JSON.parse(dataEl.textContent || "{}");
  } catch (_err) {
    return;
  }
  var findings = Array.isArray(payload.findings) ? payload.findings : [];
  var labels = payload.labels || {};
  var root = document.documentElement;
  var themeBtn = document.getElementById("btn-theme");
  var printBtn = document.getElementById("btn-print");
  var searchEl = document.getElementById("filter-search");
  var domainEl = document.getElementById("filter-domain");
  var sevEl = document.getElementById("filter-severity");
  var tierEl = document.getElementById("filter-tier");
  var owaspEl = document.getElementById("filter-owasp");
  var cweEl = document.getElementById("filter-cwe");
  var resetBtn = document.getElementById("btn-reset");
  var expandBtn = document.getElementById("btn-expand");
  var collapseBtn = document.getElementById("btn-collapse");
  var counterEl = document.getElementById("match-counter");
  var noMatchEl = document.getElementById("no-match-box");
  var container = document.getElementById("findings-container");

  function setTheme(theme, persist) {
    var next = theme === "dark" ? "dark" : "light";
    root.setAttribute("data-theme", next);
    if (themeBtn) {
      themeBtn.textContent = next === "dark" ? (labels.theme_light || "Light") : (labels.theme_dark || "Dark");
    }
    if (persist) {
      try { sessionStorage.setItem("shadowlens-report-theme", next); } catch (_e) {}
    }
  }
  var savedTheme = null;
  try { savedTheme = sessionStorage.getItem("shadowlens-report-theme"); } catch (_e) {}
  if (savedTheme === "dark" || savedTheme === "light") {
    setTheme(savedTheme, false);
  } else if (window.matchMedia && window.matchMedia("(prefers-color-scheme: dark)").matches) {
    setTheme("dark", false);
  } else {
    setTheme("light", false);
  }
  if (themeBtn) {
    themeBtn.addEventListener("click", function () {
      setTheme(root.getAttribute("data-theme") === "dark" ? "light" : "dark", true);
    });
  }
  if (printBtn) {
    printBtn.addEventListener("click", function () { window.print(); });
  }

  function fillSelect(select, defaultLabel, items, defaultVal) {
    while (select.firstChild) select.removeChild(select.firstChild);
    var defOpt = document.createElement("option");
    defOpt.value = defaultVal !== undefined ? defaultVal : "";
    defOpt.textContent = defaultLabel;
    select.appendChild(defOpt);
    items.forEach(function (entry) {
      var opt = document.createElement("option");
      opt.value = entry.value;
      opt.textContent = entry.label;
      select.appendChild(opt);
    });
  }

  var canonicalTiers = Array.isArray(payload.canonical_tiers) ? payload.canonical_tiers : [
    "tier_a_live_verified",
    "nornelle_verified",
    "browser_live_proof",
    "patch_verified",
    "unverified"
  ];
  var tierSeen = Object.create(null);
  var tierList = [];
  canonicalTiers.forEach(function (t) {
    if (t && !tierSeen[t]) {
      tierSeen[t] = true;
      tierList.push(t);
    }
  });
  var owaspMap = Object.create(null);
  var cweSet = Object.create(null);
  var findingByIdx = Object.create(null);
  var extraTiers = [];
  findings.forEach(function (f) {
    findingByIdx[String(f.index)] = f;
    if (f.verification_tier && !tierSeen[f.verification_tier]) {
      tierSeen[f.verification_tier] = true;
      extraTiers.push(f.verification_tier);
    }
    if (f.owasp_id) owaspMap[f.owasp_id] = f.owasp_name || f.owasp_id;
    if (f.cwe_id) cweSet[f.cwe_id] = true;
  });
  extraTiers.sort().forEach(function (t) { tierList.push(t); });

  fillSelect(
    tierEl,
    labels.all_tier || "All Tiers",
    tierList.map(function (t) { return { value: t, label: t }; }),
    "all"
  );
  fillSelect(
    owaspEl,
    labels.all_owasp || "All OWASP",
    Object.keys(owaspMap).sort().map(function (id) { return { value: id, label: id + " · " + owaspMap[id] }; }),
    ""
  );
  fillSelect(
    cweEl,
    labels.all_cwe || "All CWE",
    Object.keys(cweSet).sort().map(function (cwe) { return { value: cwe, label: cwe }; }),
    ""
  );

  var noMatchText = document.createElement("span");
  noMatchText.textContent = labels.no_match || "No findings match the active filters.";
  noMatchEl.appendChild(noMatchText);

  var cardByIdx = Object.create(null);
  var cards = container.querySelectorAll(".finding-card");
  for (var i = 0; i < cards.length; i++) {
    cardByIdx[cards[i].getAttribute("data-idx")] = cards[i];
  }

  function applyFilters() {
    var q = (searchEl.value || "").trim().toLowerCase();
    var dom = domainEl.value || "all";
    var sev = sevEl.value || "all";
    var tier = tierEl.value || "all";
    var owasp = owaspEl.value || "";
    var cwe = cweEl.value || "";
    var visible = 0;

    findings.forEach(function (f) {
      var ok = true;
      if (dom && dom !== "all" && f.issue_domain !== dom) ok = false;
      if (ok && sev && sev !== "all" && f.severity !== sev) ok = false;
      if (ok && tier && tier !== "all") {
        var srcs = Array.isArray(f.verification_sources) ? f.verification_sources : [];
        if (srcs.indexOf(tier) === -1 && f.verification_tier !== tier) ok = false;
      }
      if (ok && owasp && f.owasp_id !== owasp) ok = false;
      if (ok && cwe && f.cwe_id !== cwe) ok = false;
      if (ok && q && String(f.search_text || "").indexOf(q) === -1) ok = false;
      var card = cardByIdx[String(f.index)];
      if (card) card.hidden = !ok;
      if (ok) visible += 1;
    });

    var unit = labels.findings_unit ? " " + labels.findings_unit : "";
    counterEl.textContent = (labels.showing || "Showing") + " " + visible + " " + (labels.of || "/") + " " + findings.length + unit;
    noMatchEl.hidden = !(findings.length > 0 && visible === 0);
  }

  function setAllOpen(isOpen) {
    var allDetails = container.querySelectorAll(".finding-details");
    for (var j = 0; j < allDetails.length; j++) {
      allDetails[j].open = isOpen;
    }
  }

  function copyText(text, btn) {
    var orig = btn.textContent;
    function done() {
      btn.textContent = labels.copied || "Copied";
      setTimeout(function () { btn.textContent = orig; }, 1400);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () { fallbackCopy(text, done); });
    } else {
      fallbackCopy(text, done);
    }
  }
  function fallbackCopy(text, cb) {
    var ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_e) {}
    document.body.removeChild(ta);
    cb();
  }

  var copyBtns = document.querySelectorAll(".copy-btn");
  for (var k = 0; k < copyBtns.length; k++) {
    copyBtns[k].addEventListener("click", function () {
      var idx = this.getAttribute("data-idx");
      var kind = this.getAttribute("data-copy-kind");
      var f = findingByIdx[idx];
      if (!f) return;
      var key = kind === "location" ? "copy_location" : kind === "patch" ? "copy_patch" : kind === "curl" ? "copy_curl" : kind === "poc" ? "copy_poc" : "copy_burp";
      var val = String(f[key] || "");
      if (val) copyText(val, this);
    });
  }

  searchEl.addEventListener("input", applyFilters);
  domainEl.addEventListener("change", applyFilters);
  sevEl.addEventListener("change", applyFilters);
  tierEl.addEventListener("change", applyFilters);
  owaspEl.addEventListener("change", applyFilters);
  cweEl.addEventListener("change", applyFilters);
  resetBtn.addEventListener("click", function () {
    searchEl.value = "";
    domainEl.value = "all";
    sevEl.value = "all";
    tierEl.value = "all";
    owaspEl.value = "";
    cweEl.value = "";
    applyFilters();
  });
  expandBtn.addEventListener("click", function () { setAllOpen(true); });
  collapseBtn.addEventListener("click", function () { setAllOpen(false); });
  applyFilters();
})();"""
