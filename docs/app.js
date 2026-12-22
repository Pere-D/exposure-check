/* exposure-check Weboberfläche */
(function () {
  "use strict";

  var REPO = "https://github.com/Pere-D/exposure-check";
  var HEADER_ALLOW = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options",
    "referrer-policy", "permissions-policy", "server", "x-powered-by"];
  var MAX_DOMAINS = 15, MAX_IMPORT = 5 * 1024 * 1024, TRIAGE_KEY = "ec-triage-v1";
  var $ = function (s) { return document.querySelector(s); };
  var stage = null;
  var state = { rules: null, result: null, sums: null, portfolio: {}, order: [], base: {}, view: {}, saved: true,
    platform: /Win/i.test(navigator.platform || navigator.userAgent) ? "win" : "mac", deep: false };

  var form = $("#scan-form"), input = $("#domain"), btn = $("#scan-btn"), msg = $("#msg");
  var progress = $("#progress"), logEl = $("#log"), bar = $("#progress-bar");
  var step2 = $("#step2"), reportEl = $("#report"), actions = $("#actions"), portfolioEl = $("#portfolio");

  // ------------------------------------------------------------ Hilfen
  function say(text, kind) { msg.textContent = text || ""; msg.className = "msg" + (text ? " show " + (kind || "err") : ""); }
  function log(text, cls) {
    var line = document.createElement("div");
    if (cls) line.className = cls;
    line.textContent = text;
    logEl.appendChild(line);
    logEl.scrollTop = logEl.scrollHeight;
    var steps = ["DNS-Grunddaten", "CT-Logs", "DNS-Auflösung", "DNS- und E-Mail", "Shodan", "Hosting", "CVEs", "Ähnliche"];
    steps.forEach(function (s, i) { if (text.indexOf(s) >= 0 && text.indexOf("  ") !== 0) bar.style.width = Math.round(((i + 1) / (steps.length + 1)) * 100) + "%"; });
  }
  function store(key, value) {
    try {
      if (value === undefined) return JSON.parse(localStorage.getItem(key) || "{}") || {};
      localStorage.setItem(key, JSON.stringify(value));
    } catch (e) { /* Speicher nicht verfügbar */ }
    return {};
  }
  function loadRules() {
    if (state.rules) return Promise.resolve(state.rules);
    return fetch("rules.json", { cache: "no-cache" }).then(function (r) { return r.json(); }).then(function (j) { state.rules = j; return j; });
  }
  function loadSums() {
    if (state.sums) return Promise.resolve(state.sums);
    return fetch("collector/checksums.json", { cache: "no-cache" }).then(function (r) { return r.json(); })
      .then(function (j) { state.sums = j; return j; }, function () { return {}; });
  }
  var OLD_FILE = "Die Collector-Datei stammt aus einer älteren Version";
  function stripQuery(u) { return String(u || "").split(/[?#]/)[0].slice(0, 300); }
  function redactCookie(c) {
    var parts = String(c).split(";"), first = parts[0], i = first.indexOf("=");
    // Ohne "=" ist der ganze Text der Wert eines namenlosen Cookies
    if (!/^\s*(path|domain|expires|max-age|secure|httponly|samesite|priority|partitioned)\s*$/i.test(i >= 0 ? first.slice(0, i) : first)) parts[0] = (i >= 0 ? first.slice(0, i) : "") + "=<entfernt>";
    return parts.join(";").slice(0, 300);
  }
  // Collector-Daten enthalten nur, was bewertet wird: keine Cookie-Werte, keine übrigen Header, keine Query-Strings.
  function sanitizeWeb(web) {
    var out = {};
    Object.keys(web || {}).forEach(function (h) {
      var w = web[h];
      if (!ECCollect.HOST_RE.test(h) || !w || typeof w !== "object") return;
      var headers = {};
      HEADER_ALLOW.forEach(function (k) { if (w.headers && typeof w.headers[k] === "string") headers[k] = w.headers[k].slice(0, 2000); });
      var o = { host: h, https: !!w.https };
      if (w.https) {
        o.status = Number(w.status) || 0; o.final_url = stripQuery(w.final_url); o.same_site = !!w.same_site; o.headers = headers;
        o.cookies = (Array.isArray(w.cookies) ? w.cookies : []).slice(0, 40).map(redactCookie);
      }
      o.http = w.http && typeof w.http === "object" ? { status: Number(w.http.status) || 0, location: stripQuery(w.http.location), redirects_https: !!w.http.redirects_https } : null;
      if ("security_txt" in w) o.security_txt = !!w.security_txt;
      if (w.security_txt_expired) o.security_txt_expired = true;
      if (w.trace) o.trace = true;
      if (w.cors && typeof w.cors === "object") o.cors = { origin: str(w.cors.origin, 200), credentials: !!w.cors.credentials };
      if (w.page && typeof w.page === "object") {
        o.page = { generator: w.page.generator ? str(w.page.generator, 100) : null, mixed: strs(w.page.mixed, 5, 140),
                   no_sri: strs(w.page.no_sri, 10, 253).filter(function (x) { return ECCollect.HOST_RE.test(x); }),
                   libs: (Array.isArray(w.page.libs) ? w.page.libs : []).slice(0, 10).filter(function (l) { return l && /^[a-z-]{1,20}$/.test(l.name) && /^\d+(\.\d+){0,3}$/.test(String(l.version)); })
                     .map(function (l) { return { name: l.name, version: String(l.version) }; }) };
      }
      if (Array.isArray(w.robots)) o.robots = strs(w.robots, 8, 80);
      if (Array.isArray(w.exposed)) {
        o.exposed = w.exposed.slice(0, 40).filter(function (x) { return x && EXPOSED_KINDS.indexOf(x.kind) >= 0 && /^\/[\w.\/~-]{0,60}$/.test(String(x.path)); })
          .map(function (x) { return { kind: x.kind, path: String(x.path) }; });
      }
      out[h] = o;
    });
    return out;
  }
  var EXPOSED_KINDS = ["env", "repo", "backup", "debug", "listing", "admin"];
  function str(v, n) { return String(v === null || v === undefined ? "" : v).replace(/[\r\n]+/g, " ").slice(0, n || 200); }
  function strs(a, max, n) { return (Array.isArray(a) ? a : []).slice(0, max).map(function (x) { return str(x, n); }); }
  function sanitizeSmtp(smtp) {
    var out = {};
    Object.keys(smtp && typeof smtp === "object" ? smtp : {}).slice(0, 10).forEach(function (h) {
      var x = smtp[h];
      if (!ECCollect.HOST_RE.test(h) || !x || typeof x !== "object") return;
      var o = { starttls: !!x.starttls };
      if (/^(SSLv3|TLSv1(\.[0-3])?)$/.test(String(x.version || ""))) o.version = x.version;
      if (x.verified === true || x.verified === false) o.verified = x.verified;
      if (x.verify_error) o.verify_error = str(x.verify_error, 200);
      out[h] = o;
    });
    return out;
  }
  function sanitizeAxfr(axfr) {
    var out = {};
    Object.keys(axfr && typeof axfr === "object" ? axfr : {}).slice(0, 10).forEach(function (h) {
      if (ECCollect.HOST_RE.test(h) && axfr[h] && typeof axfr[h] === "object") out[h] = { allowed: !!axfr[h].allowed, records: Math.max(0, parseInt(axfr[h].records, 10) || 0) };
    });
    return out;
  }
  // Offene Ports aus der Tiefenprüfung. Übernommen werden nur Adressen, für die der Befehl erzeugt wurde (eigene Adressen).
  function sanitizeActive(active, allowed) {
    if (!active || typeof active !== "object" || !active.hosts || typeof active.hosts !== "object") return null;
    var hosts = {};
    Object.keys(active.hosts).forEach(function (ip) {
      if (allowed.indexOf(ip) < 0 || !Array.isArray(active.hosts[ip])) return;
      hosts[ip] = active.hosts[ip].slice(0, 100).filter(function (e) { var p = parseInt(e && e.port, 10); return p > 0 && p < 65536; }).map(function (e) {
        return { port: parseInt(e.port, 10), transport: "tcp", service: e.service ? str(e.service, 20) : null, product: e.product ? str(e.product, 60) : null, version: null, source: "connect" };
      });
    });
    return { scope: strs(active.scope, 32, 15).filter(function (ip) { return allowed.indexOf(ip) >= 0; }), top_ports: str(active.top_ports, 40), hosts: hosts };
  }
  // Eigene Adressen der Domain: ohne CDN, geteilte Server, Shared Hosting und Adressen von Drittanbietern
  function ownIps(r) {
    var provider = {}, own = [], hosting = ECEngine.hostingIps(r, state.rules);
    (r.hosts || []).forEach(function (h) { (h.ips || []).forEach(function (ip) { if (h.provider) provider[ip] = true; }); });
    Object.keys(r.ips || {}).sort().forEach(function (ip) {
      var rec = r.ips[ip] || {};
      if (!ECCollect.isPublicIp(ip) || rec.cdn || hosting[ip] || (rec.shared && !rec.manual) || (provider[ip] && !rec.manual)) return;
      own.push(ip);
    });
    return own.slice(0, 32);
  }
  function sanitizeTls(tls) {
    var out = {};
    function tri(v) { return v === true ? true : v === false ? false : null; }
    function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }
    Object.keys(tls && typeof tls === "object" ? tls : {}).forEach(function (h) {
      var t = tls[h];
      if (!ECCollect.HOST_RE.test(h) || !t || typeof t !== "object") return;
      var c = t.cert && typeof t.cert === "object" ? t.cert : {}, p = t.protocols && typeof t.protocols === "object" ? t.protocols : {};
      var o = { host: h, port: num(t.port) || 443, verified: tri(t.verified), cert: {}, protocols: {} };
      if (/^(SSLv3|TLSv1(\.[0-3])?)$/.test(String(t.version || ""))) o.version = t.version;
      if (t.verify_error) o.verify_error = str(t.verify_error, 200);
      if (["expired", "hostname", "untrusted"].indexOf(t.verify_kind) >= 0) o.verify_kind = t.verify_kind;
      ["subject", "issuer", "not_after", "key_type", "sig_hash"].forEach(function (k) { if (c[k]) o.cert[k] = str(c[k], 200); });
      ["days_left", "key_bits"].forEach(function (k) { if (num(c[k]) !== null) o.cert[k] = c[k]; });
      if (Array.isArray(c.sans)) o.cert.sans = strs(c.sans, 50, 253);
      ["TLSv1.0", "TLSv1.1", "TLSv1.3"].forEach(function (k) { o.protocols[k] = tri(p[k]); });
      out[h] = o;
    });
    return out;
  }

  // ------------------------------------------------------------ Verlauf und Triage (nur lokal im Browser)
  function applyTriage(result) {
    var t = store(TRIAGE_KEY)[result.meta.domain];
    result.triage = t && typeof t === "object" ? t : (result.triage || {});
  }
  // Speichert den Scan und liefert den letzten früheren Scan mit gleichem Umfang
  function record(result) {
    var hist = ECHistory.load(localStore()), d = result.meta.domain, e = ECHistory.entry(result, ECEngine);
    var prev = (hist[d] || []).filter(function (x) { return x.mode === e.mode && x.t < e.t; }).pop() || null;
    ECHistory.add(hist, d, e);
    state.saved = ECHistory.save(localStore(), hist, e);
    return prev;
  }
  function localStore() { try { return window.localStorage; } catch (e) { return null; } }
  function scans(result) {
    var all = ECHistory.load(localStore())[result.meta.domain] || [], same = all.filter(function (e) { return e.mode === result.meta.mode; });
    return { same: same, other: all.length - same.length };
  }
  function compareWith(base, result) {
    if (!base) return null;
    try { return ECHistory.compare(base, result, state.rules, ECEngine); } catch (e) { return null; }     // beschädigter Eintrag
  }

  // ------------------------------------------------------------ Anzeige
  function show(result, opts) {
    opts = opts || {};
    applyTriage(result);
    state.result = ECEngine.evaluate(result, state.rules);
    var d = result.meta.domain, tab = opts.tab;
    if (opts.record) { state.base[d] = record(state.result); if (state.base[d]) tab = tab || "overview"; }     // neuer Vergleich steht in der Übersicht
    else if ("base" in opts) state.base[d] = opts.base;      // sonst bleibt der gewählte Vergleich je Domain stehen
    if (opts.touch && scans(state.result).same.some(function (e) { return e.t === result.meta.started; })) record(state.result);      // Note im Verlauf nachführen
    var base = state.base[d] || null, diff = compareWith(base, state.result), list = scans(state.result);
    state.portfolio[result.meta.domain] = state.result;
    state.view = { diff: diff, history: { entries: list.same, other: list.other, saved: state.saved, current: result.meta.started, base: base && diff ? base.t : null } };
    ECRender.render(state.result, state.rules, reportEl, { diff: diff, tab: tab, onTriage: onTriage, onCompare: onCompare,
      trend: list.same.map(function (e) { return e.score; }), history: state.view.history });
    var overview = reportEl.querySelector("#tab-overview");   // nächster Schritt zuoberst in der Übersicht, direkt unter der Note
    if (overview) overview.insertBefore(step2, overview.firstChild); else reportEl.appendChild(step2);
    reportEl.classList.remove("hidden");
    actions.classList.remove("hidden");
    document.body.classList.add("has-report");                // Startseite schrumpft auf die Eingabezeile
    renderStep2();
    renderPortfolio();
  }
  function onTriage(id, status, note) {
    var all = store(TRIAGE_KEY), d = state.result.meta.domain, t = all[d] || {};
    var f = state.result.findings.filter(function (x) { return x.id === id; })[0];
    // Markierung gilt für die jetzt betroffenen Assets. Kommt später ein neues dazu, ist das Finding wieder offen.
    if (status && f) t[id] = { status: status, note: String(note || "").slice(0, 200), assets: f.assets.map(function (a) { return a.asset; }), t: new Date().toISOString().slice(0, 10) };
    else delete t[id];
    all[d] = t;
    store(TRIAGE_KEY, all);
    state.result.triage = t;
    show(state.result, { touch: true });
  }
  function onCompare(t) {
    var base = scans(state.result).same.filter(function (e) { return e.t === t; })[0];
    if (!base) return;
    show(state.result, { base: base, tab: "history" });
    var again = Array.prototype.filter.call(reportEl.querySelectorAll("[data-compare]"), function (b) { return b.getAttribute("data-compare") === t; })[0];
    if (again) again.focus({ preventScroll: true });
    var changes = reportEl.querySelector("#changes");
    if (changes) changes.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function parseExtra(text, domain) {
    var hosts = [], ips = [], bad = [];
    String(text || "").split(/[\s,;]+/).filter(Boolean).forEach(function (tok) {
      tok = tok.toLowerCase();
      var m = /^(\d+\.\d+\.\d+\.\d+)\/(\d+)$/.exec(tok);
      if (m && ECCollect.IPV4_RE.test(m[1]) && +m[2] >= 27 && +m[2] <= 32) {
        var p = m[1].split(".").map(Number), base = ((p[0] << 24) | (p[1] << 16) | (p[2] << 8) | p[3]) >>> 0, size = Math.pow(2, 32 - +m[2]);
        base = base - (base % size);
        for (var i = 0; i < size; i++) { var n = base + i; ips.push([n >>> 24, (n >>> 16) & 255, (n >>> 8) & 255, n & 255].join(".")); }
      } else if (ECCollect.IPV4_RE.test(tok)) ips.push(tok);
      else if (ECCollect.HOST_RE.test(tok) && domain && (tok === domain || tok.slice(-domain.length - 1) === "." + domain)) hosts.push(tok);
      else bad.push(tok);
    });
    ips = ips.filter(ECCollect.isPublicIp).slice(0, 64);
    return { hosts: hosts, ips: ips, bad: bad };
  }
  function options(domain, single) {
    var extra = single ? parseExtra($("#extra").value, domain) : { hosts: [], ips: [], bad: [] };
    if (extra.bad.length) log("Ignoriert (kein Host dieser Domain, keine öffentliche IPv4, Netz grösser als /27): " + extra.bad.slice(0, 5).join(", "), "err");
    return { ct: $("#opt-ct").checked, common: $("#opt-common").checked, cve: $("#opt-cve").checked,
             lookalikes: $("#opt-look").checked && single, extraHosts: extra.hosts, extraIps: extra.ips,
             onEvent: stage ? stage.on : null, gate: stage ? stage.gate : null, turbo: stage ? stage.turbo : null };
  }

  // Note und Kurzbilanz für das Finale der Bühne, auf einer Kopie berechnet (show() bewertet danach das Original)
  function preview(result, rules, single) {
    try {
      var copy = JSON.parse(JSON.stringify(result));
      applyTriage(copy);
      var ev = ECEngine.evaluate(copy, rules), s = ev.score, c = s.counts || {}, parts = [];
      if (c.critical) parts.push(c.critical + " kritisch");
      if (c.high) parts.push(c.high + " hoch");
      if (c.medium) parts.push(c.medium + " mittel");
      return { grade: s.grade, score: s.overall, domain: result.meta.domain, quick: !single, findings: (ev.findings || []).length,
               text: parts.length ? parts.join(" · ") : s.grade ? "keine kritischen, hohen oder mittleren Findings" : "zu wenige Daten für eine Note" };
    } catch (e) { return { quick: true }; }
  }

  async function run(raw) {
    var domains = [], invalid = [];
    String(raw || "").split(/[\s,;]+/).filter(Boolean).forEach(function (d) {
      try { d = ECCollect.normalizeDomain(d); if (domains.indexOf(d) < 0) domains.push(d); } catch (e) { invalid.push(d); }
    });
    say("");
    if (!domains.length) { say("Bitte eine gültige Domain eingeben, z. B. example.ch."); return; }
    if (invalid.length) say(invalid.length + " ungültige Eingaben wurden übersprungen.");
    if (domains.length > MAX_DOMAINS) { say("Maximal " + MAX_DOMAINS + " Domains pro Lauf. Die übrigen wurden weggelassen."); domains = domains.slice(0, MAX_DOMAINS); }
    input.value = domains.join(", ");
    try { history.replaceState(null, "", location.pathname + "#d=" + encodeURIComponent(domains.join(","))); } catch (e) { /* egal */ }   // Hash geht nicht an den Server
    btn.disabled = true;
    document.body.classList.remove("has-report");            // Bühne wieder zeigen
    logEl.textContent = ""; bar.style.width = "3%"; progress.classList.add("show");
    if (stage && progress.scrollIntoView) progress.scrollIntoView({ behavior: "smooth", block: "start" });     // Fortschritt und Büro ins Bild
    reportEl.classList.add("hidden"); step2.classList.add("hidden"); actions.classList.add("hidden");
    var single = domains.length === 1, t0 = Date.now(), last = null, failed = 0;
    try {
      var rules = await loadRules();
      for (var i = 0; i < domains.length; i++) {
        btn.textContent = single ? "Prüfe ..." : "Prüfe " + (i + 1) + "/" + domains.length;
        if (!single) log("=== " + domains[i] + " (" + (i + 1) + "/" + domains.length + ") ===", "okl");
        try {
          if (stage) stage.begin(domains[i], rules);
          var result = await ECCollect.collect(domains[i], rules, options(domains[i], single), log);
          if (stage) await stage.end(true, preview(result, rules, single));
          if (state.order.indexOf(domains[i]) < 0) state.order.push(domains[i]);
          show(result, { record: true });
          last = result;
        } catch (e) {
          failed++;
          if (stage) stage.end(false);
          log(domains[i] + ": " + (e && e.message ? e.message : "Fehler"), "err");
          if (single) say(e && e.message ? e.message : "Die Prüfung ist fehlgeschlagen.");
        }
      }
      log("Fertig in " + Math.round((Date.now() - t0) / 1000) + " s.", "okl");
      bar.style.width = "100%";
      if (last) {
        if (!failed) progress.classList.remove("show");      // Protokoll nur stehen lassen, wenn etwas schiefging
        window.scrollTo({ top: 0, behavior: "smooth" });      // Eingabe, Aktionen und Note passen jetzt auf einen Bildschirm
      }
    } catch (e) {
      log("Fehler: " + (e && e.message ? e.message : e), "err");
    } finally {
      btn.disabled = false; btn.textContent = "Prüfen";
      if (state.result) document.body.classList.add("has-report");
    }
  }

  // ------------------------------------------------------------ Portfolio
  function renderPortfolio() {
    var list = state.order.map(function (d) { return state.portfolio[d]; }).filter(Boolean);
    portfolioEl.classList.toggle("hidden", list.length < 2);
    if (list.length < 2) return;
    list.sort(function (a, b) { return a.score.overall - b.score.overall; });
    var body = $("#portfolio-body");
    body.textContent = "";
    list.forEach(function (r) {
      var s = r.score, tr = document.createElement("tr"), cat = s.categories;
      function cell(text, cls) { var td = document.createElement("td"); td.textContent = text; if (cls) td.className = cls; tr.appendChild(td); return td; }
      var link = document.createElement("button");
      link.type = "button"; link.className = "linklike mono"; link.innerHTML = ECRender.fav(r.meta.domain) + ECRender.esc(r.meta.domain);
      link.addEventListener("click", function () { show(r); reportEl.scrollIntoView({ behavior: "smooth", block: "start" }); });
      tr.appendChild(document.createElement("td")).appendChild(link);
      cell(s.grade || "?", "grade g-" + (s.grade || "na"));
      cell(s.grade ? String(s.overall) : "");
      ["netzwerk", "schwachstellen", "dns_mail", "tls", "web"].forEach(function (k) { cell(cat[k].score === null ? "-" : cat[k].grade + " " + cat[k].score, cat[k].score === null ? "muted" : ""); });
      cell(String(s.counts.critical || 0), s.counts.critical ? "bad" : "");
      cell(String(s.counts.high || 0), s.counts.high ? "bad" : "");
      cell(s.preliminary ? "vorläufig" : "vollständig", s.preliminary ? "muted" : "ok");
      if (state.result && state.result.meta.domain === r.meta.domain) tr.className = "current";
      body.appendChild(tr);
    });
  }
  function portfolioCsv() {
    var c = ECRender.csvCell, head = ["Domain", "Note", "Score", "Netzwerk", "Schwachstellen", "DNS & E-Mail", "TLS", "Web", "Kritisch", "Hoch", "Mittel", "Tief", "Vorläufig", "Stand"];
    var lines = [head.map(c).join(";")];
    state.order.forEach(function (d) {
      var r = state.portfolio[d]; if (!r) return;
      var s = r.score, k = s.categories;
      lines.push([d, s.grade || "", s.grade ? s.overall : "", k.netzwerk.score, k.schwachstellen.score, k.dns_mail.score, k.tls.score, k.web.score,
        s.counts.critical, s.counts.high, s.counts.medium, s.counts.low, s.preliminary ? "ja" : "nein", r.meta.finished || r.meta.started].map(c).join(";"));
    });
    return "\ufeff" + lines.join("\r\n") + "\r\n";
  }

  // ------------------------------------------------------------ Schritt 2: lokaler Collector
  function commands() {
    var r = state.result, d = r.meta.domain, sums = state.sums || {};
    if (!ECCollect.HOST_RE.test(d)) return { mac: "", win: "" };
    var hosts = (r.hosts || []).map(function (h) { return String(h.name); }).filter(function (n) {
      return ECCollect.HOST_RE.test(n) && (n === d || n.slice(-d.length - 1) === "." + d);
    }).slice(0, 60);
    if (!hosts.length) hosts = [d, "www." + d];
    var list = hosts.join(","), base = new URL("collector/", location.href).href, mail = r.mail || {};
    var mx = (mail.mx || []).filter(function (n) { return ECCollect.HOST_RE.test(n); }).slice(0, 5).join(",");
    var ns = (mail.ns || []).filter(function (n) { return ECCollect.HOST_RE.test(n); }).slice(0, 6).join(",");
    var scan = ownIps(r).join(","), deep = state.deep;
    var pyArgs = (mx ? " --mx " + mx : "") + (deep ? " --deep" + (ns ? " --ns " + ns : "") + (scan ? " --scan-ips " + scan : "") : "");
    var psArgs = (mx ? " -Mx '" + mx + "'" : "") + (deep ? " -Deep" + (ns ? " -Ns '" + ns + "'" : "") + (scan ? " -ScanIps '" + scan + "'" : "") : "");
    var py = /^[0-9a-f]{64}$/.test(sums["collect.py"] || "") ? sums["collect.py"] : null;
    var ps = /^[0-9a-f]{64}$/.test(sums["collect.ps1"] || "") ? sums["collect.ps1"] : null;
    // Ohne gültige Prüfsumme wird kein Befehl angezeigt. Start und Prüfung stehen in einer Anweisung.
    var missing = "Die Prüfsummen konnten nicht geladen werden. Bitte die Seite neu laden.";
    if (!/^https:\/\/[a-z0-9.-]+\/[A-Za-z0-9._\/-]*$/.test(base) && location.hostname !== "127.0.0.1") return { mac: missing, win: missing };
    return {
      mac: !py ? missing : "mkdir -p ~/exposure-check-run && cd ~/exposure-check-run && \\\ncurl -fsSLO '" + base + "collect.py' && \\\n" +
        "echo \"" + py + "  collect.py\" | shasum -a 256 -c - && \\\n" +
        "python3 -I collect.py --domain " + d + " --hosts " + list + pyArgs,
      win: !ps ? missing : "$d = Join-Path $HOME 'exposure-check-run'; New-Item -ItemType Directory -Force $d | Out-Null; cd $d; " +
        "Invoke-WebRequest -UseBasicParsing -Uri '" + base + "collect.ps1' -OutFile collect.ps1; " +
        "if ((Get-FileHash .\\collect.ps1 -Algorithm SHA256).Hash -eq '" + ps.toUpperCase() + "') { " +
        "powershell -NoProfile -ExecutionPolicy Bypass -File .\\collect.ps1 -Domain " + d + " -Hosts '" + list + "'" + psArgs + " } else { Write-Error 'Pruefsumme stimmt nicht, Skript wird nicht gestartet' }"
    };
  }
  function renderStep2() {
    var r = state.result, hasLocal = Object.keys(r.tls || {}).length + Object.keys(r.web || {}).length > 0;
    step2.classList.remove("hidden");
    $("#step2-done").classList.toggle("hidden", !hasLocal);
    var cmds = commands();
    $("#cmd-text").textContent = cmds[state.platform];
    document.querySelectorAll(".tab").forEach(function (t) { t.classList.toggle("active", t.getAttribute("data-os") === state.platform); });
    $("#src-link").href = REPO + "/blob/main/docs/collector/" + (state.platform === "win" ? "collect.ps1" : "collect.py");
    $("#src-link").textContent = state.platform === "win" ? "collect.ps1" : "collect.py";
    $("#host-count").textContent = Math.min((r.hosts || []).length || 2, 60);
    $("#ip-count").textContent = ownIps(r).length;
    $("#opt-deep").checked = state.deep;
    step2.classList.toggle("deep", state.deep);
    $("#win-note").classList.toggle("hidden", state.platform !== "win");
    $("#mac-note").classList.toggle("hidden", state.platform !== "mac");
  }
  document.querySelectorAll(".tab").forEach(function (t) {
    t.addEventListener("click", function () { state.platform = t.getAttribute("data-os"); renderStep2(); });
  });
  $("#opt-deep").addEventListener("change", function () { state.deep = this.checked; if (state.result) renderStep2(); });
  function copyText(txt, b, label) {
    (navigator.clipboard ? navigator.clipboard.writeText(txt) : Promise.reject()).then(function () {
      b.textContent = "Kopiert"; setTimeout(function () { b.textContent = label; }, 1500);
    }, function () { say("Kopieren nicht möglich. Bitte den Text von Hand markieren."); });
  }
  $("#copy-btn").addEventListener("click", function () { copyText($("#cmd-text").textContent, this, "Kopieren"); });

  // ------------------------------------------------------------ Import
  function validReport(d) {
    return d && typeof d === "object" && d.meta && typeof d.meta === "object" && d.meta.tool === "exposure-check" &&
      typeof d.meta.domain === "string" && ECCollect.HOST_RE.test(d.meta.domain) &&
      (!d.hosts || Array.isArray(d.hosts)) && (!d.ips || (typeof d.ips === "object" && !Array.isArray(d.ips)));
  }
  function cleanReport(d) {
    var H = ECCollect.HOST_RE, I = ECCollect.IPV4_RE, ips = {};
    Object.keys(d.ips && typeof d.ips === "object" ? d.ips : {}).forEach(function (ip) { if (I.test(ip) && d.ips[ip] && typeof d.ips[ip] === "object") ips[ip] = d.ips[ip]; });
    d.ips = ips;
    d.hosts = (Array.isArray(d.hosts) ? d.hosts : []).filter(function (h) { return h && typeof h.name === "string" && H.test(h.name) && Array.isArray(h.ips); })
      .map(function (h) { h.ips = h.ips.filter(function (ip) { return I.test(ip); }); h.cname = (Array.isArray(h.cname) ? h.cname : []).filter(function (c) { return H.test(c); }); h.provider = h.provider ? str(h.provider, 60) : null; return h; });
    d.dangling = (Array.isArray(d.dangling) ? d.dangling : []).filter(function (x) { return x && H.test(String(x.name)) && H.test(String(x.cname)); })
      .map(function (x) { return { name: x.name, cname: x.cname, provider: x.provider ? str(x.provider, 60) : null, takeover: !!x.takeover }; });
    if (d.lookalikes && Array.isArray(d.lookalikes.found)) {
      d.lookalikes = { checked: Number(d.lookalikes.checked) || 0, found: d.lookalikes.found.filter(function (x) { return x && H.test(String(x.domain)); })
        .map(function (x) { return { domain: x.domain, ips: (Array.isArray(x.ips) ? x.ips : []).filter(function (ip) { return I.test(ip); }), mx: !!x.mx, same_ns: !!x.same_ns }; }) };
    } else d.lookalikes = null;
    d.vendors = (Array.isArray(d.vendors) ? d.vendors : []).slice(0, 100).map(function (v) {
      return { name: str(v && v.name, 80), category: str(v && v.category, 40), evidence: (Array.isArray(v && v.evidence) ? v.evidence : []).slice(0, 4).map(function (e) { return str(e, 200); }) };
    });
    if (d.active && typeof d.active === "object" && d.active.hosts) {
      var act = {};
      Object.keys(d.active.hosts).forEach(function (ip) { if (I.test(ip) && Array.isArray(d.active.hosts[ip])) act[ip] = d.active.hosts[ip]; });
      d.active.hosts = act;
    } else d.active = null;
    d.related = (Array.isArray(d.related) ? d.related : []).filter(function (x) { return x && H.test(String(x.domain)); }).slice(0, 25)
      .map(function (x) { return { domain: x.domain, certs: Number(x.certs) || 0 }; });
    d.triage = {};                       // Markierungen aus fremden Dateien werden nicht übernommen
    d.meta.checks = d.meta.checks && typeof d.meta.checks === "object" ? d.meta.checks : {};
    d.meta.sources = d.meta.sources && typeof d.meta.sources === "object" ? d.meta.sources : {};
    d.meta.notes = Array.isArray(d.meta.notes) ? d.meta.notes.map(String) : [];
    d.tls = sanitizeTls(d.tls); d.web = sanitizeWeb(d.web); d.smtp = sanitizeSmtp(d.smtp); d.axfr = sanitizeAxfr(d.axfr);
    if (d.mail && typeof d.mail === "object") {
      d.mail.mx_ptr = (Array.isArray(d.mail.mx_ptr) ? d.mail.mx_ptr : []).filter(function (m) { return m && H.test(String(m.host)) && I.test(String(m.ip)); })
        .slice(0, 5).map(function (m) { return { host: m.host, ip: m.ip, ptr: m.ptr === true ? true : m.ptr === false ? false : null }; });
      var nsIps = {};
      Object.keys(d.mail.ns_ips && typeof d.mail.ns_ips === "object" ? d.mail.ns_ips : {}).slice(0, 8).forEach(function (n) {
        if (H.test(n) && Array.isArray(d.mail.ns_ips[n])) nsIps[n] = d.mail.ns_ips[n].filter(function (ip) { return I.test(ip); }).slice(0, 4);
      });
      d.mail.ns_ips = nsIps;
    }
    delete d.findings; delete d.score;
    return d;
  }
  function importJson(text, name, mode) {
    var data;
    say("");
    try { data = JSON.parse(text); } catch (e) { say("Keine gültige JSON-Datei."); return; }
    loadRules().then(function () {
      try {
        if (mode === "compare") {
          if (!state.result) { say("Zuerst eine Domain prüfen, dann den früheren Report wählen."); return; }
          if (!validReport(data) || data.meta.domain !== state.result.meta.domain) { say("Der Report gehört nicht zur angezeigten Domain."); return; }
          var old = ECEngine.evaluate(cleanReport(data), state.rules);
          show(state.result, { base: ECHistory.entry(old, ECEngine), tab: "overview" });
          reportEl.scrollIntoView({ behavior: "smooth", block: "start" });
        } else if (data && data.collector === "exposure-check") {
          if (!state.result) { say("Bitte zuerst oben die Domain prüfen, dann die Datei hineinziehen."); return; }
          if (data.domain !== state.result.meta.domain) { say("Die Datei gehört zu einer anderen Domain als der angezeigten."); return; }
          var r = state.result;
          r.tls = sanitizeTls(data.tls); r.web = sanitizeWeb(data.web);
          r.smtp = sanitizeSmtp(data.smtp);
          if (data.axfr) r.axfr = sanitizeAxfr(data.axfr);
          var act = sanitizeActive(data.active, ownIps(r));
          if (act) { r.active = act; r.meta.checks.active = true; }
          r.meta.checks.tls = true; r.meta.checks.web = true;
          r.meta.mode = data.deep ? "browser_deep" : "browser_local";
          if (data.deep) r.meta.sources["Tiefenprüfung"] = "ok (" + (act ? Object.keys(act.hosts).length + " von " + act.scope.length + " Adressen mit offenen Ports" : "ohne Portprüfung") + ")";
          if (r.mail && r.mail.mta_sts && typeof data.mta_sts_mode === "string") r.mail.mta_sts.mode = data.mta_sts_mode.slice(0, 20);
          r.meta.sources["Lokaler Collector"] = "ok (" + Object.keys(r.tls).length + " TLS, " + Object.keys(r.web).length + " HTTP, " + Object.keys(r.smtp).length + " Mailserver, " +
            String(data.platform || "").slice(0, 60) + ", " + String(data.generated || "").slice(0, 30) + ")";
          // Ältere Collector-Dateien enthalten nicht alle Prüfungen. Ohne Hinweis sähe das Fehlende wie bestanden aus.
          r.meta.notes = r.meta.notes.filter(function (n) { return n.indexOf(OLD_FILE) !== 0; });
          if (!/^(1\.([2-9]|\d{2,})|[2-9]|\d{2,})(\.|$)/.test(String(data.version || ""))) {
            r.meta.notes.push(OLD_FILE + " (Version " + (str(data.version, 12) || "unbekannt") + "). Es fehlen Prüfungen für Mailserver, CORS und eingebundene Skripte. Den Befehl neu kopieren und noch einmal ausführen.");
            say(r.meta.notes[r.meta.notes.length - 1]);
          }
          if (data.trust_store === false) r.meta.notes.push("Lokaler Collector ohne Wurzelzertifikate, Zertifikatsvertrauen nicht bewertet.");
          if (!Object.keys(r.tls).length && !Object.keys(r.web).length) say("Der Collector hat keinen Host erreicht. TLS und Web bleiben ungeprüft.");
          show(r, { record: true });
          reportEl.scrollIntoView({ behavior: "smooth", block: "start" });
        } else if (validReport(data)) {
          input.value = data.meta.domain;
          if (state.order.indexOf(data.meta.domain) < 0) state.order.push(data.meta.domain);
          show(cleanReport(data), { base: null });
          reportEl.scrollIntoView({ behavior: "smooth", block: "start" });
        } else say("Unbekanntes Format. Erwartet wird die Datei des Collectors oder ein exposure-check-Report.");
      } catch (e) { say("Die Datei konnte nicht verarbeitet werden."); }
    });
  }
  function readFile(file, mode) {
    if (file.size > MAX_IMPORT) { say("Die Datei ist grösser als 5 MB und wird nicht geladen."); return; }
    var fr = new FileReader();
    fr.onload = function () { importJson(String(fr.result), file.name, mode); };
    fr.readAsText(file);
  }
  document.querySelectorAll(".drop").forEach(function (drop) {
    var fileInput = drop.querySelector("input[type=file]");
    ["dragenter", "dragover"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.add("over"); }); });
    ["dragleave", "drop"].forEach(function (ev) { drop.addEventListener(ev, function (e) { e.preventDefault(); drop.classList.remove("over"); }); });
    drop.addEventListener("drop", function (e) { if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]); });
    fileInput.addEventListener("change", function () { if (fileInput.files[0]) readFile(fileInput.files[0]); fileInput.value = ""; });
  });
  $("#compare-file").addEventListener("change", function () { if (this.files[0]) readFile(this.files[0], "compare"); this.value = ""; });

  // ------------------------------------------------------------ Export
  function download(name, content, type) {
    var a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([content], { type: type })); a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
  }
  function stem(prefix) {
    var d = new Date(), p = function (n) { return String(n).padStart(2, "0"); };
    return (prefix || "exposure-" + state.result.meta.domain) + "-" + d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "-" + p(d.getHours()) + p(d.getMinutes());
  }
  function embed(obj) { return JSON.stringify(obj).replace(/</g, "\\u003c"); }
  $("#export-json").addEventListener("click", function () { download(stem() + ".json", JSON.stringify(state.result, null, 1), "application/json"); });
  $("#export-csv").addEventListener("click", function () { download(stem() + ".csv", ECRender.toCsv(state.result, state.rules), "text/csv"); });
  $("#export-md").addEventListener("click", function () { download(stem() + "-lieferant.md", ECRender.toMarkdown(state.result, state.rules), "text/markdown"); });
  $("#export-q").addEventListener("click", function () { download(stem() + "-fragebogen.md", ECRender.toQuestionnaire(state.result, state.rules), "text/markdown"); });
  $("#export-html").addEventListener("click", function () {
    Promise.all(["style.css", "render.js", "pdf.css", "pdf.js"].map(function (f) { return fetch(f).then(function (r) { return r.text(); }); })).then(function (parts) {
      var html = "<!doctype html>\n<html lang=\"de\"><head><meta charset=\"utf-8\">\n" +
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'\">\n" +
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>Exposure-Report " + ECRender.esc(state.result.meta.domain) + "</title>\n<style>" + parts[0] + parts[2] + "</style></head>\n" +
        "<body class=\"standalone\"><main class=\"wrap\"><div id=\"report\"></div></main>\n" +
        "<script type=\"application/json\" id=\"ec-rules\">" + embed(state.rules) + "</script>\n" +
        "<script type=\"application/json\" id=\"ec-data\">" + embed(state.result) + "</script>\n" +
        "<script>" + parts[1] + "</script>\n<script>" + parts[3] + "</script>\n<script>ECPdf.boot();</script>\n</body></html>\n";
      download(stem() + ".html", html, "text/html");
    }, function () { say("Der Export ist fehlgeschlagen."); });
  });
  // PDF zum Weitergeben: eigenes Druckdokument (pdf.js), auch wenn jemand direkt Ctrl+P drückt
  ECPdf.attach(function () { return state.result && state.rules ? { result: state.result, rules: state.rules, history: state.view.history, diff: state.view.diff } : null; });
  var pdfDialog = $("#pdf-dialog"), pdfDomain = null;
  $("#export-print").addEventListener("click", function () {
    if (pdfDomain !== state.result.meta.domain) { pdfDomain = state.result.meta.domain; $("#pdf-for").value = ""; }      // Empfänger nie auf die nächste Firma übernehmen
    if (pdfDialog.showModal) pdfDialog.showModal(); else ECPdf.print();
  });
  $("#pdf-cancel").addEventListener("click", function () { pdfDialog.close(); });
  $("#pdf-go").addEventListener("click", function () {
    pdfDialog.close();
    ECPdf.print({ forWhom: $("#pdf-for").value.trim(), by: $("#pdf-by").value.trim(), short: $("input[name=pdf-size]:checked").value === "short", internal: $("#pdf-internal").checked });
  });
  $("#portfolio-csv").addEventListener("click", function () { download(stem("exposure-portfolio") + ".csv", portfolioCsv(), "text/csv"); });
  $("#clear-history").addEventListener("click", function () {
    var b = this;
    if (b.getAttribute("data-armed") !== "1") {       // zweiter Klick bestätigt
      b.setAttribute("data-armed", "1"); b.textContent = "Wirklich alles löschen?";
      setTimeout(function () { b.removeAttribute("data-armed"); b.textContent = "Verlauf löschen"; }, 4000);
      return;
    }
    b.removeAttribute("data-armed"); b.textContent = "Verlauf löschen";
    try { localStorage.removeItem(ECHistory.KEY); localStorage.removeItem(TRIAGE_KEY); } catch (e) { /* egal */ }
    state.base = {};
    say("Verlauf und Markierungen in diesem Browser wurden gelöscht.", "ok");
    if (state.result) { state.result.triage = {}; show(state.result); }
    return;
  });

  // ------------------------------------------------------------ Start
  if (window.top !== window.self) {       // nicht eingebettet in fremde Seiten ausführen
    document.body.textContent = "exposure-check kann nicht eingebettet werden. Bitte direkt aufrufen.";
    return;
  }
  document.querySelectorAll("[data-ico]").forEach(function (n) { n.insertAdjacentHTML("afterbegin", ECRender.icon(n.getAttribute("data-ico"))); });
  [reportEl, portfolioEl].forEach(function (el) { ECFavicon.watch(el, function () { return $("#opt-fav").checked; }); });
  form.addEventListener("submit", function (e) { e.preventDefault(); run(input.value); });
  loadRules().catch(function () { say("Die Regeln (rules.json) konnten nicht geladen werden."); });
  loadSums().then(function () { if (state.result) renderStep2(); });
  // Bühne: reine Zugabe. Fehlt sie oder scheitert sie, läuft die Prüfung unverändert.
  try {
    stage = window.ECStage.create({ canvas: $("#stage-canvas"), bubble: $("#bot-bubble"),
      onChange: function (s) { if (btn.disabled) btn.textContent = s.paused ? "Pausiert" : "Prüfe ..."; } });
    window.ecStage = stage;
  } catch (e) { stage = null; }
  var more = document.querySelector("details.more");
  document.addEventListener("click", function (e) {
    if (!more.open) return;
    var inMenu = e.target.closest && e.target.closest(".more-menu"), onSummary = e.target.closest && e.target.closest("details.more > summary");
    if (onSummary || (inMenu && e.target.id === "clear-history" && e.target.getAttribute("data-armed") === "1")) return;   // zweiter Klick bestätigt das Löschen
    if (inMenu && e.target.closest("label.filebtn")) { setTimeout(function () { more.open = false; }, 0); return; }
    more.open = false;
  });
  var q = new URLSearchParams(location.hash.replace(/^#/, "")).get("d") || new URLSearchParams(location.search).get("d");
  if (q) {                                 // nur vorbefüllen, kein automatischer Start
    input.value = q.split(",").filter(function (d) { return ECCollect.HOST_RE.test(d); }).slice(0, MAX_DOMAINS).join(", ");
    if (input.value) say("Domain aus dem Link übernommen. Mit «Prüfen» starten.", "ok");
  }
})();
