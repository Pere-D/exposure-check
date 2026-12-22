/* exposure-check Report-Renderer. Wird in der Weboberfläche und in exportierten HTML-Reports genutzt.
 * Kein Inline-Style im erzeugten HTML (CSP ohne 'unsafe-inline'): Breiten werden nach dem Rendern per DOM gesetzt.
 */
(function (root) {
  "use strict";

  var GRADE_COLORS = { A: "#37e39b", B: "#a3e635", C: "#ffc83d", D: "#ff8a3d", F: "#ff4d6a" };
  var MODE_LABELS = { browser: "Browser (passiv)", browser_local: "Browser + lokaler Collector", browser_deep: "Browser + lokaler Collector mit Tiefenprüfung", osint: "OSINT (passiv)",
    standard: "Standard (nicht-invasiv)", active: "Aktiv (mit nmap)" };
  var TRIAGE_LABELS = { accepted: "Akzeptiertes Risiko", false_positive: "Fehlalarm" };
  var REF_ORDER = ["ikt", "csf", "iso", "iec"];

  function esc(v) {
    return String(v === null || v === undefined ? "" : v)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  }
  function cls(v) { return String(v || "").replace(/[^a-zA-Z0-9_-]/g, ""); }
  // Kleine Linien-Icons (24er-Raster, Farbe des Textes). Stehen hier, damit auch gespeicherte Reports sie haben.
  var ICONS = {
    overview: "M4 4h6.5v6.5H4zM13.5 4H20v6.5h-6.5zM4 13.5h6.5V20H4zM13.5 13.5H20V20h-6.5z",
    findings: "M12 4 3 19.5h18zM12 10v4.5M12 17v.01",
    ports: "M9 3v5M15 3v5M6 8h12v3a6 6 0 0 1-12 0zM12 17v4",
    cves: "M8 10a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0zM12 11v8M9.2 7 7 4.5M14.8 7 17 4.5M8 12.5H4M20 12.5h-4M8.3 16.5 5 19M15.7 16.5 19 19",
    plan: "m4 6.5 1.5 1.5L8 5M4 16.5 5.5 18 8 15M12 7h8M12 17h8",
    mail: "M3 6h18v12.5H3zM3.5 6.5 12 13.5l8.5-7",
    sources: "M12 3.5c3.5 4.2 6 7.2 6 10.3a6 6 0 0 1-12 0c0-3.1 2.5-6.1 6-10.3zM12 16.8v.01",
    inventory: "M4 4h16v6.5H4zM4 13.5h16V20H4zM8 7.2v.01M8 16.7v.01",
    history: "M4 4.5v4.5h4.5M4.5 9a8.3 8.3 0 1 1-.7 4.5M12 8v4.5l3 2",
    method: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 11v5.5M12 7.5v.01",
    dns: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM3 12h18M12 3c4 4.5 4 13.5 0 18M12 3c-4 4.5-4 13.5 0 18",
    subdomains: "M9.5 3h5v5h-5zM3 16h5v5H3zM16 16h5v5h-5zM12 8v4M5.5 16v-4h13v4",
    tls: "M5 11h14v9.5H5zM8 11V8a4 4 0 0 1 8 0v3M12 14.5v2.5",
    web: "M3 5h18v14.5H3zM3 9.5h18M6 7.2v.01M9 7.2v.01",
    terminal: "M3 5h18v14.5H3zM7 9.5l3 2.7L7 15M12.5 15H17",
    deep: "M10.5 4a6.5 6.5 0 1 0 0 13 6.5 6.5 0 0 0 0-13zM15.3 15.3l5.2 5.2",
    upload: "M12 16V4M7.5 8.5 12 4l4.5 4.5M4 15v5h16v-5",
    other: "M6 3h8l4 4v14H6zM14 3v4h4"
  };
  function icon(name) {
    return '<svg class="ico" viewBox="0 0 24 24" aria-hidden="true" focusable="false"><path d="' + (ICONS[name] || ICONS.other) + '"/></svg>';
  }
  // Platzhalter für das Website-Icon einer Domain, gefüllt von favicon.js. In gespeicherten Reports bleibt er leer und unsichtbar.
  function fav(domain) { return '<span class="fav" data-fav="' + esc(domain) + '" aria-hidden="true"></span>'; }
  function fmtDate(iso, short) {
    if (!iso) return "";
    var d = new Date(iso);
    if (isNaN(d)) return esc(iso);
    return short ? d.toLocaleDateString("de-CH") :
      d.toLocaleString("de-CH", { year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit" });
  }
  function badge(sev, rules) { return '<span class="sev sev-' + cls(sev) + '">' + esc(rules.severity_labels[sev] || sev) + "</span>"; }
  function okBadge() { return '<span class="sev sev-ok">OK</span>'; }
  function naBadge(t) { return '<span class="sev sev-na">' + esc(t || "n/a") + "</span>"; }
  function open(f) { return !f.triage; }

  function ring(score, grade) {
    var r = 52, c = 2 * Math.PI * r, pct = Math.max(0, Math.min(100, Number(score) || 0)) / 100;
    var g = "g-" + cls(grade || "na"), ticks = 2 * Math.PI * 58 / 60;       // 60 Teilstriche wie auf einem Messinstrument
    return '<svg class="ring" viewBox="0 0 120 120" role="img" aria-label="Note ' + esc(grade || "keine") + '">' +
      '<circle cx="60" cy="60" r="58" class="ring-ticks" stroke-dasharray="1 ' + (ticks - 1).toFixed(3) + '" transform="rotate(-90 60 60)"/>' +
      '<circle cx="60" cy="60" r="' + r + '" class="ring-bg"/>' +
      '<circle cx="60" cy="60" r="' + r + '" class="ring-fg ' + g + '" stroke="currentColor" stroke-dasharray="' + (c * pct).toFixed(1) + " " + c.toFixed(1) + '" transform="rotate(-90 60 60)"/>' +
      '<text x="60" y="60" class="ring-grade ' + g + '" fill="currentColor">' + esc(grade || "?") + "</text>" +
      '<text x="60" y="82" class="ring-score">' + (grade ? esc(score) + " / 100" : "keine Daten") + "</text></svg>";
  }
  function spark(trend) {
    if (!trend || trend.length < 2) return "";
    var w = 120, h = 28, n = trend.length;
    var pts = trend.map(function (v, i) { return (i * (w - 4) / (n - 1) + 2).toFixed(1) + "," + (h - 2 - (Math.max(0, Math.min(100, v)) / 100) * (h - 4)).toFixed(1); }).join(" ");
    return '<svg class="spark" viewBox="0 0 ' + w + " " + h + '" role="img" aria-label="Verlauf der letzten ' + n + ' Prüfungen"><polyline class="spark-line" points="' + pts + '"/></svg>';
  }
  function worst(findings, prefixes, rules) {
    var order = rules.severity_order, best = null;
    findings.forEach(function (f) {
      if (open(f) && prefixes.some(function (p) { return f.id === p || f.id.indexOf(p) === 0; })) {
        if (best === null || order.indexOf(f.severity) < order.indexOf(best)) best = f.severity;
      }
    });
    return best;
  }
  function section(id, title, body, isOpen) {
    return '<details class="card section" id="' + id + '"' + (isOpen ? " open" : "") + "><summary><h2>" + esc(title) + "</h2></summary>" + body + "</details>";
  }
  function table(head, rows) {
    return '<div class="tbl-wrap"><table><thead><tr>' + head.map(function (h) { return "<th>" + esc(h) + "</th>"; }).join("") + "</tr></thead><tbody>" + rows + "</tbody></table></div>";
  }
  function refsText(f, rules, sep) {
    var labels = (rules.refs || {}).labels || {};
    return REF_ORDER.filter(function (k) { return (f.refs && f.refs[k] || []).length; })
      .map(function (k) { return (labels[k] || k) + ": " + f.refs[k].join(", "); }).join(sep || " · ");
  }
  function effortLabel(f, rules) { return ((rules.effort || {}).labels || {})[f.effort] || f.effort || ""; }
  function slaLabel(f) { var d = Number(f.sla_days); return d > 0 ? d + (d === 1 ? " Tag" : " Tage") : ""; }
  function byPriority(list) {
    return list.slice().sort(function (a, b) { return ((a.priority || 9) - (b.priority || 9)) || ((b.gain || 0) - (a.gain || 0)); });
  }
  function gainLabel(f) {
    if (!f.gain) return "<span class='muted'>0</span>";
    return "<span class='ok'>+" + esc(f.gain) + "</span>" + (f.gain_grade ? " <span class='small muted'>→ " + esc(f.gain_grade) + "</span>" : "");
  }
  // Prioritäts-Matrix: Schweregrad gegen Wert des betroffenen Systems
  function matrix(act, rules) {
    var av = (rules.asset_value || {}).labels;
    if (!av) return "";
    var sevs = rules.severity_order.filter(function (s) { return s !== "info"; }), vals = ["high", "medium", "low"];
    var rows = sevs.map(function (s) {
      return "<tr><th>" + esc(rules.severity_labels[s]) + "</th>" + vals.map(function (v) {
        var n = act.filter(function (f) { return f.severity === s && f.asset_value === v; }).length;
        return "<td class='" + (n ? "mx-" + cls(s) : "mx-0") + "'>" + (n || "") + "</td>";
      }).join("") + "</tr>";
    }).join("");
    return "<table class='matrix'><thead><tr><th></th>" + vals.map(function (v) { return "<th>Asset-Wert " + esc(av[v]) + "</th>"; }).join("") + "</tr></thead><tbody>" + rows + "</tbody></table>";
  }
  function actionable(r) {
    return r.findings.filter(function (f) { return open(f) && f.severity !== "info" && f.id !== "shared_infra"; });
  }

  // ------------------------------------------------------------ Kopf und Management-Zusammenfassung
  // Einordnung der Note: vorläufig, begrenzt, SSL-Inspection, markierte Findings
  function gradeNotes(r) {
    var s = r.score, cov = s.coverage || {};
    var notes = "";
    if (s.preliminary) {
      notes += '<p class="warn"><b>Vorläufige Note:</b> ' + esc(cov.checked) + " von " + esc(cov.total) + " Kategorien geprüft" +
        (cov.ips_total ? ", Shodan-Daten für " + esc(cov.ips_data) + " von " + esc(cov.ips_total) + " eigenen IP-Adressen" : "") + (cov.ips_third ? ", " + (cov.ips_third === 1 ? "1 Adresse eines Anbieters" : esc(cov.ips_third) + " Adressen von Anbietern") + " nicht bewertet" : "") +
        ". Nicht geprüfte Kategorien fliessen nicht in die Note ein.</p>";
    }
    if (s.capped_by) {
      notes += '<p class="muted small">Gesamtnote begrenzt: ' + esc({ exposed: "Kritische Dienste (Fernzugriff, Datenbank oder OT) sind offen erreichbar, das ergibt höchstens F.",
        kev: "Solange eine aktiv ausgenutzte Schwachstelle (KEV) nicht ausgeschlossen ist, ist höchstens C möglich.",
        critical: "Bei kritischen Findings ist höchstens D möglich.", high: "Bei hohen Findings ist höchstens B möglich." }[s.capped_by] || "") + "</p>";
    }
    var icpt = r.findings.filter(function (f) { return f.id === "tls_interception"; })[0];
    if (icpt) {
      notes += '<p class="warn">SSL-Inspection erkannt (' + esc(icpt.assets[0].evidence) + ", " + icpt.assets.length +
        " Hosts). Diese TLS-Werte zeigen den Proxy und werden nicht bewertet. Collector ausserhalb des Firmennetzes ohne VPN erneut ausführen, z. B. über einen Handy-Hotspot.</p>";
    }
    if (s.triaged) notes += '<p class="muted small">' + esc(s.triaged) + (s.triaged === 1 ? " Finding" : " Findings") + " als akzeptiert oder Fehlalarm markiert und nicht bewertet.</p>";
    return notes;
  }
  function renderHeader(r, rules, opts) {
    var m = r.meta, s = r.score, notes = gradeNotes(r);
    var counts = rules.severity_order.map(function (sev) {
      return '<button type="button" class="count count-' + sev + '" data-filter="' + sev + '"><b>' + esc(s.counts[sev] || 0) + "</b> " + esc(rules.severity_labels[sev]) + "</button>";
    }).join("");
    var cats = Object.keys(s.categories).map(function (k) {
      var c = s.categories[k];
      if (c.score === null) {
        return '<div class="cat cat-na"><div class="cat-top"><span>' + esc(c.label) + '</span><span class="muted">nicht geprüft</span></div><div class="bar"><span data-w="0"></span></div></div>';
      }
      return '<div class="cat"><div class="cat-top"><span>' + esc(c.label) + '</span><span><b class="g-' + cls(c.grade) + '">' + esc(c.grade) + "</b> " + esc(c.score) +
        '</span></div><div class="bar"><span class="bg-' + cls(c.grade) + '" data-w="' + esc(c.score) + '"></span></div></div>';
    }).join("");
    return '<section class="card hero"><div class="hero-left">' + ring(s.overall, s.grade) + spark(opts.trend) + "</div>" +
      '<div class="hero-main"><p class="eyebrow">Externer Exposure-Report' + (s.preliminary ? " · vorläufig" : "") + "</p><h1>" + fav(m.domain) + esc(m.domain) + "</h1>" +
      '<p class="muted">' + fmtDate(m.finished || m.started) + " · Modus: " + esc(MODE_LABELS[m.mode] || m.mode) +
      " · " + (r.hosts || []).length + " Hosts · " + Object.keys(r.ips || {}).length + " IPs</p>" + notes +
      '<div class="counts">' + counts + "</div>" + (opts.diff ? '<button type="button" class="count count-diff" data-goto="history">' + (opts.diff.total ? "<b>" + esc(opts.diff.total) + "</b> " + (opts.diff.total === 1 ? "Änderung" : "Änderungen") : "Keine Änderungen") +
        " seit dem Scan vom " + fmtDate(opts.diff.since, true) + "</button>" : "") + "</div>" + '<div class="hero-cats">' + cats + "</div></section>";
  }

  function renderSummary(r, rules, opts, messages) {
    var s = r.score, act = byPriority(actionable(r));
    var top = act.slice(0, 3).map(function (f) {
      return "<li><b>" + esc(f.title) + "</b> (" + esc(rules.severity_labels[f.severity]) + ", " + f.assets.length + " betroffen). " + esc(f.recommendation) + "</li>";
    }).join("");
    var quick = act.filter(function (f) { return f.effort === "S"; }).slice(0, 3)
      .map(function (f) { return "<li>" + esc(f.title) + ": " + esc(f.recommendation) + (f.gain ? " <span class='ok'>+" + esc(f.gain) + " Punkte</span>" : "") + "</li>"; }).join("");
    var unchecked = Object.keys(s.categories).filter(function (k) { return s.categories[k].score === null; })
      .map(function (k) { return s.categories[k].label; });
    var html = '<section class="card summary"><h2>Zusammenfassung für das Management</h2>';
    html += "<p>" + (s.grade ? "<b>Note " + esc(s.grade) + " (" + esc(s.overall) + " von 100):</b> " + esc((rules.grade_text || {})[s.grade] || "")
      : "<b>Keine Note:</b> Zu wenige Kategorien sind prüfbar (mindestens drei von fünf). Die einzelnen Ergebnisse unten gelten trotzdem.") +
      (s.grade && s.preliminary ? " <b>Die Note ist vorläufig</b>, weil nicht alle Kategorien geprüft wurden." : "") +
      " Bewertet wird nur, was von aussen ohne Zugangsdaten sichtbar ist.</p>";
    html += top ? "<h3>Grösste Risiken</h3><ol>" + top + "</ol>" : "<p>Es wurden keine bewerteten Schwächen gefunden.</p>";
    var rw = s.ransomware;
    if (rw) {
      html += "<h3>Ransomware-Anfälligkeit</h3><p><b class='rw-" + cls(rw.index >= 60 ? "high" : rw.index >= 30 ? "mid" : "low") + "'>" + esc(rw.level) + "</b> (" + (rw.index / 100).toFixed(2) + " auf einer Skala von 0 bis 1" +
        (rw.partial ? ", nur teilweise prüfbar" : "") + ")" +
        (rw.signals.length ? ". Sichtbare Einfallstore: " + esc(rw.signals.slice(0, 4).map(function (x) { return x.label; }).join("; ")) + (rw.signals.length > 4 ? " und " + (rw.signals.length - 4) + " weitere" : "") + "." : ". Von aussen sind keine typischen Einfallstore sichtbar.") +
        " <span class='muted small'>Eigene Heuristik, keine Prognose.</span></p>";
    }
    if (quick) html += "<h3>Schnell umsetzbar</h3><ul>" + quick + "</ul>";
    if (messages.length) html += "<h3>Hoster oder Betreiber fragen</h3><p>Einiges davon kann nur der Betreiber des Servers beantworten oder ändern. Die Fragen dazu sind schon formuliert.</p>" + messageLink(messages, messages[0].ip);
    if (unchecked.length) html += '<p class="muted small">Nicht geprüft: ' + esc(unchecked.join(", ")) + ".</p>";
    html += renderDiffBox(opts.diff);
    return html + "</section>";
  }

  // ------------------------------------------------------------ Verlauf und Vergleich (ECHistory.compare)
  var DIFF_GROUPS = [["findings", "Findings", "behoben"], ["ports", "Offene Ports", "weg"], ["hosts", "Subdomains", "weg"], ["cves", "CVEs", "weg"]];
  function scoreText(x) { return x.grade ? '<b class="g-' + cls(x.grade) + '">' + esc(x.grade) + "</b> " + esc(x.score) : "keine Note"; }
  function deltaText(n) {
    if (n === null || n === undefined) return '<span class="muted">nicht vergleichbar</span>';
    return n > 0 ? '<span class="ok">+' + esc(n) + "</span>" : n < 0 ? '<span class="bad">−' + esc(Math.abs(n)) + "</span>" : '<span class="muted">unverändert</span>';
  }
  function groupCount(g, gone) {
    if (!g) return "nicht gespeichert";
    var t = [];
    if (g.added.length) t.push(g.added.length + " neu");
    if (g.removed.length) t.push(g.removed.length + " " + gone);
    if (g.changed.length) t.push(g.changed.length + " verändert");
    return t.join(", ") || "unverändert";
  }
  function modeNote(d) {
    return d.sameMode ? "" : '<p class="small muted">Die beiden Scans hatten einen anderen Umfang (mit oder ohne lokalen Befehl). Einzelne Änderungen kommen daher, dass mehr oder weniger geprüft wurde.</p>';
  }
  // Kurzfassung für die Übersicht, Details stehen im Reiter «Verlauf»
  function renderDiffBox(d) {
    if (!d) return "";
    var f = d.groups.findings;
    function names(title, list) {
      return list.length ? '<p class="small"><b>' + title + ":</b> " + esc(list.slice(0, 8).map(function (x) { return x.label; }).join("; ")) + (list.length > 8 ? " …" : "") + "</p>" : "";
    }
    return '<div class="diff"><h3>Veränderung seit ' + fmtDate(d.since) + "</h3><p>Note " + scoreText(d.from) + " → " + scoreText(d.to) + " (" + deltaText(d.delta) + ")</p>" +
      '<p class="diff-sum">' + DIFF_GROUPS.map(function (g) {
        return "<span><b>" + g[1] + ":</b> " + esc(groupCount(d.groups[g[0]], g[2])) + "</span>";
      }).join("") + "</p>" + names("Neu", f.added) + names("Behoben", f.removed) + names("Erstmals geprüft", f.first) + modeNote(d) +
      '<button type="button" class="btn secondary small" data-goto="history">Alle Änderungen ansehen</button></div>';
  }
  function renderChanges(d, rules) {
    var LIMIT = 60;
    function rows(list, kind, text) {
      return list.map(function (x) {
        return "<tr><td><span class='sev chg-" + kind + "'>" + text + "</span></td><td><b>" + esc(x.label) + "</b></td><td class='small mono'>" + esc(x.detail) + "</td><td>" +
          (x.sev && x.sev !== "info" ? badge(x.sev, rules) : "") + "</td></tr>";
      });
    }
    function skipped(title, list) {
      return list.length ? "<p class='small muted'><b>" + title + ":</b> " + esc(list.slice(0, 12).map(function (x) { return x.label + (x.detail ? " (" + x.detail + ")" : ""); }).join("; ")) +
        (list.length > 12 ? " und " + (list.length - 12) + " weitere" : "") + "</p>" : "";
    }
    var cats = d.cats.map(function (c) {
      function v(x) { return x === null || x === undefined ? "nicht geprüft" : esc(x); }
      return "<tr><td>" + esc(c.label) + "</td><td>" + v(c.from) + " → " + v(c.to) + "</td><td>" + deltaText(typeof c.from === "number" && typeof c.to === "number" ? c.to - c.from : null) + "</td></tr>";
    }).join("");
    var body = modeNote(d) + "<h3>Note</h3><div class='chg-note'>" + table(["Bereich", "Vorher → jetzt", "Punkte"], "<tr><td><b>Gesamt</b></td><td>" + scoreText(d.from) + " → " + scoreText(d.to) + "</td><td>" + deltaText(d.delta) + "</td></tr>" + cats) + "</div>";
    DIFF_GROUPS.forEach(function (x) {
      var g = d.groups[x[0]];
      body += "<h3>" + x[1] + " <span class='muted small'>" + esc(groupCount(g, x[2])) + "</span></h3>";
      if (!g) { body += "<p class='small muted'>Der frühere Scan stammt aus einer älteren Version der Seite. Damals wurden nur Note und Findings gespeichert.</p>"; return; }
      var all = rows(g.added, "new-" + x[0], "Neu").concat(rows(g.changed, "mod", "Verändert"), rows(g.removed, "gone-" + x[0], x[2] === "weg" ? "Weg" : "Behoben"));
      if (all.length) body += "<div class='chg-list'>" + table(["Status", "Was", x[0] === "hosts" ? "Adresse" : "Wo", x[0] === "hosts" ? "" : "Schwere"], all.slice(0, LIMIT).join("")) + "</div>";
      if (all.length > LIMIT) body += "<p class='small muted'>Und " + (all.length - LIMIT) + " weitere Änderungen.</p>";
      body += skipped("Erstmals geprüft, darum nicht als neu gezählt", g.first) + skipped("Diesmal nicht gefunden oder nicht prüfbar, darum nicht als " + x[2] + " gezählt", g.lost);
    });
    return section("changes", (d.total ? d.total + (d.total === 1 ? " Änderung" : " Änderungen") : "Keine Änderungen") + " seit " + fmtDate(d.since), body, true);
  }
  function renderHistory(r, rules, opts) {
    var h = opts.history;
    if (!h) return "";
    var list = h.entries, body = "";
    if (h.saved === false) body += '<p class="warn">Der Browser lässt das Speichern nicht zu (privates Fenster oder voller Speicher). Dieser Scan fehlt beim nächsten Vergleich.</p>';
    if (list.length) {
      body += table(["Scan", "Note", "Score", "Zum vorherigen", "Vergleich"], list.map(function (e, i) {
        var before = list[i - 1], delta = before && before.grade && e.grade ? e.score - before.score : null, now = e.t === h.current;
        return "<tr" + (now ? " class='current'" : "") + "><td>" + fmtDate(e.t) + "</td><td class='grade g-" + cls(e.grade || "na") + "'>" + esc(e.grade || "?") + "</td><td class='hist-score'>" +
          (e.grade ? esc(e.score) + '<div class="bar"><span class="bg-' + cls(e.grade) + '" data-w="' + esc(e.score) + '"></span></div>' : "") + "</td><td>" + (before ? deltaText(delta) : "") + "</td><td>" +
          (now ? "<span class='muted'>angezeigt</span>" : '<button type="button" class="btn secondary small" data-compare="' + esc(e.t) + '" aria-pressed="' + (e.t === h.base) + '">' + (e.t === h.base ? "Wird verglichen" : "Vergleichen") + "</button>") + "</td></tr>";
      }).reverse().join(""));
    }
    if (!opts.diff) body += "<p>" + (list.some(function (e) { return e.t !== h.current; }) ? "Einen früheren Scan wählen, um die Änderungen zu sehen." :
      "Noch kein früherer Scan zum Vergleichen. Beim nächsten Scan dieser Domain steht hier, was neu, weg oder verändert ist.") + "</p>";
    if (h.other) body += "<p class='small muted'>" + (h.other === 1 ? "Ein weiterer Scan wurde" : esc(h.other) + " weitere Scans wurden") + " mit anderem Umfang gespeichert (mit oder ohne lokalen Befehl) und " + (h.other === 1 ? "ist" : "sind") + " hier nicht vergleichbar.</p>";
    body += "<p class='small muted'>Der Verlauf liegt nur in diesem Browser, höchstens 12 Scans je Domain und Umfang. «Verlauf löschen» unter «Mehr» entfernt ihn.</p>";
    return (opts.diff ? renderChanges(opts.diff, rules) : "") + section("history", "Gespeicherte Scans", body, true);
  }

  function renderRelated(r) {
    var rel = r.related || [];
    if (!rel.length) return "";
    var rows = rel.map(function (x) { return "<tr><td class='mono'>" + fav(x.domain) + esc(x.domain) + "</td><td>" + esc(x.certs) + "</td></tr>"; }).join("");
    return section("related", "Verwandte Domains (" + rel.length + ")", "<p class='small muted'>Diese Domains stehen in denselben Zertifikaten wie " + esc(r.meta.domain) +
      " und gehören vermutlich zur selben Organisation. Sie wurden nicht geprüft. Für einen Vergleich oben mit Komma getrennt eingeben.</p>" +
      table(["Domain", "Gemeinsame Zertifikate"], rows), false);
  }
  function renderLimits(r) {
    return '<details class="card section limits" id="limits"><summary><h2>Grenzen dieser Prüfung</h2></summary><ul>' +
      "<li>Geprüft werden nur Systeme, die über DNS-Namen dieser einen Domain auffindbar sind. Weitere Domains, IP-Bereiche ohne DNS-Eintrag (z. B. Firewalls, VPN- oder OT-Gateways) und IPv6 fehlen, sofern sie nicht manuell ergänzt wurden. «Kein Finding» heisst nicht «kein Risiko».</li>" +
      "<li>Offene Ports und mögliche Schwachstellen stammen aus Shodan-Scans, die Tage bis Wochen alt sein können. Schwachstellen werden nur anhand von Versionsangaben zugeordnet und sind nicht verifiziert.</li>" +
      "<li>Nicht enthalten: gestohlene Zugangsdaten einzelner Mitarbeitender, Dark Web, Reputation in sozialen Medien, interne Sicherheit, Organisation und Prozesse.</li>" +
      "<li>Die Note ist ein automatisch berechneter Indikator, kein Testat. Vor der Weitergabe an Dritte die Findings prüfen und Fehlalarme markieren.</li></ul></details>";
  }

  // ------------------------------------------------------------ Findings: Erklärung und Karten je Schwachstelle
  // Texte aus rules.finding_help mit Domain, erstem betroffenen System und Port. `Text` wird zu <code>.
  function helpOf(f, r, rules) {
    var all = rules.finding_help || {}, soft = ((rules.hosting || {}).texts || {})[f.group];
    var h = (soft && soft.description === f.description && all["hosting:" + f.group]) || all[f.id] || all["port:" + f.group], first = (f.assets[0] || {}).asset || "";
    if (!h) return null;
    var values = { domain: (r.meta || {}).domain || "", asset: first, port: (/^port_(\d+)$/.exec(f.id) || [])[1] || "" };
    function text(t) { return esc(t.replace(/\{(domain|asset|port)\}/g, function (all, k) { return values[k] || "…"; })).replace(/`([^`]+)`/g, "<code>$1</code>"); }
    return { risk: text(h.risk), steps: h.steps.map(text), check: text(h.check) };
  }
  function steps(h) { return h && h.steps.length ? "<ol>" + h.steps.map(function (s) { return "<li>" + s + "</li>"; }).join("") + "</ol>" : ""; }
  // Aus dem CVSS-Vektor (v3 und v4): wie ein Angriff abläuft und was er anrichtet
  function vectorText(vector) {
    var v = {}, how = [], harm = [];
    String(vector || "").split("/").forEach(function (p) { var kv = p.split(":"); v[kv[0]] = kv[1]; });
    var way = { N: "über das Netzwerk, also auch aus dem Internet", A: "nur aus demselben Netz", L: "nur mit Zugang zum Server selbst", P: "nur mit dem Gerät in der Hand" }[v.AV];
    if (way) how.push(way);
    if (v.PR) how.push({ N: "ohne Anmeldung", L: "mit einem normalen Benutzerkonto", H: "nur mit Administratorrechten" }[v.PR]);
    if (v.UI) how.push(v.UI === "N" ? "ohne Zutun eines Benutzers" : "ein Benutzer muss mithelfen, zum Beispiel etwas öffnen");
    if (v.AC === "H" || v.AT === "P") how.push("nur unter bestimmten Bedingungen");
    [["C", "VC", "Daten lesen"], ["I", "VI", "Daten oder Programme verändern"], ["A", "VA", "Dienst lahmlegen"]].forEach(function (x) {
      var n = v[x[0]] || v[x[1]];
      if (n === "H" || n === "L") harm.push(x[2] + (n === "L" ? " (begrenzt)" : ""));
    });
    how = how.filter(Boolean).join(", ");
    return { how: how.charAt(0).toUpperCase() + how.slice(1), harm: harm.join(", ") };
  }
  function versionParts(v) { return /^\d+(\.\d+)*([a-z]\d*)?$/i.test(v) ? v.toLowerCase().match(/\d+|[a-z]/g).map(function (p) { return /\d/.test(p) ? Number(p) : p.charCodeAt(0) - 96; }) : null; }
  function versionCompare(a, b) {
    for (var i = 0; i < Math.max(a.length, b.length); i++) if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) - (b[i] || 0);
    return 0;
  }
  // Betroffene Versionen in einheitlicher Form. Im CVE-Verzeichnis stehen sie je Herausgeber anders.
  function ranges(x) {
    return (Array.isArray(x.affected) ? x.affected : []).map(function (a) {
      var from = String(a.from || ""), to = String(a.to || ""), incl = !!a.incl, name = String(x.product || "");
      if (name && from.toLowerCase().indexOf(name.toLowerCase()) === 0) from = from.slice(name.length).trim();
      var two = /^(\d[\w.]*) (?:to )?(\d[\w.]*)$/.exec(from);
      if (two && !to) { if (from.indexOf(" to ") > 0) { from = two[1]; to = two[2]; incl = true; } else from = two[2]; }
      from = from.replace(/\.[*x]$/, "");
      if (from === "0") from = "";
      return { from: from, to: to, incl: incl, text: to ? (from ? from + " " : "") + (incl ? "bis und mit " : from ? "bis vor " : "vor ") + to : from };
    }).filter(function (a) { return a.text; });
  }
  // Der Bereich, in dem die erkannte Version sicher liegt. false: alle Angaben sind lesbar und keine passt. null: nicht zu beurteilen.
  function hitRange(list, version) {
    var v = versionParts(String(version || "")), unclear = !v || !list.length || list.length >= 8, hit = null;
    if (v) list.forEach(function (a) {
      var from = a.from ? versionParts(a.from) : [0], to = a.to ? versionParts(a.to) : from;
      if (!from || !to) { unclear = true; return; }
      if (!hit && versionCompare(v, from) >= 0 && (a.incl || !a.to ? versionCompare(v, to) <= 0 : versionCompare(v, to) < 0)) hit = a;
    });
    return hit || (unclear ? null : false);
  }
  function cvssClass(n) { return n === null ? ["na", "ohne Wert"] : n >= 9 ? ["critical", "kritisch"] : n >= 7 ? ["high", "hoch"] : n >= 4 ? ["medium", "mittel"] : ["low", "tief"]; }
  function percent(p) { return p < 0.01 ? "unter 1 %" : p > 0.99 ? "über 99 %" : Math.round(p * 100) + " %"; }
  function cveLink(id) { return /^CVE-\d+-\d+$/.test(id) ? '<a href="https://www.cve.org/CVERecord?id=' + id + '" target="_blank" rel="noopener">' + id + "</a>" : esc(id); }
  function cveCard(x) {
    var c = x.row, n = cvssClass(c.cvss), v = vectorText(c.vector), list = ranges(c), fixes = [], rows = [];
    var product = c.product ? String(c.product) : c.sw ? c.sw.name : "", vendor = c.vendor && product.toLowerCase().indexOf(String(c.vendor).toLowerCase()) < 0 ? " von " + c.vendor : "";
    function add(label, html) { if (html) rows.push("<div><dt>" + label + "</dt><dd>" + html + "</dd></div>"); }
    x.servers.forEach(function (s) {
      var hit = s.sw ? hitRange(list, s.sw.version) : null, name = s.sw ? esc(s.sw.name + " " + s.sw.version) : "";
      var t = hit ? name + " ist betroffen. " + (hit.to && !hit.incl ? "Behoben ab Version <b>" + esc(hit.to) + "</b>." : "Auf eine neuere Version als <b>" + esc(hit.to || hit.from) + "</b> aktualisieren.") :
        hit === false ? name + " liegt ausserhalb der oben genannten Versionen und ist vermutlich nicht betroffen. Trotzdem auf dem Server nachsehen." : "";
      if (t && fixes.indexOf(t) < 0) fixes.push(t);
    });
    add("Produkt", product ? "<b>" + esc(product) + "</b>" + esc(vendor) : "Im CVE-Verzeichnis nicht genannt");
    add("Gefunden auf", x.servers.slice(0, 6).map(function (s) {
      return '<span class="mono">' + esc(s.ip) + "</span>" + (s.names.length ? " (" + esc(s.names.slice(0, 2).join(", ")) + ")" : "") + ": " +
        (s.sw ? "<b>" + esc(s.sw.name + (s.sw.version ? " " + s.sw.version : "")) + "</b>" + (s.sw.version ? "" : ", Version nicht erkannt") : s.software.length ? "welche Software gemeint ist, ist unklar. Erkannt wurden " + esc(s.software.map(function (w) { return (w.name + " " + w.version).trim(); }).join(", ")) : "Software nicht erkannt");
    }).join("<br>") + (x.servers.length > 6 ? "<br>und " + (x.servers.length - 6) + " weitere" : ""));
    add("Angriff", c.level === "client" ? "Betrifft das Programm auf der Seite des Benutzers, nicht den Dienst auf dem Server" : esc(v.how));
    add("Folgen", esc(v.harm));
    add("Heute ausgenutzt?", [c.level === "kev" ? "<b>Ja</b>, " + (/^\d{4}-\d\d-\d\d$/.test(c.added || "") ? "im CISA-Katalog seit " + c.added.split("-").reverse().join(".") : "im CISA-Katalog") + (c.ransomware ? ", auch durch Ransomware-Gruppen" : "") : "Nicht im CISA-Katalog",
      c.epss !== null ? "Wahrscheinlichkeit eines Angriffs in den nächsten 30 Tagen: " + percent(c.epss) + " (EPSS)" : ""].filter(Boolean).join(". "));
    add("Betroffene Versionen", esc(list.map(function (a) { return a.text; }).join("; ")));
    add("Lösung", fixes.length ? fixes.join("<br>") : c.fixed ? "Vermutlich schon behoben: " + esc(c.fixed) : "Installierte Version nachsehen und auf die neuste unterstützte Version aktualisieren.");
    return '<article class="cc cc-' + n[0] + '"><header><span class="cc-score"><b>' + (c.cvss === null ? "?" : c.cvss.toFixed(1)) + "</b><small>CVSS " + n[1] + '</small></span><div><h4>' + esc(c.title) + '</h4><span class="mono">' + cveLink(c.id) + "</span>" +
      "</div></header><dl>" + rows.join("") + "</dl>" + (c.text ? '<p class="cc-src" lang="en">' + esc(c.text) + (c.text.length >= 300 ? " …" : "") + "</p>" : "") + "</article>";
  }
  // Eine Karte je CVE, auch wenn mehrere Server betroffen sind. Ältere gespeicherte Reports kennen a.cves nicht.
  function cveCards(f, r, rules) {
    var help = rules.cve_help, max = { vuln_kev: 10, vuln_critical: 5, vuln_high: 3, vuln_other: 3 }[f.id], byId = {}, hosts = hostsByIp(r), notes = {};
    if (!help || !max) return "";
    f.assets.forEach(function (a) {
      var rec = (r.ips || {})[a.asset] || {}, software = softwareOf(rec.cpes, help);
      (a.cves || String(a.evidence || "").match(/CVE-\d+-\d+/g) || []).forEach(function (id) {
        var row = cveRow(id, (r.cves || {})[id] || {}, software, help), x = byId[id] = byId[id] || { row: row, servers: [] };
        if (!row.fixed) x.row = row;                                  // auf einem Server offen genügt
        x.servers.push({ ip: a.asset, names: hosts[a.asset] || rec.hostnames || [], sw: row.sw, software: software });
        (help.backports || []).forEach(function (b) { if (row.sw && row.sw.name === b[0] && sameVersion(row.sw.version, b[1])) notes[b[0] + b[1]] = backportHint(b); });
      });
    });
    var list = Object.keys(byId).map(function (id) { return byId[id]; }).sort(function (a, b) { return (b.row.epss || 0) - (a.row.epss || 0) || (b.row.cvss || 0) - (a.row.cvss || 0) || (a.row.id < b.row.id ? 1 : -1); });
    if (!list.length) return "";
    var rest = list.length - max;
    return '<div class="ccs"><h4 class="cc-head">' + (rest > 0 ? "Die " + max + " wahrscheinlichsten von " + list.length + " Lücken" : list.length === 1 ? "Diese Lücke" : "Diese " + list.length + " Lücken") + '</h4><p class="cc-note">Aus der erkannten Software-Version abgeleitet, nicht am Server getestet.</p>' +
      list.slice(0, max).map(cveCard).join("") + Object.keys(notes).map(function (k) { return notes[k]; }).join("") +
      (rest > 0 ? '<p class="cc-note">' + (rest === 1 ? "1 weitere Lücke steht" : rest + " weitere Lücken stehen") + " im Bereich «Schwachstellen» des Reports.</p>" : "") + "</div>";
  }

  // ------------------------------------------------------------ Findings und Massnahmenplan
  function renderFindings(r, rules, opts) {
    if (!r.findings.length) return section("findings", "Findings", '<p class="muted">Keine Findings.</p>', true);
    var cats = rules.categories;
    var items = r.findings.map(function (f) {
      var rows = f.assets.map(function (a) { return "<tr><td class='mono'>" + esc(a.asset) + "</td><td>" + esc(a.evidence) + "</td></tr>"; }).join("");
      var refs = refsText(f, rules), h = helpOf(f, r, rules);
      var triage;
      if (opts.onTriage) {
        triage = '<div class="triage"><label>Status <select data-triage="' + esc(f.id) + '">' +
          [["", "Offen"], ["accepted", TRIAGE_LABELS.accepted], ["false_positive", TRIAGE_LABELS.false_positive]].map(function (o) {
            return '<option value="' + o[0] + '"' + ((f.triage || "") === o[0] ? " selected" : "") + ">" + o[1] + "</option>";
          }).join("") + '</select></label><input type="text" maxlength="200" placeholder="Begründung (optional)" data-note="' + esc(f.id) + '" value="' + esc(f.note || "") + '"></div>';
      } else {
        triage = f.triage ? '<p class="small"><b>Status:</b> ' + esc(TRIAGE_LABELS[f.triage] || f.triage) + (f.note ? ". " + esc(f.note) : "") + "</p>" : "";
      }
      return '<details class="finding' + (f.triage ? " triaged" : "") + '" data-sev="' + cls(f.severity) + '"><summary>' + badge(f.severity, rules) +
        '<span class="f-title">' + esc(f.title) + (f.triage ? ' <span class="tag">' + esc(TRIAGE_LABELS[f.triage] || f.triage) + "</span>" : "") +
        '</span><span class="f-meta">' + esc((cats[f.category] || {}).label || f.category) + " · " + f.assets.length + " betroffen</span></summary>" +
        '<div class="f-body"><p>' + esc(f.description) + "</p>" + (h ? "<h4>Was kann passieren?</h4><p>" + h.risk + "</p>" : "") + cveCards(f, r, rules) +
        '<div class="reco"><h4>So beheben</h4><p>' + esc(f.recommendation) + "</p>" + steps(h) + "</div>" + (h ? "<h4>So kontrollieren</h4><p>" + h.check + "</p>" : "") + "<h4>Betroffen</h4>" + table(["Asset", "Nachweis"], rows) +
        '<p class="small muted">Aufwand: ' + esc(effortLabel(f, rules)) + (slaLabel(f) ? " · Empfohlene Frist: " + esc(slaLabel(f)) : "") +
        (refs ? "<br>Bezug: " + esc(refs) : "") + "</p>" + triage + "</div></details>";
    }).join("");
    var filters = '<div class="filters"><button type="button" class="chip active" data-filter="all">Alle</button>' +
      rules.severity_order.map(function (sev) { return '<button type="button" class="chip" data-filter="' + sev + '">' + esc(rules.severity_labels[sev]) + "</button>"; }).join("") +
      '<button type="button" class="chip" data-expand="1">Alle aufklappen</button></div>';
    return section("findings", "Findings (" + r.findings.length + ")", filters + '<div class="findings">' + items + "</div>", true);
  }

  function renderPlan(r, rules) {
    var act = byPriority(actionable(r));
    if (!act.length) return "";
    var av = (rules.asset_value || {}).labels || {};
    var rows = act.map(function (f) {
      return "<tr><td class='prio'>" + (f.priority ? "P" + esc(f.priority) : "") + "</td><td>" + badge(f.severity, rules) + "</td><td><b>" + esc(f.title) + "</b><div class='small'>" + esc(f.recommendation) +
        "</div></td><td>" + f.assets.length + "</td><td>" + esc(av[f.asset_value] || "") + "</td><td>" + gainLabel(f) + "</td><td>" + esc(effortLabel(f, rules)) + "</td><td>" + esc(slaLabel(f)) + "</td><td class='small'>" + esc(refsText(f, rules, "; ")) + "</td></tr>";
    }).join("");
    return section("plan", "Massnahmenplan (" + act.length + ")", matrix(act, rules) + table(["Prio", "Schwere", "Massnahme", "Assets", "Asset-Wert", "Wirkung", "Aufwand", "Frist", "Bezug"], rows) +
      "<p class='small muted'>Priorität P1 bis P6 aus Schweregrad und Wert des betroffenen Systems. Wirkung: so viele Punkte gewinnt der Score, wenn genau diese Massnahme umgesetzt ist. Fristen sind Richtwerte ab Kenntnis. Die Zuordnung zu Standards dient der Orientierung.</p>", false);
  }

  // ------------------------------------------------------------ DNS & Mail
  function mailTable(r, rules, onlyChecked) {
    var mail = r.mail;
    if (!mail) return "";
    var f = r.findings, errs = mail.errors || [];
    function row(name, key, prefixes, detail) {
      var w = worst(f, prefixes, rules);
      var st = errs.indexOf(key) >= 0 ? naBadge("nicht prüfbar") : (w ? badge(w, rules) : okBadge());
      return "<tr><td>" + esc(name) + "</td><td>" + st + "</td><td class='mono wrap'>" + detail + "</td></tr>";
    }
    var hasMx = (mail.mx || []).length && !mail.null_mx;
    var dm = mail.dmarc || {}, keys = (mail.dkim && mail.dkim.keys) || [];
    var rows = [
      "<tr><td>MX</td><td>" + (errs.indexOf("mx") >= 0 ? naBadge("nicht prüfbar") : hasMx ? okBadge() : naBadge("kein Mail")) + "</td><td class='mono wrap'>" + esc((mail.mx || []).join(", ") || "keine MX-Records") + "</td></tr>",
      row("SPF", "spf", ["spf_"], esc((mail.spf && mail.spf.records || []).join(" | ") || "fehlt") + (mail.spf && mail.spf.lookups ? " <span class='muted'>(" + esc(mail.spf.lookups) + " Lookups)</span>" : "")),
      row("DMARC", "dmarc", ["dmarc_"], esc((dm.records || []).join(" | ") || "fehlt") + (dm.inherited_from ? " <span class='muted'>(geerbt von " + esc(dm.inherited_from) + ")</span>" : "")),
      hasMx ? row("DKIM", "dkim", ["dkim_"], esc(keys.length ? keys.map(function (k) { return k.selector + (k.type === "ed25519" ? " (Ed25519)" : k.bits ? " (" + k.bits + " Bit)" : ""); }).join(", ") : "unter gängigen Selektoren nicht gefunden")) : "",
      hasMx ? row("MTA-STS", "mta_sts", ["mta_sts"], esc(mail.mta_sts && mail.mta_sts.txt ? mail.mta_sts.txt + (mail.mta_sts.mode ? " (mode: " + mail.mta_sts.mode + ")" : "") : "fehlt")) : "",
      hasMx ? row("TLS-RPT", "tlsrpt", ["tlsrpt"], esc(mail.tlsrpt || "fehlt")) : "",
      row("CAA", "caa", ["caa_"], esc((mail.caa || []).join(" | ") || "fehlt")),
      "<tr><td>DNSSEC</td><td>" + (mail.dnssec === null || mail.dnssec === undefined ? naBadge("nicht prüfbar") : (mail.dnssec ? okBadge() : badge(worst(f, ["dnssec_"], rules) || "low", rules))) + "</td><td>" + (mail.dnssec ? "DS-Record vorhanden" : mail.dnssec === false ? "kein DS-Record" : "") + "</td></tr>",
      row("Nameserver", "ns", ["ns_single", "ns_same_network", "zone_transfer"], esc((mail.ns || []).join(", ")) +
        (r.axfr ? " <span class='muted'>(Zonentransfer: " + esc(Object.keys(r.axfr).filter(function (n) { return r.axfr[n].allowed; }).length ? "erlaubt" : "verweigert") + ")</span>" : "")),
      (mail.mx_ptr || []).length ? "<tr><td>Reverse-DNS MX</td><td>" + (worst(f, ["mx_no_ptr"], rules) ? badge(worst(f, ["mx_no_ptr"], rules), rules) : okBadge()) + "</td><td class='mono wrap'>" +
        esc(mail.mx_ptr.map(function (m) { return m.host + (m.ptr === false ? " (kein PTR)" : m.ptr ? " (PTR ok)" : " (nicht prüfbar)"); }).join(", ")) + "</td></tr>" : "",
      hasMx && !(onlyChecked && !Object.keys(r.smtp || {}).length) ? "<tr><td>Transport (STARTTLS)</td><td>" + (Object.keys(r.smtp || {}).length ? (worst(f, ["smtp_"], rules) ? badge(worst(f, ["smtp_"], rules), rules) : okBadge()) : naBadge("lokal prüfen")) +
        "</td><td class='mono wrap'>" + (Object.keys(r.smtp || {}).length ? esc(Object.keys(r.smtp).sort().map(function (m) {
          var x = r.smtp[m]; return m + ": " + (x.starttls ? (x.version || "STARTTLS") + (x.verified === false ? ", Zertifikat ungültig" : "") : "kein STARTTLS");
        }).join(" | ")) : "<span class='muted'>Port 25 ist im Browser nicht erreichbar. Der lokale Befehl prüft das.</span>") + "</td></tr>" : ""
    ].join("");
    return table(["Prüfung", "Status", "Detail"], rows);
  }
  function renderMail(r, rules) {
    var html = mailTable(r, rules);
    return html && section("mail", "DNS & E-Mail-Sicherheit", html, false);
  }

  // ------------------------------------------------------------ Assets, Hosting, Drittanbieter, ähnliche Domains
  function renderAssets(r, rules) {
    var hosts = r.hosts || [], ipHosts = {};
    hosts.forEach(function (h) { (h.ips || []).forEach(function (ip) { (ipHosts[ip] = ipHosts[ip] || []).push(h.name); }); });
    var hostRows = hosts.map(function (h) {
      return "<tr><td class='mono'>" + fav(h.name) + esc(h.name) + "</td><td class='mono'>" + esc((h.ips || []).join(", ")) + "</td><td>" +
        esc(h.provider || "") + (h.cname && h.cname.length ? "<div class='muted small mono'>" + esc(h.cname.join(" → ")) + "</div>" : "") +
        "</td><td class='small'>" + esc((h.sources || []).join(", ")) + "</td></tr>";
    }).join("");
    var cves = r.cves || {}, active = (r.active && r.active.hosts) || {};
    var ips = Object.keys(r.ips || {}), hosting = r.hosting || {};
    Object.keys(active).forEach(function (ip) { if (ips.indexOf(ip) < 0) ips.push(ip); });
    ips.sort();
    var ipRows = ips.map(function (ip) {
      var rec = (r.ips || {})[ip] || { ports: [], tags: [], vulns: [] };
      var ports = (rec.ports || []).slice();
      (active[ip] || []).forEach(function (s) { if (ports.indexOf(s.port) < 0) ports.push(s.port); });
      ports.sort(function (a, b) { return a - b; });
      var portHtml = ports.map(function (p) {
        var pr = rules.ports[String(p)], soft = hosting[ip] && ((rules.hosting || {}).ports || {})[String(p)];
        return '<span class="port ' + (pr ? "p-" + cls(soft || pr.severity) : "p-unknown") + '" title="' + esc(pr ? pr.service : "unbekannt") + '">' + esc(p) + "</span>";
      }).join(" ");
      var kev = (rec.vulns || []).filter(function (c) { return cves[c] && cves[c].kev; }).length;
      var vulnTxt = (rec.vulns || []).length ? (esc(rec.vulns.length) + (kev ? ' <span class="sev sev-high">' + kev + " KEV</span>" : "")) : "";
      var names = ipHosts[ip] || rec.hostnames || [], a = rec.asn;
      var flags = [rec.cdn ? "CDN, nicht bewertet" : "", !rec.cdn && rec.shared ? "geteilte IP, nicht bewertet" : "", hosting[ip] ? "vermutlich " + hosting[ip] : "", rec.manual ? "manuell ergänzt" : "", rec.blocklisted ? "auf Blockliste" : ""].filter(Boolean);
      return "<tr" + (rec.cdn ? " class='cdn'" : "") + "><td class='mono'>" + esc(ip) + (flags.length ? "<div class='small muted'>" + esc(flags.join(", ")) + "</div>" : "") +
        "</td><td class='small mono'>" + esc(names.slice(0, 4).join(", ")) + (names.length > 4 ? " +" + (names.length - 4) : "") +
        "</td><td class='small'>" + (a ? esc(a.name || "AS" + a.asn) + "<div class='muted'>AS" + esc(a.asn) + " · " + esc(a.cc) + "</div>" : "") +
        "</td><td>" + (portHtml || "<span class='muted'>" + (rec.source === "Fehler" ? "Abfrage fehlgeschlagen" : "keine Daten") + "</span>") + "</td><td class='small'>" +
        esc((rec.tags || []).join(", ")) + "</td><td>" + vulnTxt + "</td></tr>";
    }).join("");
    var dang = (r.dangling || []).map(function (d) {
      return "<tr><td class='mono'>" + esc(d.name) + "</td><td class='mono'>" + esc(d.cname) + "</td><td>" + esc(d.provider || "") + "</td><td>" + (d.takeover ? "<span class='bad'>Takeover möglich</span>" : "verwaist") + "</td></tr>";
    }).join("");
    var body = "<h3>Hosts (" + hosts.length + ")</h3>" + table(["Host", "IPv4", "Anbieter / CNAME", "Quelle"], hostRows) +
      "<h3>IP-Adressen (" + ips.length + ")</h3>" + table(["IP", "Hosts", "Netzbetreiber", "Offene Ports", "Tags", "CVEs"], ipRows) +
      "<p class='small muted'>Portfarben: rot kritisch, orange hoch, gelb mittel, blau tief, grau erwartet oder unbekannt.</p>" +
      (dang ? "<h3>Verwaiste DNS-Einträge (" + r.dangling.length + ")</h3>" + table(["Name", "CNAME-Ziel", "Anbieter", "Bewertung"], dang) : "");
    return section("assets", "Asset-Inventar", body, false);
  }

  // ------------------------------------------------------------ Offene Ports je Server: was ist das, ist es gefährlich
  function hostsByIp(r) {
    var out = {};
    (r.hosts || []).forEach(function (h) { (h.ips || []).forEach(function (ip) { (out[ip] = out[ip] || []).push(h.name); }); });
    return out;
  }
  function portRows(ports, products, hosted, rules) {
    var help = rules.port_help || {}, why = help.why || {}, order = rules.severity_order.concat(["check", "unknown", "ok"]);
    order.splice(order.indexOf("info"), 1); order.push("info");
    return ports.map(function (p) {
      var k = String(p), pr = rules.ports[k], other = (help.other || {})[k], soft = pr && hosted && ((rules.hosting || {}).ports || {})[k];
      return { port: p, product: products[k] || "", level: soft || (pr ? pr.severity : other ? other.danger : "unknown"),
               service: pr ? pr.service : other ? other.service : "Unbekannter Dienst", what: pr ? (help.what || {})[k] : other ? other.what : help.unknown,
               why: soft ? why.hosting : pr ? why[pr.group] : why[other ? other.danger : "unknown"] };
    }).sort(function (a, b) { return order.indexOf(a.level) - order.indexOf(b.level) || a.port - b.port; });
  }
  // Daten für den Reiter und für das PDF: je Server die Ports, dazu Adressen ohne Ergebnis
  function portServers(r, rules) {
    var active = (r.active && r.active.hosts) || {}, hosting = r.hosting || {}, hosts = hostsByIp(r);
    var total = 0, none = [], failed = [], list = [];
    Object.keys(r.ips || {}).concat(Object.keys(active)).filter(function (ip, i, all) { return all.indexOf(ip) === i; }).forEach(function (ip) {
      var rec = (r.ips || {})[ip] || {}, seen = {}, products = {};
      (rec.ports || []).forEach(function (p) { seen[parseInt(p, 10)] = true; });
      (rec.services || []).concat(active[ip] || []).forEach(function (s) {
        var label = [s.product, s.version].filter(Boolean).join(" ");
        if (label) products[String(s.port)] = label;
      });
      (active[ip] || []).forEach(function (s) { seen[parseInt(s.port, 10)] = true; });
      var ports = Object.keys(seen).map(Number).filter(function (p) { return p > 0; });
      if (!ports.length) { (rec.source === "Fehler" ? failed : none).push(ip); return; }
      total += ports.length;
      list.push({ ip: ip, rec: rec, rows: portRows(ports, products, hosting[ip], rules), names: hosts[ip] || rec.hostnames || [] });
    });
    var order = rules.severity_order;
    function rank(x) { var i = order.indexOf(x.rows[0].level); return i < 0 ? order.length : i; }
    list.sort(function (a, b) { return rank(a) - rank(b) || b.rows.length - a.rows.length || (a.ip < b.ip ? -1 : 1); });
    list.forEach(function (x) {
      x.note = x.rec.cdn ? "CDN, gehört einem Anbieter und zählt nicht zur Note" : hosting[x.ip] ? "vermutlich " + hosting[x.ip] + ", gehört dem Hoster" :
        x.rec.shared && !x.rec.manual ? "geteilte Adresse, gehört einem Anbieter" : "";
      var n = {};
      x.rows.forEach(function (p) { n[p.level] = (n[p.level] || 0) + 1; });
      var sum = order.filter(function (s) { return n[s] && s !== "info"; }).map(function (s) { return n[s] + " " + rules.severity_labels[s].toLowerCase(); });
      if (n.check || n.unknown) sum.push(((n.check || 0) + (n.unknown || 0)) + " abzuklären");
      x.sum = x.rows.length + (x.rows.length === 1 ? " offener Port" : " offene Ports") + (sum.length ? ": " + sum.join(", ") : ", nichts Auffälliges");
    });
    return { list: list, none: none.sort(), failed: failed.sort(), total: total };
  }
  function portClass(level) { return level === "check" || level === "unknown" ? "na" : level === "info" ? "ok" : level; }
  function renderPorts(r, rules, messages) {
    var danger = (rules.port_help || {}).danger || {}, data = portServers(r, rules), list = data.list, none = data.none, failed = data.failed;
    if (!list.length && !none.length && !failed.length) return { html: "", total: 0 };
    var body = "<p class='small muted'>Alle offenen Ports, die Shodan oder die eigene Prüfung gefunden hat, die gefährlichsten zuerst. Shodan-Daten können Tage bis Wochen alt sein.</p>" + list.map(function (x) {
      return "<div class='srv'><h3><span class='mono'>" + esc(x.ip) + "</span> <span class='muted small'>" + esc(x.names.slice(0, 4).join(", ")) + (x.names.length > 4 ? " +" + (x.names.length - 4) : "") + "</span></h3>" +
        "<p class='small'>" + esc(x.sum) + (x.note ? " <span class='muted'>(" + esc(x.note) + ")</span>" : "") + "</p>" + messageLink(messages, x.ip) +
        table(["Port", "Was ist das?", "Gefährlich?"], x.rows.map(function (p) {
          return "<tr><td class='mono'><b>" + esc(p.port) + "</b></td><td><b>" + esc(p.service) + "</b>" + (p.product ? " <span class='muted small'>" + esc(p.product) + "</span>" : "") + "<div class='small'>" + esc(p.what || "") +
            "</div></td><td><span class='sev sev-" + cls(portClass(p.level)) + "'>" + esc(danger[p.level] || p.level) + "</span><div class='small'>" + esc(p.why || "") + "</div></td></tr>";
        }).join("")) + "</div>";
    }).join("");
    if (none.length) body += "<p class='small muted'><b>Keine offenen Ports bekannt:</b> " + esc(none.join(", ")) + "</p>";
    if (failed.length) body += "<p class='small muted'><b>Abfrage fehlgeschlagen:</b> " + esc(failed.join(", ")) + "</p>";
    return { html: section("ports", "Offene Ports (" + data.total + ")", body, true), total: data.total };
  }

  // ------------------------------------------------------------ Schwachstellen je Server: worum geht es, wie ernst ist es
  function softwareOf(cpes, help) {
    var out = [];
    (cpes || []).forEach(function (cpe) {
      var p = String(cpe).replace(/^cpe:(2\.3:|\/)/, "").split(":"), key = p[1] + ":" + p[2], version = (/^\d[\w.]*/.exec(p[3] || "") || [""])[0];
      if (!p[2]) return;
      var known = (help.software || []).filter(function (s) { return new RegExp(s[0]).test(key); })[0], name = known ? known[1] : p[2].replace(/_/g, " ");
      if (out.some(function (s) { return s.name === name && (s.version || !version); })) return;
      out = out.filter(function (s) { return s.name !== name; });
      out.push({ name: name, version: version, match: new RegExp(known ? known[2] : name.replace(/[^a-z0-9 ]/gi, "."), "i") });
    });
    return out;
  }
  // Beginnt die Paketversion mit genau dieser Version? 8.0 passt zu 8.0p1-26.el8, aber nicht zu 8.01 oder 8.0.1
  function sameVersion(pkg, version) { return !!version && pkg.indexOf(version) === 0 && !/^[.\d]/.test(pkg.slice(version.length)); }
  function cveRow(id, x, software, help) {
    var text = String(x.summary || ""), made = String(x.vendor || "") + " " + String(x.product || "");
    var sw = software.filter(function (s) { return s.match.test(made); })[0] || software.filter(function (s) { return s.match.test(text); })[0] || null, num = function (v) { return typeof v === "number" ? v : null; };
    var cvss = num(x.cvss), epss = num(x.epss), effect = (help.effects || []).filter(function (e) { return new RegExp(e[0], "i").test(text); })[0];
    var fixed = sw ? (Array.isArray(x.fixed) ? x.fixed : []).filter(function (f) { return sameVersion(String(f).split(": ")[1] || "", sw.version); })[0] : null;
    var level = x.kev ? "kev" : x.disputed ? "disputed" : fixed ? "fixed" : help.client && new RegExp(help.client, "i").test(text) ? "client" :
      cvss === null && epss === null ? "unknown" : cvss >= help.first_cvss || epss >= help.first_epss ? "first" : cvss >= help.check_cvss ? "check" : "low";
    return { id: id, sw: sw, level: level, cvss: cvss, epss: epss, text: text, ransomware: x.ransomware, fixed: fixed, vendor: x.vendor, product: x.product, vector: x.vector,
      affected: x.affected, added: x.kev_added, published: x.published, title: effect ? effect[1] : (help.cwe || {})[x.cwe] || help.other };
  }
  // Daten für den Reiter und für das PDF: je Server die CVEs mit Einschätzung, die dringendsten zuerst
  function cveServers(r, rules) {
    var help = rules.cve_help, cves = r.cves || {}, hosting = r.hosting || {}, all = {};
    if (!help) return { list: [], total: 0 };
    var order = ["kev", "first", "check", "low", "unknown", "fixed", "client", "disputed"];
    var hosts = hostsByIp(r), list = [];
    Object.keys(r.ips || {}).forEach(function (ip) {
      var rec = r.ips[ip], sw = softwareOf(rec.cpes, help);
      if (rec.cdn || !(rec.vulns || []).length) return;
      var rows = rec.vulns.map(function (id) { all[id] = true; return cveRow(id, cves[id] || {}, sw, help); }).sort(function (a, b) {
        return order.indexOf(a.level) - order.indexOf(b.level) || (b.epss || 0) - (a.epss || 0) || (b.cvss || 0) - (a.cvss || 0) || (a.id < b.id ? 1 : -1);
      });
      list.push({ ip: ip, rec: rec, rows: rows, names: hosts[ip] || rec.hostnames || [] });
    });
    list.sort(function (a, b) { return order.indexOf(a.rows[0].level) - order.indexOf(b.rows[0].level) || b.rows.length - a.rows.length || (a.ip < b.ip ? -1 : 1); });
    list.forEach(function (x) {
      var n = {}, seen = {};
      x.rows.forEach(function (c) { n[c.level] = (n[c.level] || 0) + 1; if (c.sw) seen[c.sw.name] = c.sw; });
      x.note = hosting[x.ip] ? "vermutlich " + hosting[x.ip] + ", Updates macht der Hoster" : x.rec.shared && !x.rec.manual ? "geteilte Adresse, Updates macht der Anbieter" : "";
      x.sum = x.rows.length + (x.rows.length === 1 ? " mögliche Schwachstelle: " : " mögliche Schwachstellen: ") +
        order.filter(function (l) { return n[l]; }).map(function (l) { return n[l] + " " + help.levels[l].label.charAt(0).toLowerCase() + help.levels[l].label.slice(1); }).join(", ");
      x.backports = (help.backports || []).filter(function (b) { return seen[b[0]] && sameVersion(seen[b[0]].version, b[1]); });
    });
    return { list: list, total: Object.keys(all).length };
  }
  function cveWhy(x, level) { return level.why + (x.fixed ? " " + x.fixed + "." : "") + (x.level === "kev" && x.ransomware ? " Auch durch Ransomware-Gruppen." : ""); }
  function cveNumbers(x) {
    var pct = x.epss === null ? "" : percent(x.epss);
    return [x.cvss !== null ? "CVSS " + x.cvss.toFixed(1) + " von 10" : "", pct ? "Angriff in 30 Tagen: " + pct : ""].filter(Boolean).join(" · ");
  }
  function backportHint(b) {
    return "<p class='reco small'><b>" + esc(b[0] + " " + b[1]) + "</b> ist auch die Version von " + esc(b[2]) + ". Dort werden Lücken geschlossen, ohne dass sich die Versionsnummer ändert. Ein Teil der Liste kann also längst behoben sein. Beim Betreiber nachfragen, ob Updates automatisch eingespielt werden.</p>";
  }
  function renderCves(r, rules, messages) {
    var help = rules.cve_help, data = cveServers(r, rules), SHOW = 12, head = ["CVE", "Worum geht es?", "Wie ernst?"];
    if (!data.list.length) return { html: "", total: 0 };
    function row(x) {
      var l = help.levels[x.level];
      var link = /^CVE-\d+-\d+$/.test(x.id) ? "<a href='https://www.cve.org/CVERecord?id=" + x.id + "' target='_blank' rel='noopener'>" + x.id + "</a>" : esc(x.id);
      return "<tr><td class='mono small'>" + link + "</td><td><b>" + esc(x.title) + "</b>" + (x.sw ? " <span class='muted small'>" + esc(x.sw.name + " " + x.sw.version) + "</span>" : "") +
        (x.text ? "<div class='small muted' lang='en'>" + esc(x.text) + (x.text.length >= 300 ? " …" : "") + "</div>" : "") + "</td><td><span class='sev sev-" + cls(l.sev) + "'>" + esc(l.label) + "</span><div class='small'>" +
        esc(cveWhy(x, l)) + "</div><div class='small muted'>" + esc(cveNumbers(x)) + "</div></td></tr>";
    }
    var body = "<p class='small muted'>Shodan leitet diese Liste nur aus der erkannten Software-Version ab. Bestätigt ist keine der Schwachstellen. Die dringendsten stehen zuoberst.</p>" + data.list.map(function (x) {
      return "<div class='srv cve'><h3><span class='mono'>" + esc(x.ip) + "</span> <span class='muted small'>" + esc(x.names.slice(0, 4).join(", ")) + (x.names.length > 4 ? " +" + (x.names.length - 4) : "") + "</span></h3>" +
        "<p class='small'>" + esc(x.sum) + (x.note ? " <span class='muted'>(" + esc(x.note) + ")</span>" : "") + "</p>" + messageLink(messages, x.ip) + x.backports.map(backportHint).join("") + table(head, x.rows.slice(0, SHOW).map(row).join("")) +
        (x.rows.length > SHOW ? "<details class='more-rows'><summary>" + (x.rows.length - SHOW) + " weitere anzeigen</summary>" + table(head, x.rows.slice(SHOW).map(row).join("")) + "</details>" : "") + "</div>";
    }).join("");
    return { html: section("cves", "Mögliche Schwachstellen (" + data.total + ")", body, true), total: data.total };
  }

  // ------------------------------------------------------------ Nachricht an den Hoster: Fragen je Server, fertig zum Kopieren
  function hostMessages(r, rules) {
    var t = rules.host_message, help = rules.cve_help, hosting = r.hosting || {}, active = (r.active && r.active.hosts) || {}, hosts = hostsByIp(r), m = r.meta, out = [];
    if (!t || !help) return out;
    var viaProvider = {}, own = {};
    (r.hosts || []).forEach(function (h) { (h.ips || []).forEach(function (ip) { (h.provider ? viaProvider : own)[ip] = true; }); });
    function fill(text, v) { return text.replace(/\{(\w+)\}/g, function (all, k) { return v[k] === undefined ? all : v[k]; }); }
    function few(list, max) { return list.slice(0, max).join(", ") + (list.length > max ? " und " + (list.length - max) + " weitere" : ""); }
    function marked(id) { return r.findings.some(function (f) { return f.id === id && f.triage; }); }
    Object.keys(r.ips || {}).concat(Object.keys(active)).filter(function (ip, i, all) { return all.indexOf(ip) === i; }).forEach(function (ip) {
      var rec = (r.ips || {})[ip] || {}, names = hosts[ip] || [], hosted = !!hosting[ip], ask = [];
      // Bei CDN und SaaS-Anbietern (z. B. Microsoft 365) gibt es keinen Hoster, der solche Fragen beantwortet
      if (rec.cdn || (viaProvider[ip] && !own[ip] && !rec.manual && !active[ip])) return;
      var hits = {};
      r.findings.forEach(function (f) {
        var on = f.triage ? [] : f.assets.map(function (a) { return a.asset; }).filter(function (a) { return a === ip || names.indexOf(a) >= 0; });
        if (on.length) hits[f.id] = on;
      });
      // Auf geteilten Adressen stecken Alarmzeichen in einem Sammel-Finding
      if (hits.third_party_exposed && rec.blocklisted) hits.ip_blocklisted = [ip];
      if (hits.third_party_exposed && (rec.tags || []).some(function (x) { return rules.tags[x] === "host_compromised"; })) hits.host_compromised = [ip];
      function askFindings(list) {
        list.forEach(function (q) {
          var assets = [];
          Object.keys(hits).forEach(function (id) { if (new RegExp(q[0]).test(id)) hits[id].forEach(function (a) { if (assets.indexOf(a) < 0) assets.push(a); }); });
          if (assets.length) ask.push(fill(q[1], { ip: ip, assets: few(assets, 4) }));
        });
      }
      askFindings(t.alarms);

      var ports = {}, groups = t.ports.map(function () { return []; });
      (rec.ports || []).concat((active[ip] || []).map(function (s) { return s.port; })).forEach(function (p) { if (parseInt(p, 10) > 0) ports[parseInt(p, 10)] = true; });
      portRows(Object.keys(ports).map(Number), {}, hosting[ip], rules).forEach(function (p) {
        var pr = rules.ports[String(p.port)], key = pr ? pr.group : p.level;
        if (["critical", "high", "medium", "unknown"].indexOf(p.level) < 0 || marked("port_" + p.port)) return;
        if (hosted && (rules.hosting.panel_ports.indexOf(p.port) >= 0 || t.hosting_skip.indexOf(key) >= 0)) return;     // gehört beim Hosting zum Angebot
        for (var i = 0; i < t.ports.length; i++) {
          if (new RegExp(t.ports[i][0]).test(key) || t.ports[i][0] === "^" + p.port + "$") { groups[i].push("Port " + p.port + (pr ? " (" + p.service.replace(/ \(.*\)$/, "") + ")" : "")); return; }
        }
      });
      groups.forEach(function (g, i) { if (g.length) ask.push(fill(t.ports[i][1], { ports: few(g, 8) })); });

      var vf = r.findings.filter(function (f) { return /^vuln_/.test(f.id) && f.assets.some(function (a) { return a.asset === ip; }); });
      if (!vf.length || vf.some(function (f) { return !f.triage; })) {
        var known = softwareOf(rec.cpes, help), order = ["kev", "first", "check"], software = [];
        var open = (rec.vulns || []).map(function (id) { return cveRow(id, (r.cves || {})[id] || {}, known, help); })
          .filter(function (c) { return ["fixed", "client", "disputed"].indexOf(c.level) < 0; });
        open.forEach(function (c) { var s = c.sw && (c.sw.name + " " + c.sw.version).trim(); if (s && software.indexOf(s) < 0) software.push(s); });
        var top = open.filter(function (c) { return order.indexOf(c.level) >= 0; }).sort(function (a, b) {
          return order.indexOf(a.level) - order.indexOf(b.level) || (b.epss || 0) - (a.epss || 0) || (b.cvss || 0) - (a.cvss || 0);
        }).map(function (c) { return c.id + (c.level === "kev" ? " (" + t.cves.kev + ")" : ""); });
        if (open.length) {
          ask.push(fill(t.cves.ask, { software: software.length ? few(software, 5) : "die Software auf dem Server" }) +
            (top.length ? " " + fill(t.cves.list, { cves: few(top, 5) }) : "") + " " + t.cves.backport);
        }
      }
      askFindings(t.findings);
      if (!ask.length) return;
      var v = { domain: m.domain, ip: ip, names: names.length ? few(names, 3) : m.domain, date: m.finished || m.started ? " vom " + fmtDate(m.finished || m.started, true) : "" };
      out.push({ ip: ip, hosted: hosted, names: names, count: ask.length, label: hosted ? "Nachricht an den Hoster" : "Nachricht an den Betreiber",
        text: "Betreff: " + fill(t.subject, v) + "\n\n" + fill(t.intro, v) + "\n\n" + ask.map(function (q, i) { return (i + 1) + ". " + q; }).join("\n\n") + "\n\n" + fill(t.outro, v) });
    });
    return out.sort(function (a, b) { return b.count - a.count || (a.ip < b.ip ? -1 : 1); });
  }
  function messageLink(messages, ip) {
    var x = (messages || []).filter(function (y) { return y.ip === ip; })[0];
    return x ? "<p><button type='button' class='btn secondary small' data-goto='plan' data-message='" + esc(x.ip) + "'>" + esc(x.label) + "</button></p>" : "";
  }
  function renderMessages(messages) {
    if (!messages.length) return "";
    var body = "<p class='small muted'>Fertige Fragen aus diesem Scan, für den Support deines Hosters oder deinen IT-Betreuer. Text bei Bedarf anpassen, Namen ergänzen, kopieren und selbst verschicken. Die Seite verschickt nichts.</p>" + messages.map(function (x, i) {
      return "<details class='letter' data-letter='" + esc(x.ip) + "'" + (i ? "" : " open") + "><summary><span class='mono'>" + esc(x.ip) + "</span> <span class='muted small'>" + esc(x.names.slice(0, 3).join(", ")) + " · " + x.count + (x.count === 1 ? " Frage" : " Fragen") + "</span></summary>" +
        "<textarea spellcheck='false' aria-label='" + esc(x.label + " für " + x.ip) + "' rows='" + Math.min(30, x.text.split("\n").reduce(function (n, l) { return n + Math.ceil((l.length || 1) / 95); }, 1)) + "'>" + esc(x.text) + "</textarea>" +
        "<button type='button' class='btn small' data-copy-letter>Nachricht kopieren</button></details>";
    }).join("");
    return section("message", messages.every(function (x) { return x.hosted; }) ? "Nachricht an den Hoster" : "Nachricht an Hoster oder Betreiber", body, true);
  }
  function copyLetter(b) {
    var box = b.parentNode.querySelector("textarea"), label = "Nachricht kopieren";
    function done(ok) { b.textContent = ok ? "Kopiert" : "Text ist markiert, bitte von Hand kopieren"; setTimeout(function () { b.textContent = label; }, ok ? 1500 : 4000); }
    function byHand() {                               // z. B. gespeicherter Report ohne Zugriff auf die Zwischenablage
      box.focus(); box.select();
      try { done(document.execCommand("copy")); } catch (e) { done(false); }
    }
    if (root.navigator && root.navigator.clipboard) root.navigator.clipboard.writeText(box.value).then(function () { done(true); }, byHand); else byHand();
  }

  function renderVendors(r) {
    var v = r.vendors || [], groups = {};
    Object.keys(r.ips || {}).forEach(function (ip) {
      var a = r.ips[ip].asn;
      if (!a) return;
      var k = (a.name || "AS" + a.asn) + "|" + a.cc;
      (groups[k] = groups[k] || { name: a.name || "AS" + a.asn, cc: a.cc, asn: a.asn, n: 0 }).n++;
    });
    var g = Object.keys(groups).map(function (k) { return groups[k]; }).sort(function (a, b) { return b.n - a.n; });
    if (!v.length && !g.length) return "";
    var total = g.reduce(function (s, x) { return s + x.n; }, 0), cc = {};
    g.forEach(function (x) { cc[x.cc] = (cc[x.cc] || 0) + x.n; });
    var ccTxt = Object.keys(cc).sort(function (a, b) { return cc[b] - cc[a]; }).map(function (c) { return c + " " + cc[c]; }).join(" · ");
    var body = "";
    if (g.length) {
      body += "<h3>Hosting und Netzbetreiber</h3>" + table(["Netzbetreiber", "AS", "Land des Netzes", "IP-Adressen", "Anteil"], g.map(function (x) {
        return "<tr><td>" + esc(x.name) + "</td><td>AS" + esc(x.asn) + "</td><td>" + esc(x.cc) + "</td><td>" + x.n + "</td><td>" + Math.round(100 * x.n / total) + " %</td></tr>";
      }).join("")) + "<p class='small muted'>Länder: " + esc(ccTxt) + ". Das Land bezeichnet die Registrierung des IP-Netzes, nicht den tatsächlichen Serverstandort.</p>";
    }
    if (v.length) {
      body += "<h3>Erkannte Drittanbieter (" + v.length + ")</h3>" + table(["Anbieter", "Bereich", "Nachweis"], v.map(function (x) {
        return "<tr><td>" + esc(x.name) + "</td><td>" + esc(x.category) + "</td><td class='small mono wrap'>" + esc((x.evidence || []).join("; ")) + "</td></tr>";
      }).join("")) + "<p class='small muted'>Aus öffentlichen DNS-Einträgen abgeleitet (MX, SPF, Nameserver, Verifikations-Einträge, CNAME). Zeigt Abhängigkeiten von Unterlieferanten und wird nicht bewertet.</p>";
    }
    return section("vendors", "Hosting & Drittanbieter", body, false);
  }

  // ------------------------------------------------------------ Datenlecks, Blacklists, Cloud-Speicher
  function renderSources(r, rules) {
    var rep = r.reputation, cfg = rules.sources || {}, words = cfg.data_classes || {}, total = 0, body = "", groups = [];
    if (!rep) return { html: "", total: 0, groups: [] };
    var OFF = "<p class='warn'>Diese Quelle hat nicht oder nur teilweise geantwortet. Das ist keine Entwarnung.</p>";
    function none(text) { return "<p>" + okBadge() + " " + text + "</p>"; }
    function link(url, text) { return "<a href='" + url + "' target='_blank' rel='noopener'>" + text + "</a>"; }

    var leaks = rep.breaches || {}, list = leaks.list || [];
    total += list.length;
    body = (leaks.ok ? "" : OFF) + (list.length ? table(["Datenleck", "Wann", "Betroffene Konten", "Gestohlene Daten"], list.map(function (b) {
      return "<tr><td><b>" + esc(b.name) + "</b>" + (b.verified ? "" : " <span class='muted small'>nicht bestätigt</span>") + "</td><td>" + (b.date ? fmtDate(b.date, true) : "unbekannt") + "</td><td>" + esc(Number(b.count).toLocaleString("de-CH")) +
        "</td><td class='small'>" + esc((b.classes || []).map(function (c) { return words[c] || c; }).join(", ")) + "</td></tr>";
    }).join("")) : leaks.ok ? none("Kein öffentlich bekanntes Datenleck bei dieser Domain.") : "") +
      "<p class='small muted'>Quelle: " + link("https://haveibeenpwned.com", "Have I Been Pwned") + ". Hier steht nur, ob der Dienst dieser Domain selbst gehackt wurde. Ob Mitarbeitende mit ihrer Firmenadresse in fremden Lecks stehen, sieht nur der Besitzer der Domain, nach einer Bestätigung unter " +
      link("https://haveibeenpwned.com/DomainSearch", "haveibeenpwned.com/DomainSearch") + ".</p>";
    groups.push(["leaks", "Datenlecks (" + list.length + ")", body]);

    var m = rep.mail || {}, ips = m.ips || [], d = rep.domains || {}, own = d.own || [], look = d.lookalikes || [], hits = ips.filter(function (x) { return x.lists.length; }).length;
    total += hits + own.length + look.length;
    body = "<h3>Mailserver</h3>" + (!ips.length ? "<p class='muted'>Keine eigenen Adressen für den Mailversand gefunden. Mails laufen vermutlich über einen Anbieter, dessen Adressen hier nicht zählen.</p>" : !m.ok ? OFF :
      table(["Adresse", "Rolle", "Gelistet bei"], ips.map(function (x) {
        return "<tr><td class='mono'>" + esc(x.ip) + "</td><td class='small'>" + esc(x.why) + "</td><td>" + (x.lists.length ? "<span class='bad'>" + esc(x.lists.join(", ")) + "</span>" : "<span class='ok'>nirgends</span>") + "</td></tr>";
      }).join("")) + "<p class='small muted'>Geprüft auf " + esc((m.zones || []).join(", ")) + "." + ((m.dead || []).length ? " Keine brauchbare Antwort von " + esc(m.dead.join(", ")) + "." : "") + "</p>") +
      "<h3>Domain und Subdomains</h3>" + (!d.ok ? OFF : own.length ? "<p><span class='bad'>Auf einer Liste für Schadsoftware, Phishing oder Betrug:</span> <span class='mono'>" + esc(own.join(", ")) + "</span></p>" : none("Kein Name dieser Domain steht auf der Liste für Schadsoftware und Phishing.")) +
      (look.length ? "<p><span class='bad'>Ähnliche Domains auf dieser Liste:</span> <span class='mono'>" + esc(look.join(", ")) + "</span></p>" : "") +
      "<p class='small muted'>Quelle: " + link("https://github.com/hagezi/dns-blocklists", "HaGeZi Threat Intelligence Feeds") + ", täglich aktualisiert.</p>";
    groups.push(["blacklists", "Blacklists (" + (hits + own.length + look.length) + ")", body]);

    var c = rep.buckets || {}, found = c.found || [], NAMES = { gcs: "Google Cloud Storage", s3: "AWS S3", azure: "Azure Blob Storage" };
    total += found.filter(function (b) { return (b.access || []).length; }).length;
    function weight(b) { return (b.access || []).length ? (b.own ? 0 : 1) : 2; }
    body = (c.ok ? "" : OFF) + (found.length ? table(["Name", "Anbieter", "Gehört zur Domain?", "Öffentlich zugänglich?"], found.slice().sort(function (a, b) { return weight(a) - weight(b); }).map(function (b) {
      var a = b.access;
      return "<tr><td class='mono'>" + esc(b.name) + "</td><td>" + esc(NAMES[b.kind] || b.kind) + "</td><td>" + (b.own ? "ja" : "<span class='muted'>Name geraten, unbestätigt</span>") + "</td><td>" + (a === null || a === undefined ? "<span class='muted'>nicht prüfbar</span>" :
        !a.length ? "<span class='ok'>nein</span>" : "<span class='bad'>" + esc(a.map(function (x) { return x === "write" ? "jeder darf hochladen" : "Dateiliste für alle sichtbar"; }).join(", ")) + "</span>") + "</td></tr>";
    }).join("")) : c.ok ? none("Kein Cloud-Speicher mit passendem Namen gefunden.") : "") +
      "<p class='small muted'>Getestet wurden " + esc(c.checked || 0) + " naheliegende Namen bei Google, AWS und Azure. Dateien wurden nicht gelesen, und Speicher mit anderen Namen bleiben unentdeckt. " +
      (r.meta.mode === "standard" || r.meta.mode === "active" ? "Bei Azure ist nur sichtbar, ob es ein Konto mit diesem Namen gibt." : "Bei AWS und Azure ist nur sichtbar, ob es den Namen gibt. AWS-Speicher in der Region us-east-1 fehlen.") + "</p>";
    groups.push(["buckets", "Cloud-Speicher (" + found.length + ")", body]);
    return { html: groups.map(function (g) { return section(g[0], g[1], g[2], true); }).join(""), total: total, groups: groups };
  }

  function renderLookalikes(r) {
    var la = r.lookalikes, listed = ((r.reputation || {}).domains || {}).lookalikes || [];
    if (!la) return "";
    var rows = (la.found || []).map(function (x) {
      return "<tr><td class='mono'>" + fav(x.domain) + esc(x.domain) + "</td><td>" + (x.mx ? "<span class='bad'>ja</span>" : "nein") + "</td><td class='mono small'>" + esc((x.ips || []).join(", ")) +
        "</td><td>" + (listed.indexOf(x.domain) >= 0 ? "<span class='bad'>auf Schadsoftware-Liste</span>" : x.same_ns ? "<span class='ok'>identische Nameserver, evtl. eigene Domain</span>" : "manuell prüfen") + "</td></tr>";
    }).join("");
    return section("lookalikes", "Ähnliche Domains (" + (la.found || []).length + " von " + esc(la.checked) + " Varianten registriert)",
      (rows ? table(["Domain", "Mailserver", "IP", "Einschätzung"], rows) : "<p class='muted'>Keine der geprüften Varianten ist registriert.</p>") +
      "<p class='small muted'>Geprüft werden Tippfehler-Varianten, ähnliche Zeichen und andere Endungen. Eine registrierte Domain ist nicht automatisch bösartig.</p>", false);
  }

  // ------------------------------------------------------------ TLS & Web
  function tlsTables(r) {
    var tls = r.tls || {}, web = r.web || {}, proxied = {};
    r.findings.forEach(function (f) { if (f.id === "tls_interception") f.assets.forEach(function (a) { proxied[a.asset] = true; }); });
    var hosts = Object.keys(tls).sort();
    if (!hosts.length && !Object.keys(web).length) return "";
    function yn(v, good) {
      if (v === null || v === undefined) return "<span class='muted'>?</span>";
      return "<span class='" + (v === good ? "ok" : "bad") + "'>" + (v ? "ja" : "nein") + "</span>";
    }
    var rows = hosts.map(function (h) {
      var t = tls[h], c = t.cert || {}, p = t.protocols || {};
      var valid = proxied[h] ? "<span class='muted'>Proxy (SSL-Inspection)</span>" :
        t.verified === true ? "<span class='ok'>gültig</span>" : t.verified === false ? "<span class='bad'>" + esc(t.verify_error || "ungültig") + "</span>" : "<span class='muted'>?</span>";
      var days = c.days_left !== undefined && c.days_left !== null ? (c.days_left < 30 ? "<span class='bad'>" + esc(c.days_left) + " Tage</span>" : esc(c.days_left) + " Tage") : "";
      return "<tr><td class='mono'>" + esc(h) + "</td><td>" + esc(t.version || "") + "</td><td>" + valid + "</td><td class='small'>" + esc(c.issuer || "") +
        "</td><td>" + days + "</td><td class='small'>" + esc((c.key_type || "") + " " + (c.key_bits || "")) + "</td>" +
        (proxied[h] ? "<td class='muted' colspan='3'>nicht aussagekräftig</td></tr>" :
        "<td>" + yn(p["TLSv1.0"], false) + "</td><td>" + yn(p["TLSv1.1"], false) + "</td><td>" + yn(p["TLSv1.3"], true) + "</td></tr>");
    }).join("");
    var hdr = ["strict-transport-security", "content-security-policy", "x-frame-options", "x-content-type-options", "referrer-policy"];
    var webRows = Object.keys(web).sort().map(function (h) {
      var w = web[h], hd = w.headers || {};
      var redir = w.http ? (w.http.redirects_https ? "<span class='ok'>ja</span>" : "<span class='bad'>nein (" + esc(w.http.status) + ")</span>") : "<span class='muted'>kein HTTP</span>";
      var cells = hdr.map(function (k) {
        if (!w.https || !w.same_site) return "<td class='muted'>-</td>";
        var ok = k === "x-frame-options" ? (hd[k] || (hd["content-security-policy"] || "").toLowerCase().indexOf("frame-ancestors") >= 0) : hd[k];
        return "<td>" + (ok ? "<span class='ok'>✓</span>" : "<span class='bad'>✗</span>") + "</td>";
      }).join("");
      return "<tr><td class='mono'>" + esc(h) + "</td><td>" + (w.https ? esc(w.status) : "<span class='bad'>kein HTTPS</span>") +
        (w.https && !w.same_site ? "<div class='small muted'>leitet weiter auf " + esc(w.final_url) + "</div>" : "") + "</td><td>" + redir + "</td>" + cells +
        "<td class='small mono'>" + esc(hd.server || "") + "</td></tr>";
    }).join("");
    var body = (rows ? "<h3>TLS</h3>" + table(["Host", "Protokoll", "Zertifikat", "Aussteller", "Gültig noch", "Schlüssel", "TLS 1.0", "TLS 1.1", "TLS 1.3"], rows) : "") +
      (webRows ? "<h3>HTTP</h3>" + table(["Host", "HTTPS", "HTTP→HTTPS", "HSTS", "CSP", "XFO", "XCTO", "Referrer", "Server"], webRows) : "");
    return body;
  }
  function renderTls(r) {
    var html = tlsTables(r);
    return html && section("tlsweb", "TLS & Web", html, false);
  }

  function renderMethod(r, rules) {
    var m = r.meta;
    var src = Object.keys(m.sources || {}).map(function (k) {
      var v = String(m.sources[k]);
      return "<tr><td>" + esc(k) + "</td><td class='" + (/^ok/.test(v) ? "ok" : "bad") + "'>" + esc(v) + "</td></tr>";
    }).join("");
    var notes = (m.notes || []).map(function (n) { return "<li>" + esc(n) + "</li>"; }).join("");
    var glossary = Object.keys(rules.glossary || {}).map(function (k) { return "<tr><td><b>" + esc(k) + "</b></td><td>" + esc(rules.glossary[k]) + "</td></tr>"; }).join("");
    var body = table(["Quelle", "Status"], src) + (notes ? "<h3>Hinweise</h3><ul>" + notes + "</ul>" : "") +
      "<h3>Methodik</h3><p class='small'>Hosts stammen aus Certificate-Transparency-Logs, gängigen Subdomain-Namen und MX-Records. " +
      "Offene Ports, Tags und mögliche CVEs stammen aus Shodan (InternetDB oder Host-API). KEV, EPSS und CVSS stammen aus dem CISA-KEV-Katalog, von FIRST und aus der offiziellen CVE-Liste. Datenlecks stammen von Have I Been Pwned (CC BY 4.0), Blacklists aus öffentlichen DNSBL und den HaGeZi Threat Intelligence Feeds. " +
      "IPs von CDNs, geteilte Hosting-IPs und IPs von SaaS-Anbietern werden aufgeführt, aber nicht bewertet. TLS und HTTP werden mit normalen Client-Verbindungen geprüft. " +
      "Score je Kategorie: 100 × e^(−Punkte/100). Punkte je Finding nach Schweregrad (kritisch 40, hoch 20, mittel 8, tief 3), gewichtet mit dem Anteil betroffener Systeme (Faktor 0.5 bis 1.5), damit grosse und kleine Organisationen vergleichbar bleiben. " +
      "Gesamtnote: gewichteter Mittelwert der geprüften Kategorien. Kritische und hohe Findings werden nie abgeschwächt (Faktor mindestens 1). Eine Note gibt es erst ab drei geprüften Kategorien. " +
      "Obergrenzen für bestätigte Findings: hoch höchstens B, kritisch höchstens D, offen erreichbarer Fernzugriff, Datenbanken oder OT-Protokolle höchstens F. " +
      "Datenbanken und FTP auf erkanntem Shared Hosting zählen nur als «Mittel», weil dort der Hoster zuständig ist. " +
      "Nicht verifizierte Findings (vermutete Schwachstellen, möglicher Subdomain-Takeover, Blocklisten-Eintrag) lösen diese Obergrenzen nicht aus. Ausnahme: eine mögliche KEV-Schwachstelle begrenzt die Note auf C.</p>" +
      (glossary ? "<h3>Begriffe</h3>" + table(["Begriff", "Bedeutung"], glossary) : "") +
      "<p class='small muted'>Erstellt mit exposure-check " + esc(m.version || "") + ". Automatisierte Aussensicht, kein Penetrationstest. Vertraulich behandeln.</p>";
    return section("method", "Quellen, Methodik & Begriffe", body, false);
  }

  // ------------------------------------------------------------ Verdrahtung
  function showTab(el, id, focus) {
    var tab = el.querySelector('.rtab[data-tab="' + id + '"]');
    if (!tab) return;
    el.__ecTab = id;
    el.querySelectorAll(".rtab").forEach(function (t) { var on = t === tab; t.setAttribute("aria-selected", on); t.tabIndex = on ? 0 : -1; });
    el.querySelectorAll(".rpanel").forEach(function (p) { p.hidden = p.getAttribute("data-panel") !== id; });
    if (focus) tab.focus();
    var nav = el.querySelector(".rtabs");          // Reiterleiste ins Bild holen, falls weiter unten gelesen wurde
    if (nav && nav.getBoundingClientRect().top < 0 && nav.scrollIntoView) nav.scrollIntoView({ block: "start" });
  }
  function wire(el) {
    el.addEventListener("keydown", function (ev) {
      var t = ev.target.closest && ev.target.closest(".rtab");
      if (!t || ["ArrowLeft", "ArrowRight", "Home", "End"].indexOf(ev.key) < 0) return;
      var all = Array.prototype.slice.call(el.querySelectorAll(".rtab")), i = all.indexOf(t);
      i = ev.key === "Home" ? 0 : ev.key === "End" ? all.length - 1 : (i + (ev.key === "ArrowRight" ? 1 : -1) + all.length) % all.length;
      ev.preventDefault(); showTab(el, all[i].getAttribute("data-tab"), true);
    });
    el.addEventListener("click", function (ev) {
      var tb = ev.target.closest(".rtab");
      if (tb && el.contains(tb)) { showTab(el, tb.getAttribute("data-tab")); return; }
      var go = ev.target.closest("[data-goto]"), cp = ev.target.closest("[data-compare]");
      if (go) {
        showTab(el, go.getAttribute("data-goto"), true);
        var ip = go.getAttribute("data-message"), box = ip && el.querySelector('[data-letter="' + ip + '"]');
        if (box) { box.open = true; (el.querySelectorAll("[data-letter]")[0] === box ? el.querySelector("#message") : box).scrollIntoView({ block: "start" }); }
        return;
      }
      var cl = ev.target.closest("[data-copy-letter]");
      if (cl) { copyLetter(cl); return; }
      if (cp) { if ((el.__ecOpts || {}).onCompare) el.__ecOpts.onCompare(cp.getAttribute("data-compare")); return; }
      var b = ev.target.closest("[data-filter],[data-expand]");
      if (!b || !el.contains(b)) return;
      if (b.hasAttribute("data-expand")) {
        var op = b.getAttribute("data-expand") === "1";
        el.querySelectorAll(".finding").forEach(function (d) { if (d.style.display !== "none") d.open = op; });
        b.setAttribute("data-expand", op ? "0" : "1");
        b.textContent = op ? "Alle zuklappen" : "Alle aufklappen";
        return;
      }
      var f = b.getAttribute("data-filter");
      el.querySelectorAll(".filters .chip[data-filter]").forEach(function (c) { c.classList.toggle("active", c.getAttribute("data-filter") === f); });
      el.querySelectorAll(".finding").forEach(function (d) { d.style.display = f === "all" || d.getAttribute("data-sev") === f ? "" : "none"; });
      var sec = el.querySelector("#findings");
      if (b.classList.contains("count")) showTab(el, "findings");
      if (sec) { sec.open = true; if (b.classList.contains("count")) sec.scrollIntoView({ behavior: "smooth", block: "start" }); }
    });
    el.addEventListener("change", function (ev) {
      var t = ev.target, o = el.__ecOpts || {};
      var id = t.getAttribute && (t.getAttribute("data-triage") || t.getAttribute("data-note"));
      if (!id || !o.onTriage) return;
      var sel = el.querySelector('select[data-triage="' + id + '"]'), note = el.querySelector('input[data-note="' + id + '"]');
      o.onTriage(id, sel ? sel.value : "", note ? note.value : "");
    });
  }

  function render(result, rules, el, opts) {
    opts = opts || {};
    var openIds = {}, messages = hostMessages(result, rules), portList = renderPorts(result, rules, messages), cveList = renderCves(result, rules, messages), srcList = renderSources(result, rules);
    el.querySelectorAll("details.finding[open] select[data-triage]").forEach(function (s) { openIds[s.getAttribute("data-triage")] = true; });
    el.__ecOpts = opts;
    // Statt einer langen Seite: Note oben, darunter Reiter. Der gewählte Reiter bleibt beim Neuzeichnen derselben Domain stehen.
    if (el.__ecDomain !== result.meta.domain) { el.__ecDomain = result.meta.domain; el.__ecTab = "overview"; }
    if (opts.tab) el.__ecTab = opts.tab;
    var act = actionable(result), tabs = [
      ["overview", "Übersicht", null, renderSummary(result, rules, opts, messages) + renderLimits(result)],
      ["findings", "Findings", result.findings.length, renderFindings(result, rules, opts)],
      ["ports", "Ports", portList.total, portList.html],
      ["cves", "Schwachstellen", cveList.total, cveList.html],
      ["plan", "Massnahmen", act.length, renderPlan(result, rules) + renderMessages(messages)],
      ["mail", "DNS & Mail", null, renderMail(result, rules)],
      ["sources", "Lecks", srcList.total, srcList.html],
      ["inventory", "Assets", (result.hosts || []).length, renderAssets(result, rules) + renderVendors(result) + renderLookalikes(result) + renderRelated(result) + renderTls(result)],
      ["history", "Verlauf", opts.diff ? opts.diff.total : null, renderHistory(result, rules, opts)],
      ["method", "Methodik", null, renderMethod(result, rules)]
    ].filter(function (t) { return t[3]; });
    if (!tabs.some(function (t) { return t[0] === el.__ecTab; })) el.__ecTab = "overview";
    el.innerHTML = renderHeader(result, rules, opts) +
      '<nav class="rtabs" role="tablist" aria-label="Bereiche des Reports">' + tabs.map(function (t) {
        var on = t[0] === el.__ecTab;
        return '<button type="button" class="rtab" role="tab" id="rtab-' + t[0] + '" data-tab="' + t[0] + '" aria-controls="tab-' + t[0] + '" aria-selected="' + on + '" tabindex="' + (on ? 0 : -1) + '">' +
          '<span class="rtab-top">' + icon(t[0]) + (t[2] !== null ? ' <span class="rtab-n">' + esc(t[2]) + "</span>" : "") + "</span>" +
          '<span class="rtab-t">' + esc(t[1]) + "</span></button>";
      }).join("") + "</nav>" +
      tabs.map(function (t) {
        return '<div class="rpanel" role="tabpanel" id="tab-' + t[0] + '" data-panel="' + t[0] + '" aria-labelledby="rtab-' + t[0] + '"' + (t[0] === el.__ecTab ? "" : " hidden") + ">" + t[3] + "</div>";
      }).join("");
    // In einem Reiter ist alles aufgeklappt, nur Assets bleibt als Liste zum Aufklappen
    el.querySelectorAll(".rpanel:not([data-panel=inventory]) > details.section").forEach(function (d) { d.open = true; });
    var inv = el.querySelector(".rpanel[data-panel=inventory] > details.section");
    if (inv) inv.open = true;
    el.querySelectorAll("[data-w]").forEach(function (s) { s.style.width = s.getAttribute("data-w") + "%"; });
    Object.keys(openIds).forEach(function (id) {
      var s = el.querySelector('select[data-triage="' + id + '"]');
      if (s) s.closest("details").open = true;
    });
    if (!el.__ecWired) { wire(el); el.__ecWired = true; }
    if (!root.__ecPrint && root.addEventListener) {
      root.__ecPrint = true;
      root.addEventListener("beforeprint", function () {
        document.querySelectorAll("details").forEach(function (d) { d.open = true; });
        document.querySelectorAll(".finding").forEach(function (d) { d.style.display = ""; });
      });
    }
  }

  // ------------------------------------------------------------ Exporte (CSV, Markdown)
  function csvCell(v) {
    v = String(v === null || v === undefined ? "" : v);
    if (/^[=+\-@\t\r]/.test(v)) v = "'" + v;            // keine Formelausführung in Excel
    return '"' + v.replace(/"/g, '""') + '"';
  }
  function toCsv(result, rules) {
    var head = ["Domain", "Schweregrad", "Kategorie", "Finding", "Asset", "Nachweis", "Empfehlung", "Aufwand", "Frist", "Status", "Begründung", "Verifiziert", "Bezug", "Priorität", "Asset-Wert", "Wirkung"];
    var av = (rules.asset_value || {}).labels || {};
    var lines = [head.map(csvCell).join(";")];
    result.findings.forEach(function (f) {
      f.assets.forEach(function (a) {
        lines.push([result.meta.domain, rules.severity_labels[f.severity], (rules.categories[f.category] || {}).label, f.title, a.asset, a.evidence,
          f.recommendation, effortLabel(f, rules), slaLabel(f), f.triage ? TRIAGE_LABELS[f.triage] : "Offen", f.note || "",
          f.confirmed === false ? "nein" : "ja", refsText(f, rules, "; "), f.priority ? "P" + f.priority : "", av[a.value] || "", f.gain || 0].map(csvCell).join(";"));
      });
    });
    return "\ufeff" + lines.join("\r\n") + "\r\n";
  }
  function md(v) { return String(v === null || v === undefined ? "" : v).replace(/[\r\n]+/g, " ").replace(/[\\<>*_`\[\]#|]/g, "\\$&").slice(0, 300); }
  function toMarkdown(result, rules) {
    var s = result.score, m = result.meta, all = actionable(result), out = [];
    var act = all.filter(function (f) { return f.severity !== "low"; });
    function due(f) {
      var d = Number(f.sla_days);
      if (!(d > 0)) return "";
      var t = new Date(m.finished || m.started || Date.now());
      t.setDate(t.getDate() + d);
      return isNaN(t) ? "" : t.toLocaleDateString("de-CH");
    }
    out.push("# Externe Sicherheitsprüfung: " + md(m.domain), "");
    out.push("Von: [Name, Firma]  ", "Bezug: [Vertrag oder Auftrag]  ", "Stand: " + fmtDate(m.finished || m.started), "");
    out.push("Wir haben die von aussen sichtbare Angriffsfläche automatisiert geprüft, ohne Zugangsdaten und ohne aktive Tests. Das Ergebnis ist ein Indikator, kein Penetrationstest.", "");
    out.push(s.grade ? "**Note " + s.grade + " (" + s.overall + " von 100)" + (s.preliminary ? ", vorläufig" : "") + ".** " + ((rules.grade_text || {})[s.grade] || "") : "**Keine Note:** zu wenige Kategorien prüfbar.");
    out.push("", "## Punkte mit Handlungsbedarf", "");
    if (!act.length) out.push("Keine Punkte mit mittlerem oder höherem Schweregrad.");
    act.forEach(function (f, i) {
      out.push((i + 1) + ". **" + md(f.title) + "** (" + rules.severity_labels[f.severity] + (f.confirmed === false ? ", bitte verifizieren" : "") + ")");
      out.push("   - Betroffen: " + f.assets.slice(0, 5).map(function (a) { return md(a.asset); }).join(", ") + (f.assets.length > 5 ? " und " + (f.assets.length - 5) + " weitere" : ""));
      out.push("   - Empfehlung: " + md(f.recommendation));
      if (due(f)) out.push("   - Rückmeldung oder Behebung bis: " + due(f));
    });
    var low = all.length - act.length;
    if (low) out.push("", "Dazu kommen " + low + " Punkte mit tiefem Schweregrad (Details in der beiliegenden CSV-Liste).");
    out.push("", "## Rückfragen", "", "- Sind die genannten Systeme korrekt zugeordnet und noch in Betrieb?", "- Welche Punkte sind bereits bekannt oder bewusst akzeptiert?",
      "- Bis wann können die Massnahmen umgesetzt werden?", "", "Hinweis: Ports und Schwachstellen stammen aus öffentlichen Scan-Daten und können veraltet sein. Bitte vor Massnahmen verifizieren.", "");
    return out.join("\n");
  }

  // Sicherheitsfragebogen für den Lieferanten: Rückfragen zu den Beobachtungen plus feste Grundfragen
  function toQuestionnaire(result, rules) {
    var q = rules.questionnaire || { by_finding: [], baseline: [] }, m = result.meta, out = [], seen = {}, n = 0;
    out.push("# Sicherheitsfragebogen: " + md(m.domain), "");
    out.push("Von: [Name, Firma]  ", "An: [Lieferant, Ansprechperson]  ", "Stand der Aussenprüfung: " + fmtDate(m.finished || m.started) + "  ", "Rückmeldung bis: [Datum]", "");
    out.push("Bitte beantworten Sie die Fragen kurz und legen Sie, wo vorhanden, einen Nachweis bei. Teil A bezieht sich auf Beobachtungen aus einer automatisierten Prüfung öffentlicher Quellen. Diese können veraltet oder falsch zugeordnet sein: Bitte korrigieren Sie uns in diesem Fall.", "");
    out.push("## Teil A: Rückfragen zu Beobachtungen", "");
    byPriority(actionable(result)).filter(function (f) { return f.severity !== "low"; }).forEach(function (f) {
      var hit = null;
      for (var i = 0; i < q.by_finding.length && !hit; i++) if (new RegExp(q.by_finding[i][0]).test(f.id)) hit = q.by_finding[i];
      if (!hit) return;
      var assets = f.assets.slice(0, 4).map(function (a) { return md(a.asset); }).join(", ") + (f.assets.length > 4 ? " und " + (f.assets.length - 4) + " weitere" : "");
      var key = hit[0] + "|" + assets;
      if (seen[key]) return;
      seen[key] = true; n++;
      out.push("**A" + n + ". " + hit[1].replace("{assets}", assets) + "**  ", "Beobachtung: " + md(f.title) + " (" + rules.severity_labels[f.severity] + (f.confirmed === false ? ", nicht verifiziert" : "") + ")  ", "Antwort:  ", "Nachweis:", "");
    });
    if (!n) out.push("Keine Rückfragen: Die Prüfung ergab keine Beobachtungen mit mittlerem oder höherem Schweregrad.", "");
    out.push("## Teil B: Grundfragen", "");
    q.baseline.forEach(function (text, i) { out.push("**B" + (i + 1) + ". " + text + "**  ", "Antwort:  ", "Nachweis:", ""); });
    out.push("Hinweis: Dieser Fragebogen ist eine Vorlage. Er ersetzt weder eine vertragliche Sicherheitsvereinbarung noch ein Audit.", "");
    return out.join("\n");
  }

  // Bausteine für das PDF (pdf.js)
  var parts = { cls: cls, helpOf: helpOf, steps: steps, cveCards: cveCards, gradeNotes: gradeNotes, table: table, badge: badge, actionable: actionable, byPriority: byPriority, refsText: refsText, effortLabel: effortLabel, slaLabel: slaLabel,
    portServers: portServers, portClass: portClass, cveServers: cveServers, cveWhy: cveWhy, cveNumbers: cveNumbers, backportHint: backportHint, mailTable: mailTable, tlsTables: tlsTables, renderSources: renderSources,
    groupCount: groupCount, DIFF_GROUPS: DIFF_GROUPS, MODE_LABELS: MODE_LABELS, TRIAGE_LABELS: TRIAGE_LABELS };

  root.ECRender = { render: render, parts: parts, esc: esc, icon: icon, fav: fav, toCsv: toCsv, toMarkdown: toMarkdown, toQuestionnaire: toQuestionnaire, csvCell: csvCell, fmtDate: fmtDate, GRADE_COLORS: GRADE_COLORS };
})(typeof self !== "undefined" ? self : this);
