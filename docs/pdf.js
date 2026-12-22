/* exposure-check PDF-Report zum Weitergeben. Baut vor dem Drucken ein eigenes Dokument (Deckblatt, Zusammenfassung,
 * Massnahmen, Details) in #ec-print. Am Bildschirm bleibt es unsichtbar, im Druck ersetzt es die Seite (pdf.css).
 * Läuft in der Weboberfläche und in exportierten HTML-Reports. Keine Inline-Styles (CSP), Grafiken sind SVG.
 */
(function (root) {
  "use strict";

  var R = root.ECRender, P = R.parts, esc = R.esc;
  var MAX_ASSETS = 10, MAX_CVES = 8, MAX_CHANGES = 25, MAX_HOSTS = 120;

  // Logo: kantiges e als Schutzwall mit Lücke, das Quadrat ist die offene Stelle (auch in assets/logo.svg und im Seitenkopf)
  var LOGO = '<path d="M5.25 16h21.5v-5.75l-5.75-6H11l-5.75 6v11.5l5.75 6h7" fill="none" stroke="#3ee6d2" stroke-width="4.5"/><path d="M22.4 22H29v6.6h-6.6z" fill="#ffc83d"/>';

  function day(iso) { return R.fmtDate(iso, true); }
  function plural(n, one, many) { return n + " " + (n === 1 ? one : many); }
  function sev(level, text) { return '<span class="px-sev px-' + P.cls(level) + '">' + esc(text) + "</span>"; }
  function chapter(id, title, lead, body) {
    return { id: id, title: title, html: '<section class="px-chapter" id="px-' + id + '"><h2>' + esc(title) + "</h2>" + (lead ? '<p class="px-lead">' + lead + "</p>" : "") + body + "</section>" };
  }
  function cut(list, max) { return { shown: list.slice(0, max), rest: Math.max(0, list.length - max) }; }

  // ------------------------------------------------------------ Grafiken
  function ring(s) {
    var r = 52, c = 2 * Math.PI * r, pct = s.grade ? Math.max(0, Math.min(100, Number(s.overall) || 0)) / 100 : 0;
    return '<svg class="px-ring g-' + P.cls(s.grade || "na") + '" viewBox="0 0 120 120"><circle cx="60" cy="60" r="' + r + '" class="px-ring-bg"/>' +
      (pct ? '<circle cx="60" cy="60" r="' + r + '" class="px-ring-fg" stroke-dasharray="' + (c * pct).toFixed(1) + " " + c.toFixed(1) + '" transform="rotate(-90 60 60)"/>' : "") +
      '<text x="60" y="' + (s.grade ? 68 : 70) + '" class="px-ring-grade">' + esc(s.grade || "?") + '</text><text x="60" y="86" class="px-ring-score">' + (s.grade ? esc(s.overall) + " von 100" : "keine Note") + "</text></svg>";
  }
  function bar(score, grade) {
    var w = Math.max(0, Math.min(100, Number(score) || 0));
    return '<svg class="px-bar g-' + P.cls(grade || "na") + '" viewBox="0 0 100 3" preserveAspectRatio="none"><rect width="100" height="3" class="px-bar-bg"/><rect width="' + w + '" height="3" class="px-bar-fg"/></svg>';
  }
  // Punkt-Weltkarte der Bühne als Motiv auf dem Deckblatt, mit den Ländern der gefundenen Netze
  function world(r) {
    var W = root.ECWorld;
    if (!W) return "";
    var d = "", pts = {};
    W.rows.forEach(function (hex, y) {
      for (var x = 0; x < W.w; x++) if (parseInt(hex.charAt(x >> 2), 16) >> (3 - (x & 3)) & 1) d += "M" + x + ".5 " + y + ".5h0";
    });
    Object.keys(r.ips || {}).forEach(function (ip) {
      var a = r.ips[ip].asn, c = a && W.cc[a.cc];
      if (c) pts[a.cc] = [(c[0] + 180) / 360 * W.w, (W.latTop - c[1]) / (W.latTop - W.latBottom) * W.h];
    });
    return '<svg class="px-world" viewBox="-1 -1 ' + (W.w + 2) + " " + (W.h + 2) + '"><path d="' + d + '"/>' + Object.keys(pts).map(function (k) {
      var x = pts[k][0].toFixed(1), y = pts[k][1].toFixed(1);
      return '<circle class="px-halo" cx="' + x + '" cy="' + y + '" r="3"/><circle class="px-dot" cx="' + x + '" cy="' + y + '" r="1"/>';
    }).join("") + "</svg>";
  }
  function chart(entries, current) {
    var w = 520, h = 130, l = 26, t = 12, b = 22, n = entries.length;
    function X(i) { return l + 24 + i * (w - l - 52) / (n - 1); }
    function Y(v) { return t + (100 - v) * (h - t - b) / 100; }
    var grid = [0, 50, 100].map(function (v) { return '<path class="px-grid" d="M' + l + " " + Y(v) + "H" + w + '"/><text class="px-axis" x="0" y="' + (Y(v) + 3) + '">' + v + "</text>"; }).join("");
    var pts = entries.map(function (e, i) { return { x: X(i).toFixed(1), y: Y(e.score).toFixed(1), e: e }; });
    return '<svg class="px-chart" viewBox="0 0 ' + w + " " + h + '">' + grid + '<polyline class="px-line" points="' + pts.map(function (p) { return p.x + "," + p.y; }).join(" ") + '"/>' + pts.map(function (p, i) {
      return '<circle class="g-' + P.cls(p.e.grade) + (p.e.t === current ? " px-now" : "") + '" cx="' + p.x + '" cy="' + p.y + '" r="4"/><text class="px-val" x="' + p.x + '" y="' + (p.y < 28 ? +p.y + 16 : p.y - 8) + '">' + esc(p.e.grade) + " " + esc(p.e.score) + "</text>" +
        (n < 8 || i % 2 === (n - 1) % 2 ? '<text class="px-axis px-mid" x="' + p.x + '" y="' + (h - 6) + '">' + day(p.e.t) + "</text>" : "");
    }).join("") + "</svg>";
  }

  // ------------------------------------------------------------ Deckblatt
  function cover(r, o, chapters) {
    var m = r.meta, s = r.score, len = String(m.domain).length;
    var countries = Object.keys(r.ips || {}).map(function (ip) { return (r.ips[ip].asn || {}).cc; }).filter(function (x, i, all) { return x && all.indexOf(x) === i; }).sort();
    function fact(k, v) { return v ? "<div><dt>" + k + "</dt><dd>" + esc(v) + "</dd></div>" : ""; }
    return '<section class="px-cover">' + world(r) +
      '<p class="px-brand"><svg viewBox="0 0 32 32">' + LOGO + '</svg>exposure-check</p>' +
      '<div class="px-title"><div><p class="px-kicker">Externer Exposure-Report' + (s.preliminary ? " · vorläufig" : "") + '</p><h1 class="' + (len > 34 ? "px-xlong" : len > 20 ? "px-long" : "") + '">' + esc(m.domain) + "</h1>" +
      '<p class="px-sub">Was Angreifer von aussen sehen, wie ernst es ist und was zuerst zu tun ist.</p></div>' + ring(s) + "</div>" +
      '<dl class="px-facts">' + fact("Stand", R.fmtDate(m.finished || m.started)) + fact("Erstellt für", o.forWhom) + fact("Erstellt von", o.by) + fact("Umfang der Prüfung", P.MODE_LABELS[m.mode] || m.mode) +
      fact("Geprüft", plural((r.hosts || []).length, "Host", "Hosts") + ", " + plural(Object.keys(r.ips || {}).length, "IP-Adresse", "IP-Adressen")) + fact("Länder der IP-Netze", countries.join(", ")) + "</dl>" +
      '<nav class="px-toc"><h2>Inhalt</h2><ol>' + chapters.map(function (c) { return '<li><a href="#px-' + c.id + '">' + esc(c.title) + "</a></li>"; }).join("") + "</ol></nav>" +
      '<p class="px-conf"><b>Vertraulich.</b> Automatisierte Aussensicht, kein Penetrationstest.</p></section>';
  }

  // ------------------------------------------------------------ Zusammenfassung
  function overview(r, rules, o, act) {
    var s = r.score, rw = s.ransomware, quick = act.filter(function (f) { return f.effort === "S"; }).slice(0, 4);
    var counts = '<div class="px-counts">' + rules.severity_order.map(function (k) {
      return '<div class="px-' + k + (s.counts[k] ? "" : " px-zero") + '"><b>' + esc(s.counts[k] || 0) + "</b><span>" + esc(rules.severity_labels[k]) + "</span></div>";
    }).join("") + "</div>";
    var cats = Object.keys(s.categories).map(function (k) {
      var c = s.categories[k], none = c.score === null;
      return '<div class="px-cat"><span>' + esc(c.label) + "</span>" + bar(c.score, c.grade) + (none ? '<span class="px-dim">nicht geprüft</span>' : '<span><b class="g-' + P.cls(c.grade) + '">' + esc(c.grade) + "</b> " + esc(c.score) + "</span>") + "</div>";
    }).join("");
    var top = act.slice(0, 3).map(function (f) {
      return "<li>" + sev(f.severity, rules.severity_labels[f.severity]) + "<div><h4>" + esc(f.title) + "</h4><p>" + esc(f.recommendation) + '</p><p class="px-dim">Betroffen: ' + assetNames(f, 3) + "</p></div></li>";
    }).join("");
    var body = '<div class="px-verdict g-' + P.cls(s.grade || "na") + '"><b>' + esc(s.grade || "?") + "</b><div><h3>" + (s.grade ? esc((rules.grade_text || {})[s.grade] || "") : "Zu wenige Bereiche sind prüfbar für eine Note.") + "</h3><p>" +
      (s.grade ? esc(s.overall) + " von 100 Punkten. " : "") + "Bewertet wird nur, was von aussen ohne Zugangsdaten sichtbar ist.</p></div></div>" + counts +
      '<div class="px-notes">' + P.gradeNotes(r) + "</div>" + '<div class="px-block"><h3>Note je Bereich</h3>' + cats + "</div>" +
      (top ? '<h3>Grösste Risiken</h3><ol class="px-top">' + top + "</ol>" : "<p>Es wurden keine bewerteten Schwächen gefunden.</p>");
    if (quick.length) {
      body += '<div class="px-block"><h3>Schnell umsetzbar</h3><ul class="px-quick">' + quick.map(function (f) {
        return "<li>" + esc(f.title) + (f.gain ? ' <b class="px-plus">+' + esc(f.gain) + (f.gain === 1 ? " Punkt" : " Punkte") + "</b>" : "") + "</li>";
      }).join("") + "</ul></div>";
    }
    if (rw) {
      body += '<div class="px-block"><h3>Ransomware-Anfälligkeit: ' + esc(rw.level) + "</h3><p>" + (rw.index / 100).toFixed(2) + " auf einer Skala von 0 bis 1" + (rw.partial ? ", nur teilweise prüfbar" : "") + ". " +
        (rw.signals.length ? "Sichtbare Einfallstore: " + esc(rw.signals.slice(0, 4).map(function (x) { return x.label; }).join("; ")) + (rw.signals.length > 4 ? " und " + (rw.signals.length - 4) + " weitere" : "") + "." : "Von aussen sind keine typischen Einfallstore sichtbar.") +
        ' <span class="px-dim">Eigene Heuristik, keine Prognose.</span></p></div>';
    }
    return chapter("overview", "Auf einen Blick", "", body);
  }
  function assetNames(f, max) {
    var c = cut(f.assets, max);
    return c.shown.map(function (a) { return esc(a.asset); }).join(", ") + (c.rest ? " und " + c.rest + (c.rest === 1 ? " weiteres System" : " weitere") : "");
  }

  function plan(r, rules, act) {
    if (!act.length) return null;
    return chapter("plan", "Massnahmenplan", "Die Reihenfolge ergibt sich aus Schweregrad und Wert des betroffenen Systems. Wirkung heisst: So viele Punkte steigt der Score, wenn genau diese Massnahme umgesetzt ist. Fristen sind Richtwerte ab Kenntnis.",
      '<div class="px-plan">' + P.table(["Prio", "Massnahme", "Betroffen", "Aufwand", "Frist", "Wirkung"], act.map(function (f) {
        return '<tr><td><b>' + (f.priority ? "P" + esc(f.priority) : "") + "</b></td><td>" + sev(f.severity, rules.severity_labels[f.severity]) + " <b>" + esc(f.title) + "</b><p>" + esc(f.recommendation) + "</p></td><td>" + f.assets.length +
          "</td><td>" + esc(P.effortLabel(f, rules)) + "</td><td>" + esc(P.slaLabel(f)) + "</td><td>" + (f.gain ? "+" + esc(f.gain) : "") + "</td></tr>";
      }).join("")) + "</div>");
  }

  // ------------------------------------------------------------ Details
  function findings(r, rules, o) {
    var rated = [], low = [], info = [], marked = [];
    r.findings.forEach(function (f) { (f.triage ? marked : f.severity === "info" ? info : f.severity === "low" ? low : rated).push(f); });
    function meta(f, more) {
      return '<p class="px-dim">' + (more || []).concat([f.confirmed === false ? "Nicht bestätigt, bitte prüfen" : "", "Aufwand: " + esc(P.effortLabel(f, rules)), P.slaLabel(f) ? "Frist: " + esc(P.slaLabel(f)) : ""]).filter(Boolean).join(" · ") + "</p>";
    }
    function risk(h) { return h ? "<p><b>Was kann passieren?</b> " + h.risk + "</p>" : ""; }
    if (!r.findings.length) return null;
    var html = rated.map(function (f) {
      var c = cut(f.assets, MAX_ASSETS), refs = P.refsText(f, rules), h = P.helpOf(f, r, rules), cards = P.cveCards(f, r, rules);
      return '<article class="px-finding px-' + P.cls(f.severity) + '"><header>' + sev(f.severity, rules.severity_labels[f.severity]) + "<h3>" + esc(f.title) + '</h3><span class="px-dim">' + esc(((rules.categories || {})[f.category] || {}).label || f.category) + "</span></header>" +
        "<p>" + esc(f.description) + '</p>' + risk(h) + cards +
        '<div class="px-reco"><h4>So beheben</h4><p>' + esc(f.recommendation) + "</p>" + P.steps(h) + "</div>" + (h ? "<p><b>So kontrollieren:</b> " + h.check + "</p>" : "") +
        '<dl class="px-assets">' + c.shown.map(function (a) { return '<div><dt class="mono">' + esc(a.asset) + "</dt><dd>" + esc(a.evidence) + "</dd></div>"; }).join("") + "</dl>" +
        (c.rest ? '<p class="px-dim">Und ' + plural(c.rest, "weiteres System", "weitere Systeme") + ". Die ganze Liste steht in der CSV-Datei.</p>" : "") +
        meta(f) + (refs ? '<p class="px-dim">Bezug: ' + esc(refs) + "</p>" : "") + "</article>";
    }).join("");
    if (low.length) {
      html += (rated.length ? "<h3>Weitere Punkte mit tiefem Schweregrad</h3>" : "") + '<div class="px-low-list">' + P.table(["Finding", "Betroffen"], low.map(function (f) {
        return "<tr><td>" + sev(f.severity, rules.severity_labels[f.severity]) + " <b>" + esc(f.title) + "</b><p>" + esc(f.description) + "</p>" + risk(P.helpOf(f, r, rules)) + "<p><b>Empfehlung:</b> " + esc(f.recommendation) + "</p>" + meta(f) + '</td><td class="mono">' + assetNames(f, 5) + "</td></tr>";
      }).join("")) + "</div>";
    }
    if (!rated.length && !low.length) html = "<p>Es wurden keine offenen Schwächen gefunden.</p>";
    if (info.length) html += '<h3>Zur Information, ohne Einfluss auf die Note</h3><ul class="px-list">' + info.map(function (f) { return "<li><b>" + esc(f.title) + "</b>: " + assetNames(f, 5) + "</li>"; }).join("") + "</ul>";
    if (marked.length && o.internal) {
      html += "<h3>Bewusst markiert, nicht bewertet</h3>" + P.table(["Finding", "Status", "Begründung"], marked.map(function (f) {
        return "<tr><td><b>" + esc(f.title) + "</b></td><td>" + esc(P.TRIAGE_LABELS[f.triage] || f.triage) + "</td><td>" + esc(f.note || "") + "</td></tr>";
      }).join(""));
    }
    return chapter("findings", "Findings im Detail", "", html);
  }
  function server(x, body) {
    return '<div class="px-server' + (x.rows.length < 7 ? " px-block" : "") + '"><h3><span class="mono">' + esc(x.ip) + '</span> <span class="px-dim">' + esc(x.names.slice(0, 4).join(", ")) + (x.names.length > 4 ? " +" + (x.names.length - 4) : "") + "</span></h3><p>" + esc(x.sum) + (x.note ? ' <span class="px-dim">(' + esc(x.note) + ")</span>" : "") + "</p>" + body + "</div>";
  }
  function ports(r, rules) {
    var d = P.portServers(r, rules), danger = (rules.port_help || {}).danger || {};
    if (!d.list.length) return null;
    var html = d.list.map(function (x) {
      return server(x, '<div class="px-ports">' + P.table(["Port", "Was ist das?", "Gefährlich?"], x.rows.map(function (p) {
        return '<tr><td class="mono"><b>' + esc(p.port) + "</b></td><td><b>" + esc(p.service) + "</b>" + (p.product ? ' <span class="px-dim">' + esc(p.product) + "</span>" : "") + "<p>" + esc(p.what || "") + "</p></td><td>" + sev(P.portClass(p.level), danger[p.level] || p.level) + "<p>" + esc(p.why || "") + "</p></td></tr>";
      }).join("")) + "</div>");
    }).join("");
    if (d.none.length) html += '<p class="px-dim"><b>Keine offenen Ports bekannt:</b> ' + esc(d.none.join(", ")) + "</p>";
    if (d.failed.length) html += '<p class="px-dim"><b>Abfrage fehlgeschlagen:</b> ' + esc(d.failed.join(", ")) + "</p>";
    return chapter("ports", "Offene Ports", plural(d.total, "offener Port", "offene Ports") + " auf " + plural(d.list.length, "Server", "Servern") + ", die gefährlichsten zuerst. Die Daten stammen aus Shodan oder der eigenen Prüfung und können Tage bis Wochen alt sein.", html);
  }
  function cves(r, rules) {
    var d = P.cveServers(r, rules), help = rules.cve_help;
    if (!d.list.length) return null;
    return chapter("cves", "Mögliche Schwachstellen", plural(d.total, "CVE", "CVEs") + ", nur aus der erkannten Software-Version abgeleitet. <b>Bestätigt ist keine davon.</b>", d.list.map(function (x) {
      var c = cut(x.rows, MAX_CVES);
      var more = c.rest ? '<p class="px-dim">Hier stehen die dringendsten ' + MAX_CVES + ". " + plural(c.rest, "weitere", "weitere") + " mit gleicher oder geringerer Dringlichkeit " + (c.rest === 1 ? "steht" : "stehen") + " im HTML-Report.</p>" : "";
      return server(x, more + x.backports.map(P.backportHint).join("") + '<div class="px-cves">' + P.table(["CVE", "Worum geht es?", "Wie ernst?"], c.shown.map(function (v) {
        var l = help.levels[v.level], id = /^CVE-\d+-\d+$/.test(v.id) ? '<a href="https://www.cve.org/CVERecord?id=' + v.id + '">' + v.id + "</a>" : esc(v.id), text = v.text.length > 170 ? v.text.slice(0, 170).replace(/\s+\S*$/, "") + " …" : v.text;
        return '<tr><td class="mono">' + id + "</td><td><b>" + esc(v.title) + "</b>" + (v.sw ? ' <span class="px-dim">' + esc(v.sw.name + " " + v.sw.version) + "</span>" : "") + (text ? '<p class="px-dim" lang="en">' + esc(text) + "</p>" : "") +
          "</td><td>" + sev(l.sev, l.label) + "<p>" + esc(P.cveWhy(v, l)) + '</p><p class="px-dim">' + esc(P.cveNumbers(v)) + "</p></td></tr>";
      }).join("")) + "</div>");
    }).join(""));
  }
  function config(r, rules) {
    var mail = P.mailTable(r, rules, true), tls = P.tlsTables(r);
    if (!mail && !tls) return null;
    return chapter("config", tls ? "E-Mail, DNS und Verschlüsselung" : "E-Mail und DNS", "", (mail ? '<div class="px-mail">' + mail + "</div>" : "") + (tls ? '<div class="px-tls">' + tls + "</div>" : ""));
  }
  function sources(r, rules) {
    var g = P.renderSources(r, rules).groups;
    if (!g.length) return null;
    return chapter("sources", "Lecks, Blacklists und Cloud-Speicher", "Hinweise aus öffentlichen Listen. Was davon in die Note zählt, steht bei den Findings.", '<div class="px-sources">' + g.map(function (x) { return "<h3>" + esc(x[1]) + "</h3>" + x[2].replace(/<h3>(.*?)<\/h3>/g, "<h4>$1</h4>"); }).join("") + "</div>");
  }
  function systems(r) {
    var c = cut(r.hosts || [], MAX_HOSTS);
    if (!c.shown.length) return null;
    return chapter("systems", "Geprüfte Systeme", "Systeme von Anbietern (CDN, SaaS, geteilte Adressen) sind aufgeführt, zählen aber nicht zur Note.", '<div class="px-hosts">' + P.table(["Host", "IP-Adresse", "Anbieter"], c.shown.map(function (h) {
      return '<tr><td class="mono">' + esc(h.name) + '</td><td class="mono">' + esc((h.ips || []).join(", ")) + "</td><td>" + esc(h.provider || "") + "</td></tr>";
    }).join("")) + "</div>" + (c.rest ? '<p class="px-dim">Und ' + plural(c.rest, "weiterer Host", "weitere Hosts") + ".</p>" : ""));
  }

  // ------------------------------------------------------------ Verlauf
  function history(r, rules, o) {
    var h = o.history, d = o.diff, list = ((h && h.entries) || []).filter(function (e) { return e.grade && typeof e.score === "number"; }), html = "";
    if (!o.internal || (list.length < 2 && !d)) return null;
    if (list.length > 1) html += '<div class="px-block"><h3>Score der letzten Scans</h3>' + chart(list, h.current) + "</div>";
    if (d) {
      html += "<h3>Veränderung seit " + R.fmtDate(d.since) + "</h3><p>Note " + esc(d.from.grade || "?") + " " + esc(d.from.score) + " → " + esc(d.to.grade || "?") + " " + esc(d.to.score) + ". " +
        P.DIFF_GROUPS.map(function (g) { return "<b>" + g[1] + ":</b> " + esc(P.groupCount(d.groups[g[0]], g[2])); }).join(" · ") + "</p>";
      var rows = [];
      P.DIFF_GROUPS.forEach(function (g) {
        var x = d.groups[g[0]];
        if (!x) return;
        [["added", "Neu", "new"], ["changed", "Verändert", "mod"], ["removed", g[2] === "weg" ? "Weg" : "Behoben", "gone"]].forEach(function (k) {
          x[k[0]].forEach(function (c) { rows.push("<tr><td>" + '<span class="px-chg px-' + k[2] + '">' + k[1] + "</span></td><td>" + g[1] + "</td><td><b>" + esc(c.label) + "</b></td><td>" + esc(c.detail) + "</td></tr>"); });
        });
      });
      var c = cut(rows, MAX_CHANGES);
      if (rows.length) html += '<div class="px-changes">' + P.table(["Status", "Bereich", "Was", "Wo"], c.shown.join("")) + "</div>" + (c.rest ? '<p class="px-dim">Und ' + plural(c.rest, "weitere Änderung", "weitere Änderungen") + ".</p>" : "");
      if (!d.sameMode) html += '<p class="px-dim">Die beiden Scans hatten einen anderen Umfang. Einzelne Änderungen kommen daher, dass mehr oder weniger geprüft wurde.</p>';
    }
    return chapter("history", "Verlauf", "", html);
  }

  function method(r, rules, o) {
    var t = rules.grade_thresholds || [], texts = rules.grade_text || {};
    var scale = P.table(["Note", "Punkte", "Bedeutung"], t.map(function (g, i) {
      return '<tr><td><b class="g-' + P.cls(g[1]) + '">' + esc(g[1]) + "</b></td><td>" + (i ? g[0] + " bis " + (t[i - 1][0] - 1) : "ab " + g[0]) + "</td><td>" + esc(texts[g[1]] || "") + "</td></tr>";
    }).join(""));
    var glossary = o.short ? "" : "<h3>Begriffe</h3>" + P.table(["Begriff", "Bedeutung"], Object.keys(rules.glossary || {}).map(function (k) { return "<tr><td><b>" + esc(k) + "</b></td><td>" + esc(rules.glossary[k]) + "</td></tr>"; }).join(""));
    return chapter("method", "So ist der Report zu lesen", "", "<h3>Notenskala</h3>" + '<div class="px-scale">' + scale + "</div>" +
      '<div class="px-block"><h3>Grenzen dieser Prüfung</h3><ul class="px-list"><li>Geprüft werden nur Systeme, die über DNS-Namen dieser Domain auffindbar sind oder von Hand ergänzt wurden. «Kein Finding» heisst nicht «kein Risiko».</li>' +
      "<li>Offene Ports und mögliche Schwachstellen stammen aus öffentlichen Scan-Daten, die Tage bis Wochen alt sein können. Schwachstellen sind nicht verifiziert.</li>" +
      "<li>Interne Sicherheit, Organisation und Prozesse sind nicht Teil der Prüfung.</li><li>Die Note ist ein automatisch berechneter Indikator, kein Testat. Vor Massnahmen die Befunde beim Betreiber bestätigen.</li></ul></div>" + glossary +
      '<p class="px-dim">Erstellt mit exposure-check ' + esc(r.meta.version || "") + ", pere-d.github.io/exposure-check</p>");
  }

  function build(r, rules, opts) {
    var o = opts || {}, act = P.byPriority(P.actionable(r));
    o = { forWhom: o.forWhom || "", by: o.by || "", short: !!o.short, internal: o.internal !== false, history: o.history || null, diff: o.diff || null };
    var list = [overview(r, rules, o, act), plan(r, rules, act)];
    if (!o.short) list = list.concat([findings(r, rules, o), ports(r, rules), cves(r, rules), config(r, rules), sources(r, rules), systems(r)]);
    list = list.concat([history(r, rules, o), method(r, rules, o)]).filter(Boolean);
    return cover(r, o, list) + '<div class="px-body">' + list.map(function (c) { return c.html; }).join("") + "</div>";
  }

  // ------------------------------------------------------------ Drucken
  var source = null, title = null, extra = {};
  function mount() {
    var src = source && source(), old = document.getElementById("ec-print");
    if (old) old.remove();
    document.body.classList.toggle("has-pdf", !!src);
    if (!src) return false;
    var el = document.createElement("div"), o = {};
    [src, extra].forEach(function (x) { Object.keys(x).forEach(function (k) { o[k] = x[k]; }); });
    el.id = "ec-print"; el.lang = "de";
    el.innerHTML = build(src.result, src.rules, o);
    document.body.appendChild(el);
    var m = src.result.meta, d = new Date(m.finished || m.started), when = isNaN(d) ? "" : "-" + d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
    document.documentElement.style.setProperty("--pdf-head", JSON.stringify("Exposure-Report " + m.domain));
    if (title === null) title = document.title;
    document.title = "Exposure-Report-" + m.domain + when;      // Vorschlag für den Dateinamen
    return true;
  }
  function restore() { extra = {}; if (title !== null) { document.title = title; title = null; } }
  // fn liefert { result, rules, history, diff } oder null, wenn es noch keinen Report gibt
  function attach(fn) {
    if (!source) { root.addEventListener("beforeprint", mount); root.addEventListener("afterprint", restore); }
    source = fn;
  }
  function print(o) {
    extra = o || {};
    var fonts = document.fonts, need = ["600 20px 'Chakra Petch'", "700 20px 'Chakra Petch'", "400 12px 'IBM Plex Sans'", "600 12px 'IBM Plex Sans'", "400 12px 'IBM Plex Mono'"];
    return (fonts && fonts.load ? Promise.all(need.map(function (f) { return fonts.load(f); })) : Promise.resolve()).then(null, function () { /* Ersatzschrift */ }).then(function () { root.print(); });
  }

  // Startskript für exportierte HTML-Reports (Weboberfläche und Kommandozeile)
  function boot() {
    var data = JSON.parse(document.getElementById("ec-data").textContent), rules = JSON.parse(document.getElementById("ec-rules").textContent);
    R.render(data, rules, document.getElementById("report"), { standalone: true });
    var icon = document.createElement("link");
    icon.rel = "icon";
    icon.href = "data:image/svg+xml," + encodeURIComponent('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><rect width="32" height="32" rx="7" fill="#060a12"/><g transform="translate(3.2 3.2) scale(.8)">' + LOGO + "</g></svg>");
    document.head.appendChild(icon);
    attach(function () { return { result: data, rules: rules }; });
  }

  root.ECPdf = { build: build, attach: attach, print: print, boot: boot };
})(typeof self !== "undefined" ? self : this);
