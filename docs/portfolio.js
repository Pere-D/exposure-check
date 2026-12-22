/* exposure-check: Firmen nebeneinander vergleichen (nur Web-Version).
 * Grundlage sind die gespeicherten Scans aus history.js und die offenen Reports dieser Sitzung. Es werden keine zusätzlichen Daten gespeichert.
 * Grundsatz wie im Verlauf: Was bei einer Firma nicht geprüft wurde, steht als «nicht geprüft» da und nie als gut.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory(require("./history.js"));
  else root.ECPortfolio = factory(root.ECHistory);
})(typeof self !== "undefined" ? self : this, function (history) {
  "use strict";

  var MAX_PICK = 5, DEFAULT_PICK = 3, SHOW = 20;
  var CATS = [["netzwerk", "Netzwerk"], ["schwachstellen", "Schwachstellen"], ["dns_mail", "DNS & E-Mail"], ["tls", "TLS"], ["web", "Web"]];
  var MODES = { browser: "nur Browser", osint: "nur öffentliche Quellen", browser_local: "mit lokalem Befehl", browser_deep: "mit Tiefenprüfung", standard: "Kommandozeile", active: "Kommandozeile, aktiv" };
  var PASSIVE = ["browser", "osint"], DEEP = ["browser_deep", "active"];

  function isObj(v) { return !!v && typeof v === "object" && !Array.isArray(v); }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function num(v) { return typeof v === "number" && isFinite(v) ? v : null; }

  // ------------------------------------------------------------ Daten
  function checkedCount(e) {
    var c = isObj(e.snap) && isObj(e.snap.cats) ? e.snap.cats : {};
    return Object.keys(c).filter(function (k) { return c[k] !== null; }).length;
  }
  // Neuster Scan. Browser-Scan und Ergebnis des lokalen Befehls tragen dieselbe Zeit: dann zählt der Eintrag, der mehr geprüft hat.
  function latest(list) {
    return list.reduce(function (a, b) { return b.t > a.t || (b.t === a.t && checkedCount(b) >= checkedCount(a)) ? b : a; });
  }
  function findingsOf(e, snap, rules) {
    var out = {};
    Object.keys(isObj(e.keys) ? e.keys : {}).forEach(function (k) {
      var i = k.indexOf("|"), id = k.slice(0, i), asset = k.slice(i + 1), label = String(e.keys[k]);
      if (!has(out, id)) {
        var rule = (rules.findings || {})[id] || (rules.ports || {})[id.replace("port_", "")] || {};
        out[id] = { title: label.slice(0, label.length - asset.length - 3), sev: (snap && isObj(snap.sev) && snap.sev[id]) || rule.severity || "info", n: 0, marked: Array.isArray(e.marked) && e.marked.indexOf(id) >= 0 };
      }
      out[id].n++;
    });
    return out;
  }
  function portsOf(snap, rules) {
    var by = {}, rated = Object.keys(snap.ips).filter(function (ip) { return Array.isArray(snap.ips[ip]); });
    if (!rated.length) return null;
    var order = rules.severity_order || [];
    rated.forEach(function (ip) {
      snap.ips[ip].forEach(function (port) {
        var r = (rules.ports || {})[String(port)], mild = (snap.soft || {})[ip] && ((rules.hosting || {}).ports || {})[String(port)], sev = mild || (r ? r.severity : "info");
        var x = by[port] = by[port] || { port: Number(port), service: r ? r.service : "", sev: sev, n: 0 };
        if (order.indexOf(sev) < order.indexOf(x.sev)) x.sev = sev;
        x.n++;
      });
    });
    return Object.keys(by).map(function (p) { return by[p]; }).sort(function (a, b) { return order.indexOf(a.sev) - order.indexOf(b.sev) || a.port - b.port; });
  }
  function row(domain, e, list, live, rules) {
    var snap = isObj(e.snap) && isObj(e.snap.hosts) && isObj(e.snap.ips) ? e.snap : null, cats = snap && isObj(snap.cats) ? snap.cats : null;
    var findings = findingsOf(e, snap, rules), counts = {};
    (rules.severity_order || []).forEach(function (s) { counts[s] = 0; });
    Object.keys(findings).forEach(function (id) { if (!findings[id].marked) counts[findings[id].sev] = (counts[findings[id].sev] || 0) + 1; });
    var before = (list || []).filter(function (x) { return x.mode === e.mode && x.t < e.t; }).pop();
    var cves = snap && isObj(snap.cves) ? Object.keys(snap.cves).map(function (c) { return snap.cves[c]; }) : [];
    return { domain: domain, t: e.t, mode: e.mode, live: live, grade: typeof e.grade === "string" ? e.grade : null, score: num(e.score) || 0, cats: cats, src: snap && isObj(snap.src) ? snap.src : {}, findings: findings, counts: counts,
             delta: before && before.grade && e.grade && num(before.score) !== null && num(e.score) !== null ? e.score - before.score : null,
             partial: !cats || CATS.some(function (c) { return num(cats[c[0]]) === null; }),
             ports: snap ? portsOf(snap, rules) : null,
             cves: snap && cats && num(cats.schwachstellen) !== null ? { n: cves.length, kev: cves.every(function (c) { return c.k === 0 || c.k === 1; }) ? cves.filter(function (c) { return c.k; }).length : null,
                                                                       rated: !cves.length || cves.some(function (c) { return num(c.s) !== null; }) } : null,
             hosts: snap ? Object.keys(snap.hosts).length : null, ips: snap ? Object.keys(snap.ips).length : null };
  }
  // hist: gespeicherter Verlauf, session: { Domain: Eintrag eines Reports, der in dieser Sitzung offen ist }
  function rows(hist, session, rules) {
    var names = Object.keys(hist).concat(Object.keys(session).filter(function (d) { return !has(hist, d); }));
    return names.map(function (d) {
      try {
        var saved = has(hist, d) && hist[d].length ? latest(hist[d]) : null, own = has(session, d) ? session[d] : null, live = !!own && (!saved || own.t >= saved.t);
        return row(d, live ? own : saved, hist[d], live, rules);
      } catch (e) { return null; }                       // beschädigter Eintrag
    }).filter(Boolean).sort(function (a, b) { return (a.grade ? 0 : 1) - (b.grade ? 0 : 1) || a.score - b.score || (a.domain < b.domain ? -1 : 1); });
  }

  // Wurde dieses Finding bei dieser Firma überhaupt gesucht?
  function looked(r, id, rules) {
    if (!r.cats) return false;
    var rule = (rules.findings || {})[id], cat = rule ? rule.category : id.indexOf("port_") === 0 ? "netzwerk" : null;
    if (cat && num(r.cats[cat]) === null) return false;
    if (!history.sourceChecked(id, r)) return false;
    if (id.indexOf("smtp_") === 0 && PASSIVE.indexOf(r.mode) >= 0) return false;
    if (/^(zone_transfer|exposed_|dir_listing|admin_panel|http_trace)/.test(id) && DEEP.indexOf(r.mode) < 0) return false;
    if (id === "vuln_kev") return !!r.cves && r.cves.kev !== null;
    if (id === "vuln_critical" || id === "vuln_high") return !!r.cves && r.cves.rated;
    return true;
  }
  // Je Finding eine Zeile, je Firma eine Zelle: hit (betroffen), marked (akzeptiert oder Fehlalarm), none (gesucht, nicht gefunden), na (nicht geprüft)
  function matrix(list, rules) {
    var order = rules.severity_order || [], ids = {};
    list.forEach(function (r) { Object.keys(r.findings).forEach(function (id) { ids[id] = true; }); });
    return Object.keys(ids).map(function (id) {
      var cells = list.map(function (r) {
        var f = has(r.findings, id) ? r.findings[id] : null;
        return f ? { state: f.marked ? "marked" : "hit", sev: f.sev, n: f.n } : { state: looked(r, id, rules) ? "none" : "na" };
      });
      var hits = cells.filter(function (c) { return c.state === "hit"; });
      return { id: id, title: list.filter(function (r) { return has(r.findings, id); })[0].findings[id].title, cells: cells, hits: hits.length,
               rank: Math.min.apply(null, hits.map(function (c) { return order.indexOf(c.sev); }).concat(99)),
               same: cells.every(function (c) { return c.state === cells[0].state && c.sev === cells[0].sev; }) };
    }).sort(function (a, b) { return a.rank - b.rank || b.hits - a.hits || a.title.localeCompare(b.title, "de"); });
  }
  // Bereiche, die nicht bei allen gewählten Firmen geprüft wurden
  function uneven(list) {
    return CATS.filter(function (c) {
      var n = list.filter(function (r) { return r.cats && num(r.cats[c[0]]) !== null; }).length;
      return n > 0 && n < list.length;
    }).map(function (c) { return c[1]; });
  }

  function csv(list, gradeFor, cell) {
    var head = ["Domain", "Note", "Score"].concat(CATS.map(function (c) { return c[1]; }), ["Kritisch", "Hoch", "Mittel", "Tief", "Vorläufig", "Stand", "Veränderung", "Umfang"]);
    var lines = list.map(function (r) {
      return [r.domain, r.grade || "", r.grade ? r.score : ""].concat(CATS.map(function (c) { return r.cats ? r.cats[c[0]] : null; }),
        [r.counts.critical, r.counts.high, r.counts.medium, r.counts.low, r.partial ? "ja" : "nein", r.t, r.delta, MODES[r.mode] || r.mode]);
    });
    return "\ufeff" + [head].concat(lines).map(function (l) { return l.map(cell).join(";"); }).join("\r\n") + "\r\n";
  }

  // ------------------------------------------------------------ Anzeige
  // o: { el, render (ECRender), gradeFor(score), rules(), onOpen(d), onScan([d]), onRemove(d), onCsv() }
  function create(o) {
    var el = o.el, esc = o.render.esc, list = [], pick = null, onlyDiff = false, current = null, all = false;
    var NA = "<span class='muted'>nicht geprüft</span>";
    function cls(v) { return String(v || "").replace(/[^a-zA-Z0-9_-]/g, ""); }
    function date(t) { return o.render.fmtDate(t, true); }
    function delta(n) { return n > 0 ? "<span class='ok'>+" + esc(n) + "</span>" : n < 0 ? "<span class='bad'>−" + esc(-n) + "</span>" : "<span class='muted'>±0</span>"; }
    function sev(s, text) { return "<span class='sev sev-" + cls(s) + "'>" + esc(text) + "</span>"; }
    function label(s) { return (o.rules().severity_labels || {})[s] || s; }
    function picked() {
      var p = pick || list.slice(0, DEFAULT_PICK).map(function (r) { return r.domain; });
      return list.filter(function (r) { return p.indexOf(r.domain) >= 0; });
    }

    function tableHtml() {
      var chosen = picked().map(function (r) { return r.domain; });
      return "<div class='tbl-wrap'><table class='pf-list'><thead><tr><th>Firma</th><th>Note</th><th>Score</th>" + CATS.map(function (c) { return "<th>" + esc(c[1]) + "</th>"; }).join("") +
        "<th>Kritisch</th><th>Hoch</th><th>Stand</th><th></th></tr></thead><tbody id='portfolio-body'>" + list.map(function (r) {
          var d = esc(r.domain), on = chosen.indexOf(r.domain) >= 0;
          return "<tr" + (r.domain === current ? " class='current'" : "") + "><td class='pf-name'><input type='checkbox' data-pick='" + d + "' aria-label='" + d + " vergleichen'" + (on ? " checked" : "") +
            (!on && chosen.length >= MAX_PICK ? " disabled" : "") + ">" + o.render.fav(r.domain) + (r.live ? "<button type='button' class='linklike mono' data-open='" + d + "'>" + d + "</button>" : "<span class='mono'>" + d + "</span>") + "</td>" +
            "<td class='grade g-" + cls(r.grade || "na") + "'>" + esc(r.grade || "?") + "</td><td>" + (r.grade ? esc(r.score) : "") + (r.delta !== null ? " <span class='small' title='seit dem vorherigen Scan'>" + delta(r.delta) + "</span>" : "") + "</td>" +
            CATS.map(function (c) {
              var s = r.cats ? num(r.cats[c[0]]) : null, g = s === null ? null : o.gradeFor(s);
              return s === null ? "<td class='muted' title='nicht geprüft'>?</td>" : "<td><b class='g-" + cls(g) + "'>" + esc(g) + "</b> " + esc(s) + "</td>";
            }).join("") +
            "<td" + (r.counts.critical ? " class='bad'" : "") + ">" + esc(r.counts.critical || 0) + "</td><td" + (r.counts.high ? " class='bad'" : "") + ">" + esc(r.counts.high || 0) + "</td>" +
            "<td class='small'>" + date(r.t) + (r.partial ? "<br><span class='muted'>vorläufig</span>" : "") + "</td>" +
            "<td class='pf-act'><button type='button' class='btn secondary small' data-scan='" + d + "' aria-label='" + d + " neu prüfen' title='Neu prüfen'>↻</button><button type='button' class='btn secondary small' data-remove='" + d + "' aria-label='" + d + " aus der Liste entfernen' title='Entfernen'>×</button></td></tr>";
        }).join("") + "</tbody></table></div>";
    }
    function compareHtml() {
      var p = picked(), rules = o.rules();
      if (p.length < 2) return "<p class='muted'>Mindestens zwei Firmen ankreuzen, um sie nebeneinander zu sehen.</p>";
      function line(name, fn, cl) { return "<tr" + (cl ? " class='" + cl + "'" : "") + "><th scope='row'>" + esc(name) + "</th>" + p.map(function (r) { return "<td>" + fn(r) + "</td>"; }).join("") + "</tr>"; }
      function head(first) { return "<thead><tr><th>" + first + "</th>" + p.map(function (r) { return "<th scope='col' class='mono'>" + o.render.fav(r.domain) + esc(r.domain) + "</th>"; }).join("") + "</tr></thead>"; }
      var body = line("Note", function (r) { return "<span class='pf-grade g-" + cls(r.grade || "na") + "'>" + esc(r.grade || "?") + "</span>" + (r.grade ? " " + esc(r.score) + " / 100" : " <span class='muted'>zu wenige Daten</span>") + (r.delta !== null ? " <span class='small'>(" + delta(r.delta) + ")</span>" : ""); });
      CATS.forEach(function (c) {
        body += line(c[1], function (r) {
          var s = r.cats ? num(r.cats[c[0]]) : null, g = s === null ? null : o.gradeFor(s);
          return s === null ? NA : "<b class='g-" + cls(g) + "'>" + esc(g) + "</b> " + esc(s) + "<div class='bar'><span class='bg-" + cls(g) + "' data-w='" + esc(s) + "'></span></div>";
        });
      });
      body += line("Findings", function (r) {
        var t = ["critical", "high", "medium", "low"].filter(function (s) { return r.counts[s]; }).map(function (s) { return "<span class='pf-count'><b class='sev-" + s + "'>" + esc(r.counts[s]) + "</b> " + esc(label(s)) + "</span>"; });
        return t.join(" ") || "<span class='muted'>keine</span>";
      });
      body += line("Heikle Ports", function (r) {
        if (!r.ports) return NA;
        var risky = r.ports.filter(function (x) { return ["critical", "high", "medium"].indexOf(x.sev) >= 0; }), rest = r.ports.length - risky.length;
        return (risky.slice(0, 8).map(function (x) { return "<span class='port p-" + cls(x.sev) + "'>" + esc(x.port + (x.service ? " " + x.service : "") + (x.n > 1 ? " ×" + x.n : "")) + "</span>"; }).join(" ") +
          (risky.length > 8 ? " <span class='small muted'>und " + (risky.length - 8) + " heikle mehr</span>" : "") || "<span class='ok'>keine</span>") + (rest ? "<div class='small muted'>" + rest + (rest === 1 ? " weiterer Port" : " weitere Ports") + " offen</div>" : "");
      });
      body += line("Mögliche CVEs", function (r) { return !r.cves ? NA : esc(r.cves.n) + (r.cves.kev ? " <span class='bad'>davon " + esc(r.cves.kev) + " aktiv ausgenutzt</span>" : ""); });
      body += line("Grösse", function (r) { return r.hosts === null ? "<span class='muted'>nicht gespeichert</span>" : r.hosts + (r.hosts === 1 ? " Host, " : " Hosts, ") + r.ips + (r.ips === 1 ? " Adresse" : " Adressen"); });
      body += line("Stand", function (r) { return date(r.t) + "<div class='small muted'>" + esc(MODES[r.mode] || r.mode) + "</div>"; });

      var odd = uneven(p), m = matrix(p, rules), rowsShown = m.filter(function (x) { return !onlyDiff || !x.same; }), cut = all ? rowsShown : rowsShown.slice(0, SHOW);
      var cells = cut.map(function (x) {
        return "<tr><th scope='row'>" + esc(x.title) + "</th>" + x.cells.map(function (c) {
          return "<td>" + (c.state === "hit" ? sev(c.sev, label(c.sev)) + (c.n > 1 ? " <span class='small muted'>" + esc(c.n) + " betroffen</span>" : "") : c.state === "marked" ? "<span class='muted'>markiert, zählt nicht</span>" :
            c.state === "none" ? "<span class='pf-none'>nicht gefunden</span>" : NA) + "</td>";
        }).join("") + "</tr>";
      }).join("");
      return (odd.length ? "<p class='warn'>Nicht alle Firmen wurden gleich weit geprüft (" + esc(odd.join(", ")) + "). Die Gesamtnoten sind darum nur bedingt vergleichbar, die einzelnen Bereiche schon.</p>" : "") +
        "<div class='tbl-wrap'><table class='pf-side' id='portfolio-side'>" + head("Nebeneinander") + "<tbody>" + body + "</tbody></table></div>" +
        "<div class='pf-bar'><h3>Wer hat welches Problem?</h3><button type='button' class='chip" + (onlyDiff ? " active" : "") + "' data-diff='1' aria-pressed='" + onlyDiff + "'>Nur Unterschiede</button></div>" +
        (cells ? "<div class='tbl-wrap'><table class='pf-side' id='portfolio-matrix'>" + head("Finding") + "<tbody>" + cells + "</tbody></table></div>" : "<p class='muted'>" + (m.length ? "Keine Unterschiede bei den Findings." : "Bei keiner dieser Firmen gibt es bewertete Findings.") + "</p>") +
        (rowsShown.length > cut.length ? "<button type='button' class='btn secondary small' data-all='1'>" + (rowsShown.length - cut.length) + " weitere anzeigen</button>" : "");
    }
    function bars() { el.querySelectorAll("[data-w]").forEach(function (b) { b.style.width = Math.max(0, Math.min(100, Number(b.getAttribute("data-w")) || 0)) + "%"; }); }
    function drawCompare() { el.querySelector("#portfolio-compare").innerHTML = compareHtml(); bars(); }
    function draw() {
      el.classList.toggle("hidden", list.length < 2);
      if (list.length < 2) { el.textContent = ""; return; }
      el.innerHTML = "<summary><h2>Firmen vergleichen (" + list.length + ")</h2></summary>" +
        "<p class='lead'>Alle Firmen, die du in diesem Browser geprüft hast, die schlechteste Note zuerst. Bis zu " + MAX_PICK + " ankreuzen, dann stehen sie unten nebeneinander.</p>" + tableHtml() +
        "<div class='actions'><button type='button' class='btn secondary small' data-scanall='1'>" + (list.length > 15 ? "Die 15 ältesten neu prüfen" : "Alle neu prüfen") + "</button><button type='button' id='portfolio-csv' class='btn secondary small'>Vergleich als CSV</button></div>" +
        "<div id='portfolio-compare'></div>";
      drawCompare();
    }

    el.addEventListener("change", function (ev) {
      var d = ev.target.getAttribute("data-pick");
      if (d === null) return;
      pick = picked().map(function (r) { return r.domain; }).filter(function (x) { return x !== d; }).concat(ev.target.checked ? [d] : []);
      el.querySelectorAll("[data-pick]").forEach(function (b) { b.disabled = !b.checked && pick.length >= MAX_PICK; });
      all = false;
      drawCompare();
    });
    el.addEventListener("click", function (ev) {
      var b = ev.target.closest("button");
      if (!b) return;
      if (b.hasAttribute("data-open")) o.onOpen(b.getAttribute("data-open"));
      else if (b.hasAttribute("data-scan")) o.onScan([b.getAttribute("data-scan")]);
      else if (b.hasAttribute("data-scanall")) o.onScan(list.slice().sort(function (x, y) { return x.t < y.t ? -1 : 1; }).slice(0, 15).map(function (r) { return r.domain; }));
      else if (b.id === "portfolio-csv") o.onCsv(csv(list, o.gradeFor, o.render.csvCell));
      else if (b.hasAttribute("data-diff")) { onlyDiff = !onlyDiff; drawCompare(); el.querySelector("[data-diff]").focus({ preventScroll: true }); }
      else if (b.hasAttribute("data-all")) { all = true; drawCompare(); }
      else if (b.hasAttribute("data-remove")) {
        if (b.getAttribute("data-armed") === "1") { o.onRemove(b.getAttribute("data-remove")); return; }       // zweiter Klick bestätigt
        b.setAttribute("data-armed", "1"); b.textContent = "Löschen?";
        setTimeout(function () { b.removeAttribute("data-armed"); b.textContent = "×"; }, 4000);
      }
    });

    return {
      update: function (hist, session, shown) { list = rows(hist, session, o.rules()); current = shown || null; draw(); },
      // Nach einem Lauf mit mehreren Domains: genau diese vergleichen, bei mehr als fünf die schlechtesten
      focus: function (domains) { pick = list.filter(function (r) { return domains.indexOf(r.domain) >= 0; }).slice(0, MAX_PICK).map(function (r) { return r.domain; }); all = false; draw(); }
    };
  }

  return { rows: rows, matrix: matrix, uneven: uneven, csv: csv, create: create, MAX_PICK: MAX_PICK };
});
