/* exposure-check: Scan-Verlauf und Vergleich (nur Web-Version, alles bleibt lokal im Browser).
 * Je Domain wird ein kleiner Schnappschuss pro Scan gespeichert: Note, Findings, Ports, Subdomains und CVEs.
 * Grundsatz wie in der Bewertung: «neu» und «weg» heisst es nur, wenn das System in beiden Scans wirklich geprüft wurde.
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ECHistory = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var KEY = "ec-history-v1", PER_MODE = 12, MAX_DOMAINS = 60;
  var SRC = { ct: "c", "gängig": "g", mx: "m", standard: "s", eingabe: "e" };

  function isObj(v) { return !!v && typeof v === "object" && !Array.isArray(v); }
  function has(o, k) { return Object.prototype.hasOwnProperty.call(o, k); }
  function ok(v) { return /^ok/.test(String(v || "")); }
  // Quellen, die für ein Finding geantwortet haben müssen. Gleicher Wert in beiden Scans heisst: vergleichbar.
  var NEEDS = { mail_ip_blocklisted: "bl", domain_blocklisted: "dom", bucket_public_write: "cloud", bucket_public_list: "cloud" };
  function sourcesOf(rep) {
    rep = rep || {};
    return { bl: rep.mail && rep.mail.ok ? "ok " + (rep.mail.zones || []).join() : "", dom: rep.domains && rep.domains.ok ? "ok" : "", cloud: rep.buckets && rep.buckets.ok ? "ok" : "" };
  }
  function sourceChecked(id, snap) { return !has(NEEDS, id) || !!((snap && snap.src) || {})[NEEDS[id]]; }
  function comparable(id, p, n) {
    var k = has(NEEDS, id) ? NEEDS[id] : null, a = ((p && p.src) || {})[k] || "", b = ((n && n.src) || {})[k] || "";
    return !k || (a !== "" && b !== "" && (a === b || a === "ok " || b === "ok "));     // "ok ": keine Mail-Adresse zu prüfen
  }
  function minus(a, b) { return a.filter(function (x) { return b.indexOf(x) < 0; }); }

  // ------------------------------------------------------------ Speicher
  function load(storage) {
    var raw = {}, out = {};
    try { raw = JSON.parse(storage.getItem(KEY) || "{}"); } catch (e) { /* leer oder gesperrt */ }
    Object.keys(isObj(raw) ? raw : {}).forEach(function (d) {
      var list = (Array.isArray(raw[d]) ? raw[d] : []).filter(function (e) { return isObj(e) && typeof e.t === "string" && typeof e.mode === "string"; });
      if (list.length) out[d] = list;
    });
    return out;
  }
  function last(list) { return list[list.length - 1].t; }
  // Speichert den Verlauf. Ist der Browser-Speicher voll, fallen die ältesten Scans weg, nie der aktuelle.
  function save(storage, hist, keep) {
    for (;;) {
      try { storage.setItem(KEY, JSON.stringify(hist)); return true; } catch (e) { /* voll oder gesperrt */ }
      var oldest = null;
      Object.keys(hist).forEach(function (d) {
        var e = hist[d].filter(function (x) { return x !== keep; })[0];
        if (e && (!oldest || e.t < oldest.e.t)) oldest = { d: d, e: e };
      });
      if (!oldest) return false;
      hist[oldest.d] = hist[oldest.d].filter(function (x) { return x !== oldest.e; });
      if (!hist[oldest.d].length) delete hist[oldest.d];
    }
  }
  function entry(result, engine) {
    return { t: result.meta.started, mode: result.meta.mode, score: result.score.overall, grade: result.score.grade,
             keys: engine.findingKeys(result), snap: snapshot(result, engine),
             marked: (result.findings || []).filter(function (f) { return f.triage && f.severity !== "info"; }).map(function (f) { return f.id; }) };
  }
  function add(hist, domain, e) {
    var list = (hist[domain] || []).filter(function (x) { return !(x.t === e.t && x.mode === e.mode); });
    list.push(e);
    list.sort(function (a, b) { return a.t < b.t ? -1 : a.t > b.t ? 1 : 0; });
    var n = list.filter(function (x) { return x.mode === e.mode; }).length - PER_MODE;
    hist[domain] = list.filter(function (x) { return !(x.mode === e.mode && x !== e && n-- > 0); });
    var domains = Object.keys(hist);
    while (domains.length > MAX_DOMAINS) {
      var old = domains.filter(function (d) { return d !== domain; }).sort(function (a, b) { return last(hist[a]) < last(hist[b]) ? -1 : 1; })[0];
      delete hist[old];
      domains = Object.keys(hist);
    }
  }

  // ------------------------------------------------------------ Schnappschuss
  function snapshot(result, engine) {
    var hosting = result.hosting || {}, soft = {}, ctx = engine.ipContext(result), src = (result.meta && result.meta.sources) || {}, cves = result.cves || {};
    var hosts = {}, ips = {}, vulns = {}, cats = {}, sev = {}, common = false;
    (result.hosts || []).forEach(function (h) {
      var s = (h.sources || []).map(function (x) { return SRC[x] || ""; }).join("");
      if (s.indexOf("g") >= 0) common = true;
      hosts[h.name] = { i: (h.ips || []).slice().sort(), s: s };
      if (h.provider) hosts[h.name].p = h.provider;
      if ((h.ips || []).some(function (ip) { return ctx.ips[ip] && (ctx.ips[ip].cdn || ctx.third[ip]); })) hosts[h.name].x = 1;   // Adressen gehören einem Anbieter und wechseln oft
    });
    Object.keys(ctx.ips).forEach(function (ip) {
      var rec = ctx.ips[ip], ports = {};
      if (rec.cdn || (ctx.third[ip] && !hosting[ip]) || rec.source === "Fehler") { ips[ip] = 0; return; }      // 0: gesehen, aber nicht verglichen
      if (hosting[ip]) soft[ip] = 1;                 // Shared Hosting: Ports zählen milder, wie im Report
      (rec.ports || []).forEach(function (p) { ports[parseInt(p, 10)] = true; });
      (Array.isArray(ctx.active[ip]) ? ctx.active[ip] : []).forEach(function (s) { ports[parseInt(s.port, 10)] = true; });
      ips[ip] = Object.keys(ports).map(Number).filter(function (p) { return p > 0; }).sort(function (a, b) { return a - b; });
      (rec.vulns || []).forEach(function (c) {
        if (!has(vulns, c)) {
          var x = cves[c] || {};
          vulns[c] = { i: [] };
          if (typeof x.cvss === "number") vulns[c].s = x.cvss;
          if (ok(src["CISA KEV"])) vulns[c].k = x.kev ? 1 : 0;
        }
        vulns[c].i.push(ip);
      });
    });
    var sc = (result.score && result.score.categories) || {};
    Object.keys(sc).forEach(function (k) { cats[k] = sc[k].score; });
    (result.findings || []).forEach(function (f) { if (f.severity !== "info") sev[f.id] = f.severity; });
    var dns = src["DNS-over-HTTPS"];
    return { hosts: hosts, ips: ips, soft: soft, cves: vulns, cats: cats, sev: sev, src: sourcesOf(result.reputation),
             // Was dieser Scan überhaupt finden konnte: DNS ohne Fehler, beide Zertifikats-Logs, gängige Namen, keine Kürzung
             scan: { dns: dns === undefined || ok(dns) ? 1 : 0, ct: ok(src["crt.sh"]) && ok(src.certspotter) ? 1 : 0, common: common ? 1 : 0,
                     cut: ((result.meta && result.meta.notes) || []).some(function (n) { return /wegen des Limits/.test(n); }) ? 1 : 0 } };
  }

  // ------------------------------------------------------------ Vergleich
  // Hätte der Scan «to» diesen Host aus dem Scan «from» finden können?
  function hostCovered(name, from, to) {
    if (has(to.hosts, name)) return true;
    var s = (from.hosts[name] || {}).s || "", c = to.scan;
    if (!c.dns || c.cut) return false;
    return /[sm]/.test(s) || (s.indexOf("g") >= 0 && !!c.common) || (s.indexOf("c") >= 0 && !!c.ct);
  }
  function hostsOf(ip, snap) { return Object.keys(snap.hosts).filter(function (n) { return snap.hosts[n].i.indexOf(ip) >= 0; }).sort(); }
  // War die Adresse aus dem neuen Scan im alten prüfbar? Ja, wenn sie dort bewertet wurde oder ihr Host dort gefunden worden wäre.
  function ipCoveredBefore(ip, now, prev) {
    if (has(prev.ips, ip)) return Array.isArray(prev.ips[ip]);
    return hostsOf(ip, now).some(function (n) { return hostCovered(n, now, prev); });
  }
  function rated(ip, snap) { return has(snap.ips, ip) && Array.isArray(snap.ips[ip]); }
  function ipText(ip, snap) {
    var h = hostsOf(ip, snap);
    return ip + (h.length ? " (" + h.slice(0, 2).join(", ") + (h.length > 2 ? " +" + (h.length - 2) : "") + ")" : "");
  }
  function group() { return { added: [], removed: [], changed: [], first: [], lost: [] }; }

  function diffPorts(p, n, rules) {
    var g = group();
    function row(ip, port, snap) {
      var r = (rules.ports || {})[String(port)], mild = (snap.soft || {})[ip] && ((rules.hosting || {}).ports || {})[String(port)];
      return { label: port + (r ? " " + r.service : ""), detail: ipText(ip, snap), sev: mild || (r ? r.severity : "info") };
    }
    Object.keys(n.ips).filter(function (ip) { return rated(ip, n); }).forEach(function (ip) {
      var before = rated(ip, p) ? p.ips[ip] : [], fair = ipCoveredBefore(ip, n, p);
      minus(n.ips[ip], before).forEach(function (port) { (fair ? g.added : g.first).push(row(ip, port, n)); });
    });
    Object.keys(p.ips).filter(function (ip) { return rated(ip, p); }).forEach(function (ip) {
      var now = rated(ip, n) ? n.ips[ip] : null;
      minus(p.ips[ip], now || []).forEach(function (port) { (now ? g.removed : g.lost).push(row(ip, port, p)); });
    });
    return g;
  }
  function diffHosts(p, n) {
    var g = group();
    function row(name, snap) { var h = snap.hosts[name]; return { label: name, detail: h.p || h.i.join(", ") }; }
    Object.keys(n.hosts).forEach(function (name) {
      if (!has(p.hosts, name)) { (hostCovered(name, n, p) ? g.added : g.first).push(row(name, n)); return; }
      var a = p.hosts[name], b = n.hosts[name];
      if ((a.p || "") !== (b.p || "")) g.changed.push({ label: name, detail: (a.p || a.i.join(", ")) + " → " + (b.p || b.i.join(", ")) });
      else if (!a.p && !a.x && !b.x && a.i.join() !== b.i.join()) g.changed.push({ label: name, detail: a.i.join(", ") + " → " + b.i.join(", ") });
    });
    Object.keys(p.hosts).forEach(function (name) {
      if (!has(n.hosts, name)) (hostCovered(name, p, n) ? g.removed : g.lost).push(row(name, p));
    });
    return g;
  }
  function diffCves(p, n) {
    var g = group();
    function row(c, snap, extra) {
      var x = snap.cves[c], s = typeof x.s === "number" ? x.s : null;
      return { label: c + (s !== null ? " (CVSS " + s.toFixed(1) + ")" : "") + (x.k ? " KEV" : ""), detail: extra || x.i.map(function (ip) { return ipText(ip, snap); }).join(", "),
               sev: x.k || s >= 9 ? "critical" : s >= 7 ? "high" : s >= 4 ? "medium" : s === null ? "info" : "low" };
    }
    Object.keys(n.cves).forEach(function (c) {
      var x = n.cves[c], y = has(p.cves, c) ? p.cves[c] : null;
      if (!y) { (x.i.some(function (ip) { return ipCoveredBefore(ip, n, p); }) ? g.added : g.first).push(row(c, n)); return; }
      var plus = minus(x.i, y.i).filter(function (ip) { return ipCoveredBefore(ip, n, p); }), gone = minus(y.i, x.i).filter(function (ip) { return rated(ip, n); });
      var txt = [];
      if (x.k === 1 && y.k === 0) txt.push("wird neu aktiv ausgenutzt (KEV)");
      if (plus.length) txt.push("neu auch auf " + plus.map(function (ip) { return ipText(ip, n); }).join(", "));
      if (gone.length) txt.push("nicht mehr auf " + gone.map(function (ip) { return ipText(ip, p); }).join(", "));
      if (txt.length) g.changed.push(row(c, n, txt.join("; ")));
    });
    Object.keys(p.cves).forEach(function (c) {
      if (!has(n.cves, c)) (p.cves[c].i.every(function (ip) { return rated(ip, n); }) ? g.removed : g.lost).push(row(c, p));
    });
    return g;
  }
  // Findings: je Finding eine Zeile mit den betroffenen Assets
  function diffFindings(prev, result, rules, engine, p, n) {
    var g = group(), now = engine.findingKeys(result), old = prev.keys || {};
    var d = engine.diff(old, null, result, rules);
    function split(k) { var i = k.indexOf("|"); return { id: k.slice(0, i), asset: k.slice(i + 1) }; }
    function rows(keys, labels, sev) {
      var by = {};
      keys.slice().sort().forEach(function (k) {
        var x = split(k), label = String(labels[k]);
        if (!by[x.id]) by[x.id] = { label: label.slice(0, label.length - x.asset.length - 3), assets: [], sev: (sev || {})[x.id] || "" };
        by[x.id].assets.push(x.asset);
      });
      return Object.keys(by).map(function (id) { return { label: by[id].label, detail: by[id].assets.join(", "), sev: by[id].sev }; });
    }
    // Port-Findings: es zählt, ob diese Adresse geprüft wurde. Auf reinem Shared Hosting gilt die Kategorie sonst als nicht geprüft.
    function portRated(k, snap) { var x = split(k); return x.id.indexOf("port_") === 0 && rated(x.asset, snap); }
    function checkedBefore(k) {
      if (!comparable(split(k).id, p, n)) return false;
      if (!p || portRated(k, p)) return true;
      var x = split(k), rule = (rules.findings || {})[x.id], cat = rule ? rule.category : x.id.indexOf("port_") === 0 ? "netzwerk" : null;
      if (cat && has(p.cats, cat) && p.cats[cat] === null) return false;
      if (has(n.ips, x.asset)) return has(p.ips, x.asset) || ipCoveredBefore(x.asset, n, p);
      return has(n.hosts, x.asset) ? hostCovered(x.asset, n, p) : true;
    }
    g.added = rows(d.keys.added.filter(checkedBefore), now, n.sev);
    g.first = rows(d.keys.added.filter(function (k) { return !checkedBefore(k); }), now, n.sev);
    function same(k) { return comparable(split(k).id, p, n); }
    g.removed = rows(d.keys.resolved.filter(same).concat(d.keys.unknown.filter(function (k) { return portRated(k, n); })), old, p && p.sev);
    g.lost = rows(d.keys.unknown.filter(function (k) { return !portRated(k, n); }).concat(d.keys.resolved.filter(function (k) { return !same(k); })), old, p && p.sev);
    if (p) {
      var ids = {};
      Object.keys(now).forEach(function (k) { if (has(old, k)) ids[split(k).id] = k; });
      Object.keys(ids).forEach(function (id) {
        var a = p.sev[id], b = n.sev[id], names = rules.severity_labels || {};
        if (a && b && a !== b) g.changed.push({ label: rows([ids[id]], now)[0].label, detail: "Schweregrad " + (names[a] || a) + " → " + (names[b] || b), sev: b });
      });
    }
    return g;
  }

  // prev: gespeicherter Eintrag. Ältere Einträge ohne Schnappschuss liefern nur Note und Findings, die übrigen Gruppen sind null.
  function compare(prev, result, rules, engine) {
    var p = isObj(prev.snap) && isObj(prev.snap.hosts) && isObj(prev.snap.ips) ? prev.snap : null, n = snapshot(result, engine), s = result.score;
    var groups = { findings: diffFindings(prev, result, rules, engine, p, n), ports: p ? diffPorts(p, n, rules) : null, hosts: p ? diffHosts(p, n) : null, cves: p ? diffCves(p, n) : null };
    var order = rules.severity_order || [], total = 0;
    function rank(r) { var i = order.indexOf(r.sev); return i < 0 ? 99 : i; }
    Object.keys(groups).forEach(function (k) {
      var g = groups[k];
      if (!g) return;
      Object.keys(g).forEach(function (x) { g[x].sort(function (a, b) { return rank(a) - rank(b) || String(a.label).localeCompare(String(b.label), "de", { numeric: true }); }); });
      total += g.added.length + g.removed.length + g.changed.length;
    });
    var cats = p ? Object.keys(n.cats).filter(function (k) { return has(p.cats, k) && p.cats[k] !== n.cats[k]; }).map(function (k) {
      return { label: ((rules.categories || {})[k] || {}).label || k, from: p.cats[k], to: n.cats[k] };
    }) : [];
    return { t: prev.t, since: prev.t, sameMode: prev.mode === result.meta.mode, from: { grade: prev.grade || null, score: prev.score }, to: { grade: s.grade || null, score: s.overall },
             delta: prev.grade && s.grade && typeof prev.score === "number" ? s.overall - prev.score : null, cats: cats, groups: groups, total: total };
  }

  return { KEY: KEY, load: load, save: save, entry: entry, add: add, snapshot: snapshot, compare: compare, sourceChecked: sourceChecked };
});
