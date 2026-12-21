/* exposure-check weitere Quellen: Datenlecks (Have I Been Pwned), Mail-Blacklists (DNSBL), Schadsoftware-Liste
 * für Domains (HaGeZi TIF) und Cloud-Speicher (Google, AWS, Azure). Alles gratis, ohne Schlüssel und ohne
 * Verbindung zu den Servern der Domain. Entspricht exposure_check/sources.py, bewertet wird in engine.js.
 */
(function (root) {
  "use strict";

  var IP4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  var HOST = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
  var BUCKET = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;
  var KINDS = ["gcs", "s3", "azure"];

  function cmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  function under(host, domain) { return host === domain || host.slice(-domain.length - 1) === "." + domain; }
  async function pool(items, size, fn) {
    var out = new Array(items.length), idx = 0, ws = [];
    async function worker() { while (idx < items.length) { var i = idx++; out[i] = await fn(items[i], i); } }
    for (var k = 0; k < Math.min(size, items.length); k++) ws.push(worker());
    await Promise.all(ws);
    return out;
  }

  // ------------------------------------------------------------ Datenlecks: war der Dienst dieser Domain selbst betroffen?
  function parseBreaches(list, name) {
    return (Array.isArray(list) ? list : []).filter(function (b) {
      return b && String(b.Domain || "").toLowerCase() === name && !b.IsFabricated && !b.IsSpamList && !b.IsRetired;
    }).map(function (b) {
      return { name: String(b.Title || b.Name || "").slice(0, 80), date: String(b.BreachDate || "").slice(0, 10), count: Number(b.PwnCount) || 0,
               classes: (Array.isArray(b.DataClasses) ? b.DataClasses : []).slice(0, 12).map(function (c) { return String(c).slice(0, 60); }), verified: b.IsVerified !== false };
    }).sort(function (a, b) { return cmp(b.date, a.date) || cmp(a.name, b.name); }).slice(0, 20);
  }

  // ------------------------------------------------------------ Mail-Blacklists
  // Nur Adressen, die für diese Domain Mails verschicken: eigene Mailserver und einzelne Adressen aus dem SPF-Eintrag.
  function mailIps(domain, mail, hosts, ipdata) {
    var out = {}, provider = {}, own = {};
    function add(ip, why) { if (IP4.test(ip) && !out[ip]) out[ip] = why; }
    ((mail || {}).mx_ptr || []).forEach(function (m) { if (under(m.host, domain)) add(m.ip, "Mailserver " + m.host); });
    (((mail || {}).spf || {}).records || []).forEach(function (rec) {
      String(rec).toLowerCase().split(/\s+/).forEach(function (t) {
        var m = /^\+?ip4:([\d.]+)(\/32)?$/.exec(t);
        if (m) add(m[1], "im SPF-Eintrag");
      });
    });
    (hosts || []).forEach(function (h) { (h.ips || []).forEach(function (ip) { (h.provider ? provider : own)[ip] = true; }); });
    Object.keys(ipdata || {}).sort(cmp).forEach(function (ip) {
      var rec = ipdata[ip];
      if (rec.cdn || rec.shared || (provider[ip] && !own[ip])) return;
      if ((rec.ports || []).some(function (p) { return p === 25 || p === 465 || p === 587; })) add(ip, "Mail-Port offen");
    });
    return Object.keys(out).slice(0, 15).sort(cmp).map(function (ip) { return { ip: ip, why: out[ip], lists: [] }; });
  }
  function reversed(ip) { return ip.split(".").reverse().join("."); }
  // 127.255.255.x heisst «Abfrage abgelehnt», nicht «gelistet»
  function answered(ips) { return ips.some(function (ip) { return /^127\.0\.\d+\.\d+$/.test(ip); }); }
  function isListed(ips) { return ips.some(function (ip) { return /^127\.0\.\d+\.\d+$/.test(ip) && ip !== "127.0.0.1"; }); }
  // RFC 5782: 127.0.0.2 steht auf jeder Liste, 127.0.0.1 auf keiner. Nur Listen, die das bestehen, werden benutzt.
  // DroneBL meldet für den Testeintrag 127.0.0.1, darum zählt hier jede Antwort ausser einer Ablehnung.
  async function mailBlacklists(dns, ips, zones) {
    var out = { ok: false, ips: ips, zones: [], dead: [] };
    if (!ips.length) { out.ok = true; return out; }
    var usable = (await pool(zones, 4, async function (z) {
      var pos = await dns.aWithCname("2.0.0.127." + z[0]), neg = await dns.aWithCname("1.0.0.127." + z[0]);
      return pos.ok && neg.ok && answered(pos.ips) && !neg.ips.length ? z : null;
    })).filter(Boolean);
    var jobs = [], failed = {};
    usable.forEach(function (z) { ips.forEach(function (x) { jobs.push([z, x]); }); });
    var hits = await pool(jobs, 6, async function (j) {
      var r = await dns.aWithCname(reversed(j[1].ip) + "." + j[0][0]);
      if (!r.ok) failed[j[0][0]] = true;
      return isListed(r.ips);
    });
    jobs.forEach(function (j, i) { if (hits[i]) j[1].lists.push(j[0][1]); });
    zones.forEach(function (z) { (usable.indexOf(z) >= 0 && !failed[z[0]] ? out.zones : out.dead).push(z[1]); });
    out.ok = out.zones.length > 0;
    return out;
  }

  // ------------------------------------------------------------ Domains auf Schadsoftware- und Phishing-Listen
  function wantedNames(name, base) {         // example.ch und alle Namen darüber bis zur registrierbaren Domain
    var out = [], l = name.split(".");
    for (var i = 0; i < l.length && under(l.slice(i).join("."), base); i++) out.push(l.slice(i).join("."));
    return out;
  }
  function listedDomains(text, names) {      // names: {geprüfter Name: [Schreibweisen, die zählen]}
    var want = Object.create(null), out = {};
    Object.keys(names).forEach(function (n) { names[n].forEach(function (x) { (want[x] = want[x] || []).push(n); }); });
    text.split("\n").forEach(function (line) {
      line = line.trim();
      if (want[line]) want[line].forEach(function (n) { out[n] = true; });
    });
    return Object.keys(out).sort(cmp);
  }

  // ------------------------------------------------------------ Cloud-Speicher
  // own: der Name gehört nachweislich zur Domain (CNAME zeigt darauf, oder Google hat die Domain beim Anlegen geprüft).
  // Alle übrigen Namen sind geraten und können einer anderen Firma gehören.
  function bucketNames(domain, label, hosts, cfg) {
    var out = [], seen = {};
    function add(kind, name, own) {
      var key = kind + ":" + name;
      if (seen[key] || !(kind === "azure" ? /^[a-z0-9]{3,24}$/ : BUCKET).test(name)) return;
      seen[key] = true; out.push({ kind: kind, name: name, own: own });
    }
    (hosts || []).forEach(function (h) {
      (h.cname || []).forEach(function (c) {
        var s3 = /^(.+?)\.s3(?:[.-](?:website|dualstack))?(?:[.-][a-z0-9-]+)?\.amazonaws\.com$/.exec(c), az = /^([a-z0-9]{3,24})\.blob\.core\.windows\.net$/.exec(c);
        if (c === "c.storage.googleapis.com") add("gcs", h.name, true);
        if (s3) add("s3", s3[1], true);
        if (az) add("azure", az[1], true);
      });
    });
    add("gcs", domain, true); add("gcs", "www." + domain, true);
    add("s3", domain, false); add("s3", "www." + domain, false);
    (cfg.suffixes || []).forEach(function (s) {
      add("gcs", label + s, false); add("s3", label + s, false); add("azure", (label + s).replace(/-/g, ""), false);
    });
    return out;
  }
  function s3Region(cnames) {                // Namen ausserhalb von us-east-1 verraten im DNS ihre Region, erfundene nicht
    for (var i = 0; i < cnames.length; i++) {
      // je nach Region: s3-w.eu-central-1, s3-r-w.…, s3-us-west-2-w oder s3-3-w (eu-west-1)
      var m = /^s3-(?:(?:r-)?w\.([a-z]+(?:-[a-z]+)+-\d)|([a-z]+(?:-[a-z]+)+-\d|3)-w)\.amazonaws\.com$/.exec(cnames[i]), region = m && (m[1] || m[2]);
      if (region && region !== "us-east-1") return region === "3" ? "eu-west-1" : region;
    }
    return null;
  }
  async function checkBuckets(names, dns, fetchJson) {
    var errors = 0;
    var found = await pool(names, 6, async function (b) {
      if (b.kind === "gcs") {
        // Fragt nur, was ein anonymer Besucher dürfte. Es werden keine Dateien aufgelistet oder gelesen.
        try {
          var d = await fetchJson("https://storage.googleapis.com/storage/v1/b/" + encodeURIComponent(b.name) + "/iam/testPermissions?permissions=storage.objects.list&permissions=storage.objects.create", { timeout: 15000, notFoundOk: true });
          if (!d) return null;
          var p = Array.isArray(d.permissions) ? d.permissions : [];
          return { kind: "gcs", name: b.name, own: b.own, access: [p.indexOf("storage.objects.list") >= 0 ? "list" : "", p.indexOf("storage.objects.create") >= 0 ? "write" : ""].filter(Boolean) };
        } catch (e) {
          if (e && (e.status === 401 || e.status === 403)) return { kind: "gcs", name: b.name, own: b.own, access: [] };
          errors++; return null;
        }
      }
      var r = await dns.aWithCname(b.name + (b.kind === "s3" ? ".s3.amazonaws.com" : ".blob.core.windows.net"));
      if (!r.ok) { errors++; return null; }
      // access null: der Speicher existiert, ein Browser kann aber nicht sehen, ob er offen ist
      if (b.kind === "s3" ? s3Region(r.cname) : r.ips.length) return { kind: b.kind, name: b.name, own: b.own, access: null };
      return null;
    });
    return { ok: errors * 5 <= names.length, checked: names.length, errors: errors, found: found.filter(Boolean) };
  }

  // ------------------------------------------------------------ Ablauf
  var listCache = {};
  async function collect(ctx) {
    var cfg = ctx.rules.sources || {}, reg = root.ECExtras.registrable(ctx.domain), src = ctx.sources, out = {};
    function why(e) { return "Fehler: " + ((e && e.message) || "nicht erreichbar"); }

    async function breaches() {
      try {
        var list = parseBreaches(await ctx.fetchJson("https://haveibeenpwned.com/api/v3/breaches?Domain=" + encodeURIComponent(reg.name), { timeout: 20000 }), reg.name);
        out.breaches = { ok: true, list: list };
        src["Have I Been Pwned"] = "ok (" + list.length + (list.length === 1 ? " Datenleck" : " Datenlecks") + ")";
      } catch (e) { out.breaches = { ok: false, list: [] }; src["Have I Been Pwned"] = why(e); }
    }
    async function mail() {
      out.mail = await mailBlacklists(ctx.dns, mailIps(ctx.domain, ctx.mail, ctx.hosts, ctx.ips), cfg.dnsbl || []);
      var m = out.mail;
      src["Mail-Blacklists"] = !m.ips.length ? "ok (keine eigenen Mail-Adressen)" : m.ok ? "ok (" + m.ips.length + (m.ips.length === 1 ? " Adresse" : " Adressen") + " auf " + m.zones.join(", ") + ")" : "Fehler: keine Liste nutzbar";
      if (m.dead.length) src["Mail-Blacklists ohne Antwort"] = "Fehler: " + m.dead.join(", ");
    }
    async function domains() {
      var la = ((ctx.lookalikes || {}).found || []).filter(function (x) { return !x.same_ns; }).map(function (x) { return x.domain; });
      try {
        if (!listCache[cfg.domain_list]) listCache[cfg.domain_list] = await ctx.fetchJson(cfg.domain_list, { timeout: 45000, text: true });
        var text = listCache[cfg.domain_list], own = {}, other = {};
        own[ctx.domain] = wantedNames(ctx.domain, reg.name);
        (ctx.hosts || []).forEach(function (h) { if (!own[h.name]) own[h.name] = [h.name]; });
        la.forEach(function (d) { other[d] = [d, "www." + d]; });
        out.domains = { ok: true, own: listedDomains(text, own), lookalikes: listedDomains(text, other) };
        src["Schadsoftware-Liste HaGeZi TIF"] = "ok (" + (Object.keys(own).length + la.length) + " Namen verglichen)";
      } catch (e) { delete listCache[cfg.domain_list]; out.domains = { ok: false, own: [], lookalikes: [] }; src["Schadsoftware-Liste HaGeZi TIF"] = why(e); }
    }
    async function buckets() {
      var b = out.buckets = await checkBuckets(bucketNames(ctx.domain, reg.label, ctx.hosts, cfg), ctx.dns, ctx.fetchJson);
      src["Cloud-Speicher (Google, AWS, Azure)"] = b.ok ? "ok (" + b.checked + " Namen, " + b.found.length + " vorhanden)" : "Fehler: " + b.errors + " von " + b.checked + " Abfragen fehlgeschlagen";
    }
    await Promise.all([breaches(), mail(), domains(), buckets()]);
    return out;
  }

  // Importierte Reports: nur bekannte Felder in der erwarteten Form übernehmen
  function clean(r) {
    if (!r || typeof r !== "object") return null;
    function arr(v, n) { return (Array.isArray(v) ? v : []).slice(0, n); }
    function txt(v, n) { return String(v === null || v === undefined ? "" : v).replace(/[\r\n]+/g, " ").slice(0, n); }
    function host(v) { return HOST.test(String(v)); }
    function part(k) { return r[k] && typeof r[k] === "object" ? r[k] : {}; }
    var b = part("breaches"), m = part("mail"), d = part("domains"), c = part("buckets");
    return {
      breaches: { ok: b.ok === true, list: arr(b.list, 20).filter(Boolean).map(function (x) {
        return { name: txt(x.name, 80), date: /^\d{4}-\d\d-\d\d$/.test(x.date) ? x.date : "", count: Math.max(0, Number(x.count) || 0), classes: arr(x.classes, 12).map(function (y) { return txt(y, 60); }), verified: x.verified !== false };
      }) },
      mail: { ok: m.ok === true, zones: arr(m.zones, 12).map(function (z) { return txt(z, 40); }), dead: arr(m.dead, 12).map(function (z) { return txt(z, 40); }),
              ips: arr(m.ips, 15).filter(function (x) { return x && IP4.test(String(x.ip)); }).map(function (x) { return { ip: x.ip, why: txt(x.why, 120), lists: arr(x.lists, 12).map(function (z) { return txt(z, 40); }) }; }) },
      domains: { ok: d.ok === true, own: arr(d.own, 100).filter(host), lookalikes: arr(d.lookalikes, 150).filter(host) },
      buckets: { ok: c.ok === true, checked: Number(c.checked) || 0, errors: Number(c.errors) || 0, found: arr(c.found, 100).filter(function (x) { return x && KINDS.indexOf(x.kind) >= 0 && BUCKET.test(String(x.name)); }).map(function (x) {
        return { kind: x.kind, name: x.name, own: x.own === true, access: Array.isArray(x.access) ? x.access.filter(function (a) { return a === "list" || a === "write"; }) : null };
      }) }
    };
  }

  root.ECSources = { collect: collect, clean: clean, _internal: { parseBreaches: parseBreaches, mailIps: mailIps, isListed: isListed, bucketNames: bucketNames, s3Region: s3Region,
                     listedDomains: listedDomains, wantedNames: wantedNames } };
  if (typeof module === "object" && module.exports) module.exports = root.ECSources;
})(typeof self !== "undefined" ? self : this);
