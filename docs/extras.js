/* exposure-check Zusatzmodule (Browser): Hosting/ASN, Drittanbieter, ähnliche Domains.
 * Alles über DNS-over-HTTPS, kein weiterer Dienst. Bewertet wird in engine.js.
 */
(function (root) {
  "use strict";

  var SLD2 = ["co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.jp", "com.br", "com.tr",
    "com.mx", "co.za", "co.in", "com.sg", "com.hk", "co.at", "or.at", "ac.at", "gv.at", "com.cn", "com.pl", "co.il", "com.ar"];
  var HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;

  function registrable(domain) {
    var l = domain.split(".");
    var n = l.length >= 3 && SLD2.indexOf(l.slice(-2).join(".")) >= 0 ? 3 : 2;
    return { label: l[l.length - n], tld: l.slice(l.length - n + 1).join("."), name: l.slice(-n).join(".") };
  }
  // Geteilt heisst: mehr als drei fremde Organisationen auf derselben Adresse. Viele Hostnamen einer
  // einzigen Zweitdomain (eigene Marke, rDNS des Hosters) machen eine Adresse nicht zur geteilten.
  function isShared(hostnames, domain) {
    var orgs = {};
    (hostnames || []).forEach(function (n) {
      n = String(n).toLowerCase();
      if (!(n === domain || n.slice(-domain.length - 1) === "." + domain)) orgs[registrable(n).name] = true;
    });
    return Object.keys(orgs).length > 3;
  }
  function suffixMatch(host, suffix) { return host === suffix || host.slice(-suffix.length - 1) === "." + suffix; }

  async function pool(items, size, fn) {
    var out = new Array(items.length), idx = 0;
    async function worker() { while (idx < items.length) { var i = idx++; out[i] = await fn(items[i], i); } }
    var ws = [];
    for (var k = 0; k < Math.min(size, items.length); k++) ws.push(worker());
    await Promise.all(ws);
    return out;
  }

  // ------------------------------------------------------------ ASN und Netz-Land (Team Cymru über DNS)
  function parseOrigin(txt) {
    var p = String(txt).split("|").map(function (x) { return x.trim(); });
    if (p.length < 3 || !/^\d+/.test(p[0])) return null;
    return { asn: p[0].split(/\s+/)[0], prefix: p[1], cc: p[2] };
  }
  function parseAsName(txt) {
    var p = String(txt).split("|").map(function (x) { return x.trim(); });
    return p.length >= 5 ? p[4] : "";
  }
  async function asnLookup(dns, ips) {
    var info = {}, names = {}, errors = 0;
    await pool(ips, 6, async function (ip) {
      if (!/^\d+\.\d+\.\d+\.\d+$/.test(ip)) return;
      var t = await dns.txt(ip.split(".").reverse().join(".") + ".origin.asn.cymru.com");
      var o = t.length ? parseOrigin(t[0]) : null;
      if (o) info[ip] = o; else errors++;
    });
    var asns = {};
    Object.keys(info).forEach(function (ip) { asns[info[ip].asn] = true; });
    await pool(Object.keys(asns), 6, async function (asn) {
      var t = await dns.txt("AS" + asn + ".asn.cymru.com");
      names[asn] = t.length ? parseAsName(t[0]) : "";
    });
    Object.keys(info).forEach(function (ip) { info[ip].name = names[info[ip].asn] || ""; });
    return { info: info, errors: errors };
  }

  // ------------------------------------------------------------ Drittanbieter (4th parties)
  function spfIncludes(record) {
    return String(record || "").split(/\s+/).map(function (t) { return t.toLowerCase().replace(/^[+~?-]/, ""); })
      .filter(function (t) { return t.indexOf("include:") === 0 || t.indexOf("redirect=") === 0; })
      .map(function (t) { return t.split(/[:=]/)[1] || ""; });
  }
  function detectVendors(rules, mail, hosts, apexTxt) {
    var v = rules.vendors || {}, out = {};
    function add(name, cat, ev) {
      if (!out[name]) out[name] = { name: name, category: cat, evidence: [] };
      if (out[name].evidence.indexOf(ev) < 0 && out[name].evidence.length < 4) out[name].evidence.push(ev);
    }
    function bySuffix(list, host, label) {
      (list || []).forEach(function (r) { if (suffixMatch(host, r[0])) add(r[1], r[2], label + host); });
    }
    mail = mail || {};
    (mail.mx || []).forEach(function (h) { bySuffix(v.mx, h, "MX: "); });
    ((mail.spf && mail.spf.records) || []).forEach(function (rec) {
      spfIncludes(rec).forEach(function (inc) { bySuffix(v.spf, inc, "SPF: "); });
    });
    (mail.ns || []).forEach(function (h) {
      (v.ns || []).forEach(function (r) { if (new RegExp(r[0], "i").test("." + h)) add(r[1], r[2], "NS: " + h); });
    });
    (apexTxt || []).forEach(function (t) {
      (v.txt || []).forEach(function (r) { if (new RegExp(r[0], "i").test(t)) add(r[1], r[2], "TXT-Verifikation"); });
    });
    (hosts || []).forEach(function (h) { if (h.provider) add(h.provider, "Hosting / CDN", "CNAME: " + h.name); });
    return Object.keys(out).map(function (k) { return out[k]; }).sort(function (a, b) {
      return a.category < b.category ? -1 : a.category > b.category ? 1 : a.name < b.name ? -1 : 1;
    });
  }

  // ------------------------------------------------------------ Ähnliche Domains (Typosquatting)
  var GLYPH = { o: ["0"], "0": ["o"], l: ["1", "i"], i: ["1", "l"], "1": ["l", "i"], e: ["3"], a: ["4"], s: ["5", "z"], z: ["s"],
    m: ["rn", "n"], n: ["m"], w: ["vv"], u: ["v"], v: ["u"], c: ["k"], k: ["c"], g: ["q"], q: ["g"], b: ["d"], d: ["b"] };

  function permutations(label, tld, cfg) {
    cfg = cfg || {};
    var set = {}, i;
    function add(l, t) { var d = l + "." + (t || tld); if (l && l !== label || (t && t !== tld)) { if (HOST_RE.test(d)) set[d] = true; } }
    if (label.length >= 3) {
      for (i = 0; i < label.length; i++) add(label.slice(0, i) + label.slice(i + 1));                         // Auslassung
      for (i = 0; i < label.length - 1; i++) add(label.slice(0, i) + label[i + 1] + label[i] + label.slice(i + 2)); // Vertauschung
      for (i = 0; i < label.length; i++) add(label.slice(0, i) + label[i] + label.slice(i));                  // Verdopplung
      for (i = 0; i < label.length; i++) (GLYPH[label[i]] || []).forEach(function (g) { add(label.slice(0, i) + g + label.slice(i + 1)); });
      for (i = 1; i < label.length; i++) add(label.slice(0, i) + "-" + label.slice(i));                       // Bindestrich
    }
    (cfg.tlds || []).forEach(function (t) { if (t !== tld) add(label, t); });
    (cfg.keywords || []).forEach(function (k) { add(label + "-" + k); add(label + k); });
    return Object.keys(set).sort().slice(0, cfg.max || 150);
  }

  async function lookalikes(domain, dns, rules, ownNs, log) {
    var reg = registrable(domain), cfg = rules.lookalike || {};
    var cands = permutations(reg.label, reg.tld, cfg).filter(function (d) { return d !== reg.name; });
    if (log) log("  " + cands.length + " Varianten von " + reg.name + " prüfen");
    var own = (ownNs || []).slice().sort().join(",");
    var found = await pool(cands, 10, async function (d) {
      var ns = await dns.ns(d);
      if (!ns.length) return null;
      var a = await dns.aWithCname(d), mx = await dns.mx(d);
      return { domain: d, ips: a.ips.slice(0, 3), mx: mx.length > 0 && !(mx.length === 1 && !mx[0][1]),
               same_ns: !!own && ns.slice().sort().join(",") === own };
    });
    return { checked: cands.length, found: found.filter(Boolean) };
  }

  // DKIM: Schlüssellänge aus dem p=-Wert schätzen (Länge des DER-kodierten Public Keys)
  function dkimKeyBits(txt) {
    var m = /(?:^|;)\s*p=([A-Za-z0-9+\/=\s]*)/.exec(String(txt));
    if (!m) return null;
    if (/(?:^|;)\s*k=ed25519/i.test(txt)) return 256;
    var b64 = m[1].replace(/\s+/g, "");
    if (!b64) return 0;
    var bytes = Math.floor(b64.length * 3 / 4) - (b64.slice(-2) === "==" ? 2 : b64.slice(-1) === "=" ? 1 : 0);
    return bytes >= 520 ? 4096 : bytes >= 380 ? 3072 : bytes >= 260 ? 2048 : bytes >= 130 ? 1024 : 512;
  }

  root.ECExtras = { registrable: registrable, isShared: isShared, asnLookup: asnLookup, detectVendors: detectVendors, permutations: permutations,
                    lookalikes: lookalikes, dkimKeyBits: dkimKeyBits, parseOrigin: parseOrigin, parseAsName: parseAsName,
                    spfIncludes: spfIncludes };
  if (typeof module === "object" && module.exports) module.exports = root.ECExtras;
})(typeof self !== "undefined" ? self : this);
