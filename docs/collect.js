/* exposure-check Browser-Collector: nutzt nur öffentliche APIs mit CORS-Freigabe.
 * DNS über DNS-over-HTTPS (Google, Fallback Cloudflare), CT über crt.sh und Cert Spotter,
 * Ports und CVEs über Shodan InternetDB, Anreicherung über CISA KEV, FIRST EPSS und die CVE-Liste.
 * Datenlecks, Mail-Blacklists, Schadsoftware-Liste und Cloud-Speicher stehen in sources.js.
 */
(function (root) {
  "use strict";

  var VERSION = "1.8.0";
  var TYPES = { A: 1, NS: 2, CNAME: 5, PTR: 12, MX: 15, TXT: 16, AAAA: 28, DS: 43, CAA: 257 };
  var HOST_RE = /^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$/;
  var IPV4_RE = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;
  var KEV_URL = "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json";

  function normalizeDomain(v) {
    var d = String(v || "").trim().toLowerCase().replace(/^[a-z]+:\/\//, "").split("/")[0].split(":")[0].replace(/^\.+|\.+$/g, "");
    if (d.indexOf("www.") === 0) d = d.slice(4);
    if (!HOST_RE.test(d)) throw new Error("Ungültige Domain");
    return d;
  }
  function isPublicIp(ip) {
    if (!IPV4_RE.test(ip)) return false;
    var p = ip.split(".").map(Number);
    return !(p[0] === 0 || p[0] === 10 || p[0] === 127 || p[0] >= 224 || (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||
      (p[0] === 169 && p[1] === 254) || (p[0] === 172 && p[1] >= 16 && p[1] <= 31) || (p[0] === 192 && p[1] === 168));
  }
  function sleep(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  // Timeout gilt bis nach dem Lesen des Bodys. 404 ist nur dort "keine Daten", wo der Dienst das so meint.
  async function fetchJson(url, opts) {
    opts = opts || {};
    var ctrl = new AbortController();
    var timer = setTimeout(function () { ctrl.abort(); }, opts.timeout || 20000);
    try {
      var r = await fetch(url, { headers: opts.headers || {}, signal: ctrl.signal, referrerPolicy: "no-referrer", credentials: "omit" });
      if (r.status === 404 && opts.notFoundOk) return null;
      if (!r.ok) { var e = new Error(r.status === 429 ? "Rate-Limit" : "HTTP " + r.status); e.status = r.status; throw e; }
      return opts.text ? await r.text() : await r.json();
    } catch (err) {
      if (err && err.name === "AbortError") throw new Error("Zeitüberschreitung");
      throw err;
    } finally { clearTimeout(timer); }
  }
  async function withRetry(fn, retries) {
    for (var i = 0; ; i++) {
      try { return await fn(); } catch (e) {
        if (i >= (retries || 0)) throw e;
        await sleep(e && e.status === 429 ? 2000 * (i + 1) : 500);
      }
    }
  }
  // Steuerung von aussen (Bühne): gate hält zwischen zwei Abfragen an, turbo verdoppelt die parallelen DNS-Abfragen.
  var control = { gate: null, turbo: null, feed: null };
  // Zeilen für die Bildschirme der Bühne. Reine Anzeige: Fehler hier dürfen die Prüfung nie stören.
  function feed(phase, lines) { if (control.feed) { try { control.feed(phase, lines); } catch (e) { /* egal */ } } }
  async function pool(items, size, fn, boostable) {
    var out = new Array(items.length), idx = 0;
    if (boostable && control.turbo && control.turbo()) size *= 2;
    async function worker() { while (idx < items.length) { if (control.gate) await control.gate(); var i = idx++; out[i] = await fn(items[i], i); } }
    var ws = [];
    for (var k = 0; k < Math.min(size, items.length); k++) ws.push(worker());
    await Promise.all(ws);
    return out;
  }

  // ------------------------------------------------------------ DNS over HTTPS
  // Drei Zustände: Werte, leer (Status 0 oder 3) oder Fehler (z. B. SERVFAIL, Netzwerk). Fehler sind kein "Record fehlt".
  function Resolver() { this.cache = {}; this.failed = {}; this.errors = 0; this.queries = 0; }
  Resolver.prototype.query = function (name, type) {
    var key = name + "|" + type;
    if (!this.cache[key]) this.cache[key] = this._query(name, type);
    return this.cache[key];
  };
  Resolver.prototype._query = async function (name, type) {
    var code = TYPES[type];
    this.queries++;
    var providers = [
      function () { return fetchJson("https://dns.google/resolve?name=" + encodeURIComponent(name) + "&type=" + code + "&edns_client_subnet=0.0.0.0/0", { timeout: 10000 }); },
      function () { return fetchJson("https://cloudflare-dns.com/dns-query?name=" + encodeURIComponent(name) + "&type=" + code, { headers: { accept: "application/dns-json" }, timeout: 10000 }); }
    ];
    for (var i = 0; i < providers.length; i++) {
      try {
        var d = await withRetry(providers[i], 1);
        if (d && (d.Status === 0 || d.Status === 3)) {
          return { ok: true, status: d.Status, answers: (d.Answer || []).map(function (a) { return { type: a.type, data: a.data }; }) };
        }
      } catch (e) { /* nächster Anbieter */ }
    }
    this.errors++;
    this.failed[name + "|" + type] = true;
    return { ok: false, status: -1, answers: [] };
  };
  Resolver.prototype.isErr = function (name, type) { return !!this.failed[name + "|" + type]; };
  function unquoteTxt(data) {
    data = String(data);
    if (data.charAt(0) !== '"') return data;
    var out = "", re = /"((?:[^"\\]|\\.)*)"/g, m;
    while ((m = re.exec(data))) out += m[1];
    return out.replace(/\\(\d{3})/g, function (_, n) { return String.fromCharCode(parseInt(n, 10)); }).replace(/\\(.)/g, "$1");
  }
  function decodeGenericCaa(data) {
    var m = /^\\#\s+\d+\s+([0-9a-fA-F\s]+)$/.exec(String(data));
    if (!m) return String(data);
    var hex = m[1].replace(/\s+/g, ""), bytes = [];
    for (var i = 0; i < hex.length; i += 2) bytes.push(parseInt(hex.substr(i, 2), 16));
    var tlen = bytes[1];
    return bytes[0] + " " + String.fromCharCode.apply(null, bytes.slice(2, 2 + tlen)) + ' "' + String.fromCharCode.apply(null, bytes.slice(2 + tlen)) + '"';
  }
  function strip(n) { return String(n).replace(/\.$/, "").toLowerCase(); }

  Resolver.prototype.txt = async function (name) {
    var r = await this.query(name, "TXT");
    return r.answers.filter(function (a) { return a.type === 16; }).map(function (a) { return unquoteTxt(a.data); });
  };
  Resolver.prototype.aWithCname = async function (name) {
    var r = await this.query(name, "A"), ips = [], cn = [];
    r.answers.forEach(function (a) {
      if (a.type === 1) { if (ips.indexOf(a.data) < 0) ips.push(a.data); }
      else if (a.type === 5) cn.push(strip(a.data));
    });
    ips.sort();
    return { ips: ips, cname: cn, ok: r.ok, status: r.status };
  };
  Resolver.prototype.mx = async function (name) {
    var r = await this.query(name, "MX");
    return r.answers.filter(function (a) { return a.type === 15; }).map(function (a) {
      var p = String(a.data).split(/\s+/); return [parseInt(p[0], 10), strip(p[1] || "")];
    }).sort(function (a, b) { return a[0] - b[0] || (a[1] < b[1] ? -1 : 1); });
  };
  Resolver.prototype.ns = async function (name) {
    var r = await this.query(name, "NS");
    return r.answers.filter(function (a) { return a.type === 2; }).map(function (a) { return strip(a.data); }).sort();
  };
  Resolver.prototype.caa = async function (name) {
    var r = await this.query(name, "CAA");
    return r.answers.filter(function (a) { return a.type === 257; }).map(function (a) { return decodeGenericCaa(a.data); });
  };
  // Reverse-DNS: true (PTR vorhanden), false (keiner), null (Abfrage fehlgeschlagen)
  Resolver.prototype.hasPtr = async function (ip) {
    var name = ip.split(".").reverse().join(".") + ".in-addr.arpa", r = await this.query(name, "PTR");
    return r.ok ? r.answers.some(function (a) { return a.type === 12; }) : null;
  };
  Resolver.prototype.ds = async function (name) {
    var r = await this.query(name, "DS");
    return r.ok ? r.answers.some(function (a) { return a.type === 43; }) : null;
  };

  // ------------------------------------------------------------ Discovery
  function cleanNames(list, domain) {
    var out = {};
    list.forEach(function (entry) {
      String(entry || "").split("\n").forEach(function (n) {
        n = n.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
        if (n && (n === domain || n.slice(-domain.length - 1) === "." + domain) && HOST_RE.test(n)) out[n] = true;
      });
    });
    return Object.keys(out);
  }
  // Verwandte Domains: andere registrierbare Domains, die im selben Zertifikat stehen wie die geprüfte.
  // Zertifikate von CDNs und Hostern tragen fremde Kunden, deshalb zählt nur, was mehrfach vorkommt oder nicht beim Anbieter liegt.
  function relatedDomains(certs, domain, rules) {
    var own = root.ECExtras.registrable(domain).name, hits = {}, skip = Object.keys(rules.cname_providers || {}).concat(rules.related_skip || []);
    certs.forEach(function (names) {
      var seen = {};
      (names || []).forEach(function (entry) {
        String(entry || "").split("\n").forEach(function (n) {
          n = n.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
          if (!n || !HOST_RE.test(n) || n === domain || n.slice(-domain.length - 1) === "." + domain) return;
          var reg = root.ECExtras.registrable(n).name;
          if (reg === own || suffixOf(skip, n) || names.length > 40) return;       // Sammelzertifikate grosser Anbieter auslassen
          seen[reg] = true;
        });
      });
      Object.keys(seen).forEach(function (r) { hits[r] = (hits[r] || 0) + 1; });
    });
    return Object.keys(hits).map(function (d) { return { domain: d, certs: hits[d] }; })
      .sort(function (a, b) { return (b.certs - a.certs) || (a.domain < b.domain ? -1 : 1); }).slice(0, 25);
  }
  // crt.sh ist oft langsam oder überlastet: crt.sh und Cert Spotter parallel abfragen und vereinigen.
  async function ctNames(domain, sources, rules) {
    var certs = [];
    function fail(name) { return function (e) { sources[name] = "Fehler: " + (e.message || "nicht erreichbar"); return []; }; }
    var crt = fetchJson("https://crt.sh/?q=" + encodeURIComponent("%." + domain) + "&output=json", { timeout: 30000 })
      .then(function (d) {
        var rows = Array.isArray(d) ? d : [];
        var n = cleanNames(rows.map(function (r) { return r.name_value; }).concat(rows.map(function (r) { return r.common_name; })), domain);
        sources["crt.sh"] = "ok (" + n.length + " Namen)";
        return n;
      }, fail("crt.sh"));
    var spot = fetchJson("https://api.certspotter.com/v1/issuances?domain=" + encodeURIComponent(domain) + "&include_subdomains=true&expand=dns_names", { timeout: 30000 })
      .then(function (d) {
        (Array.isArray(d) ? d : []).forEach(function (r) { certs.push(r.dns_names || []); });
        var n = cleanNames((Array.isArray(d) ? d : []).reduce(function (acc, r) { return acc.concat(r.dns_names || []); }, []), domain);
        sources["certspotter"] = "ok (" + n.length + " Namen)";
        return n;
      }, fail("certspotter"));
    var all = {};
    (await crt).concat(await spot).forEach(function (n) { all[n] = true; });
    var out = Object.keys(all);
    out.related = relatedDomains(certs, domain, rules || {});
    return out;
  }
  function suffixOf(list, host) {
    for (var i = 0; i < list.length; i++) if (host === list[i] || host.slice(-list[i].length - 1) === "." + list[i]) return list[i];
    return null;
  }
  function providerFromCname(cnames, rules) {
    var prov = rules.cname_providers || {};
    var keys = Object.keys(prov).sort(function (a, b) { return b.length - a.length; });
    for (var i = 0; i < cnames.length; i++) { var s = suffixOf(keys, cnames[i]); if (s) return prov[s]; }
    return null;
  }
  function randomLabel() {
    var s = "", chars = "abcdefghijklmnopqrstuvwxyz0123456789";
    for (var i = 0; i < 20; i++) s += chars.charAt(Math.floor(Math.random() * chars.length));
    return s;
  }

  // ------------------------------------------------------------ Mail
  function parseSpf(record) {
    var terms = record.split(/\s+/).slice(1), allQ = null, redirect = null, includes = [], lookups = 0, ptr = false;
    terms.forEach(function (t) {
      var tl = t.toLowerCase();
      var q = "+-~?".indexOf(tl.charAt(0)) >= 0 ? tl.charAt(0) : "+";
      var body = "+-~?".indexOf(tl.charAt(0)) >= 0 ? tl.slice(1) : tl;
      if (body === "all") allQ = q + "all";
      else if (body.indexOf("redirect=") === 0) { redirect = body.split("=")[1]; lookups++; }
      else if (body.indexOf("include:") === 0) { includes.push(body.split(":")[1]); lookups++; }
      else if (body === "a" || body === "mx" || body === "ptr" || /^(a:|a\/|mx:|mx\/|ptr:|exists:)/.test(body)) {
        lookups++;
        if (body === "ptr" || body.indexOf("ptr:") === 0) ptr = true;
      }
    });
    return { all: allQ, redirect: redirect, includes: includes, lookups: lookups, ptr: ptr };
  }
  async function spfRecords(dns, name) {
    return (await dns.txt(name)).filter(function (t) { return /^v=spf1(\s|$)/i.test(t); });
  }
  async function countSpfLookups(dns, record, depth, seen) {
    var p = parseSpf(record), total = p.lookups;
    if (depth >= 8) return total;
    var targets = p.includes.concat(p.redirect ? [p.redirect] : []);
    for (var i = 0; i < targets.length; i++) {
      if (seen[targets[i]]) continue;
      seen[targets[i]] = true;
      var recs = await spfRecords(dns, targets[i]);
      if (recs.length) total += await countSpfLookups(dns, recs[0], depth + 1, seen);
    }
    return total;
  }
  function parseDmarc(record) {
    var tags = {};
    record.split(";").forEach(function (part) {
      var i = part.indexOf("=");
      if (i > 0) tags[part.slice(0, i).trim().toLowerCase()] = part.slice(i + 1).trim();
    });
    return tags;
  }
  function isDmarc(t) { return /^v=dmarc1(\s|;|$)/i.test(t); }

  async function collectMail(domain, dns, rules) {
    var out = {}, errors = [], reg = root.ECExtras.registrable(domain);
    var mx = await dns.mx(domain);
    if (dns.isErr(domain, "MX")) errors.push("mx");
    out.mx = mx.map(function (m) { return m[1]; });
    out.null_mx = mx.length === 1 && (mx[0][1] === "" || mx[0][1] === ".");
    out.ns = await dns.ns(domain);
    if (dns.isErr(domain, "NS")) errors.push("ns");

    var spf = await spfRecords(dns, domain);
    if (dns.isErr(domain, "TXT")) errors.push("spf");
    var spfInfo = { records: spf, all: null, redirect: null, lookups: 0, ptr: false };
    if (spf.length === 1) {
      var p = parseSpf(spf[0]);
      spfInfo.all = p.all; spfInfo.redirect = p.redirect; spfInfo.ptr = p.ptr;
      spfInfo.lookups = await countSpfLookups(dns, spf[0], 0, {});
      if (p.all === null && p.redirect) {
        var rr = await spfRecords(dns, p.redirect);
        if (rr.length) spfInfo.all = parseSpf(rr[0]).all;
      }
    }
    out.spf = spfInfo;

    var dmarc = (await dns.txt("_dmarc." + domain)).filter(isDmarc), inherited = null;
    if (dns.isErr("_dmarc." + domain, "TXT")) errors.push("dmarc");
    else if (!dmarc.length && reg.name !== domain) {
      // RFC 7489: ohne eigenen Record gilt die Richtlinie der Organisationsdomain (sp, sonst p)
      var org = (await dns.txt("_dmarc." + reg.name)).filter(isDmarc);
      if (dns.isErr("_dmarc." + reg.name, "TXT")) errors.push("dmarc");
      else if (org.length) { dmarc = org; inherited = reg.name; }
    }
    var tags = dmarc.length === 1 ? parseDmarc(dmarc[0]) : {};
    if (inherited && tags.p) { tags.p = tags.sp || tags.p; delete tags.sp; }
    out.dmarc = { records: dmarc, tags: tags, inherited_from: inherited };

    var sels = rules.dkim_selectors || [], dkimErr = 0;
    var keys = (await pool(sels, 6, async function (sel) {
      var name = sel + "._domainkey." + domain, t = await dns.txt(name);
      if (dns.isErr(name, "TXT")) dkimErr++;
      var rec = t.filter(function (x) { return /(^|;)\s*p=/i.test(x); })[0];
      var bits = rec ? root.ECExtras.dkimKeyBits(rec) : 0;      // p= leer: widerrufener Schlüssel
      return bits ? { selector: sel, bits: bits, type: /(^|;)\s*k=ed25519/i.test(rec) ? "ed25519" : "rsa" } : null;
    })).filter(Boolean);
    out.dkim = { found: keys.map(function (k) { return k.selector; }), checked: sels, keys: keys };
    if (!keys.length && dkimErr) errors.push("dkim");

    var sts = (await dns.txt("_mta-sts." + domain)).filter(function (t) { return /^v=stsv1/i.test(t); });
    if (dns.isErr("_mta-sts." + domain, "TXT")) errors.push("mta_sts");
    out.mta_sts = { txt: sts[0] || null, mode: null };
    var rpt = (await dns.txt("_smtp._tls." + domain)).filter(function (t) { return /^v=tlsrptv1/i.test(t); });
    if (dns.isErr("_smtp._tls." + domain, "TXT")) errors.push("tlsrpt");
    out.tlsrpt = rpt[0] || null;

    // CAA gilt auch, wenn er auf einer übergeordneten Domain steht (RFC 8659)
    var caa = [], labels = domain.split("."), stop = reg.name.split(".").length;
    for (var n = labels.length; n >= stop && !caa.length; n--) {
      var cname = labels.slice(labels.length - n).join(".");
      caa = await dns.caa(cname);
      if (dns.isErr(cname, "CAA")) { errors.push("caa"); break; }
    }
    out.caa = caa;
    // Reverse-DNS der Mailserver und Verteilung der Nameserver auf Netze
    out.mx_ptr = await pool(out.mx.filter(function (h) { return HOST_RE.test(h); }).slice(0, 5), 5, async function (h) {
      var ip = (await dns.aWithCname(h)).ips[0];
      return ip && isPublicIp(ip) ? { host: h, ip: ip, ptr: await dns.hasPtr(ip) } : null;
    }).then(function (l) { return l.filter(Boolean); });
    out.ns_ips = {};
    await pool(out.ns.slice(0, 8), 4, async function (n) { out.ns_ips[n] = (await dns.aWithCname(n)).ips.filter(isPublicIp).slice(0, 4); });
    out.dnssec = await dns.ds(reg.name);
    out.errors = errors;
    return out;
  }

  // ------------------------------------------------------------ Shodan, Reputation, CVEs
  async function lookupIps(ips, sources, log) {
    var errors = 0, done = 0;
    var res = await pool(ips, 3, async function (ip) {
      var rec = { hostnames: [], ports: [], tags: [], cpes: [], vulns: [], services: [], cdn: false, shared: false, source: "keine Daten" };
      try {
        var d = await withRetry(function () { return fetchJson("https://internetdb.shodan.io/" + ip, { timeout: 20000, notFoundOk: true }); }, 2);
        if (d && d.ip) {
          rec.source = "internetdb"; rec.hostnames = d.hostnames || []; rec.ports = (d.ports || []).slice().sort(function (a, b) { return a - b; });
          rec.tags = d.tags || []; rec.cpes = d.cpes || []; rec.vulns = (d.vulns || []).slice().sort();
        }
      } catch (e) { errors++; rec.source = "Fehler"; }
      rec.cdn = rec.tags.indexOf("cdn") >= 0;
      feed("ports", [ip + (rec.ports.length ? " :" + rec.ports.slice(0, 6).join(",") : rec.source === "Fehler" ? " Fehler" : " zu")]);
      if (++done % 10 === 0) log("  " + done + "/" + ips.length + " IPs abgefragt");
      await sleep(120);
      return [ip, rec];
    });
    sources.internetdb = errors ? errors + " von " + ips.length + " Abfragen fehlgeschlagen" + (errors === ips.length ? " (evtl. durch Browser, Werbeblocker oder Netzwerk blockiert)" : "") : "ok";
    var out = {};
    res.forEach(function (x) { out[x[0]] = x[1]; });
    return out;
  }

  async function blocklist(ipdata, rules, sources) {
    if (!rules.blocklist_url) return;
    try {
      var txt = await fetchJson(rules.blocklist_url, { timeout: 30000, text: true });
      var set = {}, n = 0;
      txt.split("\n").forEach(function (line) { var ip = line.split(/\s+/)[0]; if (IPV4_RE.test(ip)) { set[ip] = true; n++; } });
      Object.keys(ipdata).forEach(function (ip) { ipdata[ip].blocklisted = !!set[ip]; });
      sources["Blockliste ipsum"] = "ok (" + n + " Adressen)";
    } catch (e) { sources["Blockliste ipsum"] = "Fehler: " + (e.message || "nicht erreichbar"); }
  }

  // CVEDB von Shodan erlaubt keine Browser-Anfragen. Darum: CISA KEV, FIRST EPSS und CVSS aus der CVE-Liste.
  var kevCache = null;
  function metricFromRecord(d) {
    var c = (d && d.containers) || {}, groups = [(c.cna && c.cna.metrics) || []];
    (c.adp || []).forEach(function (a) { groups.push(a.metrics || []); });
    var keys = ["cvssV3_1", "cvssV3_0", "cvssV4_0", "cvssV2_0"];
    for (var k = 0; k < keys.length; k++) for (var g = 0; g < groups.length; g++) for (var i = 0; i < groups[g].length; i++) {
      var m = groups[g][i][keys[k]];
      if (m && typeof m.baseScore === "number") return m;
    }
    return null;
  }
  function cvssFromRecord(d) { var m = metricFromRecord(d); return m ? m.baseScore : null; }
  function summaryFromRecord(d) {
    var desc = (d && d.containers && d.containers.cna && d.containers.cna.descriptions) || [];
    var en = desc.filter(function (x) { return /^en/i.test(x.lang || ""); })[0] || desc[0];
    return en ? String(en.value || "").slice(0, 300) : "";
  }
  // Produkt und betroffene Versionen: zuerst laut Herausgeber des Eintrags, sonst laut CISA
  function affectedFromRecord(c) {
    var out = { vendor: "", product: "", affected: [] }, cisa = (c.adp || []).filter(function (x) { return (x.providerMetadata || {}).shortName === "CISA-ADP"; });
    function text(v) { v = String(v === null || v === undefined ? "" : v).trim(); return /^(n\/a|unspecified|unknown|-)$/i.test(v) ? "" : v.slice(0, 80); }
    [c.cna || {}].concat(cisa).some(function (x) {
      (x.affected || []).forEach(function (a) {
        var name = text(a.product) || text(a.packageName);
        if (!name || (out.product && name !== out.product)) return;           // nur das erste genannte Produkt
        if (!out.product) { out.product = name; out.vendor = text(a.vendor); }
        (a.versions || []).forEach(function (v) {
          if (v.status !== "affected" || v.versionType === "rpm" || v.versionType === "git" || out.affected.length >= 8) return;
          var to = text(v.lessThan), incl = text(v.lessThanOrEqual), r = { from: text(v.version), to: to || incl, incl: !to && !!incl };
          if (r.from || r.to) out.affected.push(r);
        });
      });
      return !!out.product;
    });
    return out;
  }
  // Zusatzangaben aus dem CVE-Eintrag: Art der Schwachstelle, bestritten, von Red Hat behobene Paketversionen
  function detailsFromRecord(d) {
    var c = (d && d.containers) || {}, all = [c.cna || {}].concat(c.adp || []), out = { cwe: "", disputed: ((c.cna || {}).tags || []).indexOf("disputed") >= 0, fixed: [] };
    var metric = metricFromRecord(d), day = String(((d && d.cveMetadata) || {}).datePublished || "").slice(0, 10);
    out.vector = metric && /^[\w:.\/]{1,120}$/.test(metric.vectorString || "") ? metric.vectorString : "";
    out.published = /^\d{4}-\d\d-\d\d$/.test(day) ? day : "";
    Object.assign(out, affectedFromRecord(c));
    all.forEach(function (x) {
      (x.problemTypes || []).forEach(function (p) {
        (p.descriptions || []).forEach(function (t) { if (!out.cwe && /^CWE-\d+$/.test(t.cweId || "")) out.cwe = t.cweId; });
      });
      (x.affected || []).forEach(function (a) {
        if (!/^Red Hat Enterprise Linux \d+$/.test(a.product || "")) return;
        (a.versions || []).forEach(function (v) {
          if (v.versionType !== "rpm" || v.status !== "unaffected") return;
          var t = a.product + ": " + String(v.version || "").replace(/^\d+:/, "").slice(0, 60);
          if (out.fixed.indexOf(t) < 0 && out.fixed.length < 10) out.fixed.push(t);
        });
      });
    });
    return out;
  }
  function cvelistUrl(cve) {
    var m = /^CVE-(\d{4})-(\d{4,})$/.exec(cve);
    return m ? "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/" + m[1] + "/" + Math.floor(parseInt(m[2], 10) / 1000) + "xxx/" + cve + ".json" : null;
  }
  function cveRecency(a, b) {
    var ma = /^CVE-(\d+)-(\d+)$/.exec(a) || [0, 0, 0], mb = /^CVE-(\d+)-(\d+)$/.exec(b) || [0, 0, 0];
    return (mb[1] - ma[1]) || (mb[2] - ma[2]);
  }
  async function enrichCves(cves, sources) {
    var out = {}, limit = 150;
    cves.forEach(function (c) { out[c] = { cvss: null, epss: null, kev: false, ransomware: false, summary: "", cwe: "", disputed: false, fixed: [],
      vector: "", published: "", vendor: "", product: "", affected: [], kev_added: "" }; });
    try {   // KEV über alle CVEs, nicht nur über die angereicherten
      if (!kevCache) kevCache = await withRetry(function () { return fetchJson(KEV_URL, { timeout: 45000 }); }, 1);
      if (!Array.isArray(kevCache.vulnerabilities)) throw new Error("unerwartetes Format");
      kevCache.vulnerabilities.forEach(function (v) {
        var o = out[v.cveID];
        if (!o) return;
        o.kev = true; o.ransomware = v.knownRansomwareCampaignUse === "Known";
        o.kev_added = /^\d{4}-\d\d-\d\d$/.test(v.dateAdded || "") ? v.dateAdded : "";
        o.vendor = String(v.vendorProject || "").slice(0, 80); o.product = String(v.product || "").slice(0, 80);
      });
      sources["CISA KEV"] = "ok (Katalog " + (kevCache.catalogVersion || "?") + ")";
    } catch (e) { kevCache = null; sources["CISA KEV"] = "Fehler: " + (e.message || "nicht erreichbar"); }
    // Limit: KEV zuerst, dann die neuesten
    var list = cves.slice().sort(function (a, b) { return (out[b].kev - out[a].kev) || cveRecency(a, b); }).slice(0, limit);
    try {
      for (var i = 0; i < list.length; i += 100) {
        var d = await withRetry(function () { return fetchJson("https://api.first.org/data/v1/epss?cve=" + list.slice(i, i + 100).join(","), { timeout: 20000 }); }, 1);
        (d.data || []).forEach(function (r) { if (out[r.cve]) out[r.cve].epss = parseFloat(r.epss); });
      }
      sources["FIRST EPSS"] = "ok";
    } catch (e) { sources["FIRST EPSS"] = "Fehler: " + (e.message || "nicht erreichbar"); }
    var errors = 0, missing = 0;
    await pool(list, 6, async function (cve) {
      var url = cvelistUrl(cve);
      if (!url) return;
      try {
        var rec = await withRetry(function () { return fetchJson(url, { timeout: 20000, notFoundOk: true }); }, 1);
        if (rec) {
          var more = detailsFromRecord(rec);
          if (!more.product || out[cve].kev && more.product === more.product.toLowerCase()) { delete more.vendor; delete more.product; }   // der KEV-Katalog nennt das Produkt lesbarer
          out[cve].cvss = cvssFromRecord(rec); out[cve].summary = summaryFromRecord(rec); Object.assign(out[cve], more);
        }
        if (out[cve].cvss === null) missing++;
      } catch (e) { errors++; }
    });
    var st = errors ? errors + " Fehler" : "ok";
    if (missing) st += ", " + missing + " ohne CVSS";
    if (cves.length > limit) st += ", " + (cves.length - limit) + " ältere CVEs ohne CVSS/EPSS (Limit)";
    sources["CVE-Liste (CVSS)"] = st;
    return out;
  }

  // ------------------------------------------------------------ Ablauf
  async function collect(domain, rules, opts, log) {
    opts = opts || {};
    log = log || function () {};
    control.gate = opts.gate || null; control.turbo = opts.turbo || null;
    function emit(type, data) { if (opts.onEvent) { try { opts.onEvent(type, data); } catch (e) { /* Anzeige darf die Prüfung nie stören */ } } }
    control.feed = opts.onEvent ? function (phase, lines) { emit("feed", { phase: phase, lines: lines }); } : null;
    function stat(phase, text) { emit("stat", { phase: phase, text: text }); }
    async function step(phase) { emit("phase", phase); if (control.gate) await control.gate(); }
    var X = root.ECExtras, maxHosts = opts.maxHosts || 80;
    var dns = new Resolver(), sources = {}, notes = [];
    var result = { meta: { tool: "exposure-check", version: VERSION, domain: domain, started: new Date().toISOString().replace(/\.\d+Z$/, "Z"), mode: "browser",
      checks: { dns_mail: true, intel: true, tls: false, web: false, active: false, lookalikes: opts.lookalikes !== false }, sources: sources, notes: notes } };

    log("DNS-Grunddaten abfragen ...");
    await step("dns");
    var mxs = (await dns.mx(domain)).map(function (m) { return m[1]; });
    var apexNs = await dns.ns(domain);
    feed("dns", mxs.slice(0, 4).map(function (m) { return "MX " + m; }).concat(apexNs.slice(0, 4).map(function (n) { return "NS " + n; })));
    stat("dns", mxs.length + " MX, " + apexNs.length + " NS");
    var cands = {};
    function addCand(n, src) { (cands[n] = cands[n] || {})[src] = true; }
    addCand(domain, "eingabe"); addCand("www." + domain, "standard");
    mxs.forEach(function (h) { if ((h === domain || h.slice(-domain.length - 1) === "." + domain) && HOST_RE.test(h)) addCand(h, "mx"); });
    (opts.extraHosts || []).forEach(function (h) { if (HOST_RE.test(h) && (h === domain || h.slice(-domain.length - 1) === "." + domain)) addCand(h, "eingabe"); });

    if (opts.ct !== false) {
      log("CT-Logs abfragen (crt.sh, Cert Spotter) ...");
      await step("ct");
      var names = await ctNames(domain, sources, rules);
      result.related = names.related;
      names.forEach(function (n) { addCand(n, "ct"); });
      log("  " + names.length + " Namen aus Zertifikaten");
      feed("ct", names.slice(0, 40).map(function (n) { return "crt " + n; }));
      stat("ct", names.length + " Namen");
    }
    var wild = await dns.aWithCname(randomLabel() + "." + domain);
    var wildIps = wild.ips, wildcard = wild.ok && (wild.ips.length > 0 || wild.cname.length > 0);
    var common = {};
    (rules.common_subdomains || []).forEach(function (s) { common[s + "." + domain] = true; });
    if (opts.common !== false) Object.keys(common).forEach(function (n) { addCand(n, "gängig"); });

    function prio(n) {
      var rank = n === domain ? 0 : n === "www." + domain ? 1 : mxs.indexOf(n) >= 0 ? 2 : common[n] ? 3 : 4;
      return [rank, n.split(".").length - 1, n];
    }
    function cmpPrio(a, b) {
      var pa = prio(a), pb = prio(b);
      return pa[0] - pb[0] || pa[1] - pb[1] || (pa[2] < pb[2] ? -1 : pa[2] > pb[2] ? 1 : 0);
    }
    var ordered = Object.keys(cands).sort(cmpPrio), truncated = 0;
    if (ordered.length > maxHosts * 3) { truncated = ordered.length - maxHosts * 3; ordered = ordered.slice(0, maxHosts * 3); }

    log("DNS-Auflösung für " + ordered.length + " Kandidaten ...");
    await step("resolve");
    var dangling = [], takeover = rules.takeover_providers || [];
    var resolved = await pool(ordered, 8, async function (name) {
      var r = await dns.aWithCname(name), srcs = Object.keys(cands[name]).sort();
      feed("resolve", [(r.ips.length ? "A  " : "-- ") + name + (r.ips.length ? " " + r.ips[0] : "")]);
      var onlyCommon = srcs.every(function (s) { return s === "gängig"; });
      if (!r.ips.length) {
        // CNAME vorhanden, Ziel existiert nicht (NXDOMAIN): verwaister Eintrag
        if (r.ok && r.status === 3 && r.cname.length && !(wildcard && onlyCommon)) {
          var target = r.cname[r.cname.length - 1];
          dangling.push({ name: name, cname: target, provider: providerFromCname(r.cname, rules), takeover: !!suffixOf(takeover, target) });
        }
        return null;
      }
      if (wildIps.length && r.ips.every(function (ip) { return wildIps.indexOf(ip) >= 0; }) && onlyCommon) return null;
      return { name: name, ips: r.ips, ipv6: [], cname: r.cname, provider: providerFromCname(r.cname, rules), sources: srcs };
    }, true);
    var hosts = resolved.filter(Boolean).sort(function (a, b) { return cmpPrio(a.name, b.name); });
    if (hosts.length > maxHosts) { truncated += hosts.length - maxHosts; hosts = hosts.slice(0, maxHosts); }
    if (truncated) notes.push(truncated + " weitere Hostnamen wurden wegen des Limits nicht geprüft.");
    if (!hosts.length && !mxs.length && !apexNs.length) {
      throw new Error(dns.errors ? "DNS-Abfragen sind fehlgeschlagen (Netzwerk oder Werbeblocker?). Bitte erneut versuchen."
                                 : "Für diese Domain wurden keine DNS-Einträge gefunden. Bitte Schreibweise prüfen.");
    }
    result.hosts = hosts;
    result.dangling = dangling.sort(function (a, b) { return a.name < b.name ? -1 : 1; });
    log("  " + hosts.length + " Hosts mit öffentlicher IPv4-Adresse" + (dangling.length ? ", " + dangling.length + " verwaiste CNAMEs" : ""));
    stat("resolve", hosts.length + " Hosts");

    var ipSet = {}, manual = {};
    hosts.forEach(function (h) { h.ips.forEach(function (ip) { ipSet[ip] = true; }); });
    (opts.extraIps || []).forEach(function (ip) { if (isPublicIp(ip)) { ipSet[ip] = true; manual[ip] = true; } });
    // Reihenfolge: von Hand angegebene IPs, dann Hauptdomain und www, dann der Rest. So trifft eine Kürzung nie die wichtigsten.
    var prio = {};
    hosts.forEach(function (h) { var p = (h.name === domain || h.name === "www." + domain) ? 1 : 2; h.ips.forEach(function (ip) { prio[ip] = Math.min(prio[ip] || 9, p); }); });
    Object.keys(manual).forEach(function (ip) { prio[ip] = 0; });
    var all = Object.keys(ipSet).sort(function (a, b) { return (prio[a] - prio[b]) || (a < b ? -1 : a > b ? 1 : 0); });
    var priv = all.filter(function (ip) { return !isPublicIp(ip); });
    var pub = all.filter(isPublicIp), maxIps = opts.maxIps || 100, ips = pub.slice(0, maxIps);
    if (pub.length > maxIps) notes.push("Nur " + maxIps + " von " + pub.length + " IP-Adressen wurden abgefragt (Hauptdomain und manuell angegebene zuerst). Für den Rest die Kommandozeilen-Version nutzen.");
    if (priv.length) notes.push(priv.length + " Hosts zeigen im öffentlichen DNS auf private IP-Adressen (" + priv.slice(0, 3).join(", ") + "). Diese wurden nicht abgefragt.");
    emit("hosts", hosts.map(function (h) { return { name: h.name, ips: h.ips }; }));
    // Netz-Zuordnung läuft schon jetzt im Hintergrund: das Ergebnis ist dasselbe, die Karte kann aber früher zoomen.
    var asnP = X.asnLookup(dns, ips);
    asnP.then(function (a) {
      emit("asn", a.info);
      feed("asn", Object.keys(a.info).slice(0, 40).map(function (ip) { var x = a.info[ip] || {}; return "AS" + (x.asn || "?") + " " + (x.cc || "--") + " " + ip; }));
    }, function () {});

    log("DNS- und E-Mail-Sicherheit prüfen ...");
    await step("mail");
    var mail = await collectMail(domain, dns, rules);
    mail.wildcard = wildcard;
    feed("mail", ["SPF " + (mail.spf.records.length ? (mail.spf.all || "ohne all") : "fehlt"), "DMARC " + (mail.dmarc.tags.p ? "p=" + mail.dmarc.tags.p : "fehlt"),
                  "DKIM " + (mail.dkim.found.join(",") || "nicht gefunden"), "MTA-STS " + (mail.mta_sts.txt ? "ja" : "fehlt"), "CAA " + (mail.caa.length ? "ja" : "fehlt"),
                  "DNSSEC " + (mail.dnssec ? "ja" : "nein")].concat(mail.mx_ptr.map(function (m) { return "PTR " + m.ip + (m.ptr ? " ok" : " fehlt"); })));
    stat("mail", (mail.dmarc.tags.p ? "DMARC " + mail.dmarc.tags.p : "kein DMARC"));
    result.mail = mail;

    log("Shodan InternetDB für " + ips.length + " IPs abfragen ...");
    await step("ports");
    var ipdata = await lookupIps(ips, sources, log);
    emit("ips", ipdata);
    stat("ports", Object.keys(ipdata).reduce(function (n, ip) { return n + ipdata[ip].ports.length; }, 0) + " offene Ports");
    Object.keys(ipdata).forEach(function (ip) {
      ipdata[ip].shared = root.ECExtras.isShared(ipdata[ip].hostnames, domain);
      if (manual[ip]) ipdata[ip].manual = true;
    });
    result.ips = ipdata;

    log("Hosting, Reputation und Drittanbieter ermitteln ...");
    await step("asn");
    var asn = await asnP;
    var cdnRe = new RegExp((rules.cdn_asn_patterns || ["^$"]).join("|"), "i");
    Object.keys(asn.info).forEach(function (ip) {
      ipdata[ip].asn = asn.info[ip];
      if (cdnRe.test(asn.info[ip].name || "")) ipdata[ip].cdn = true;      // CDN auch ohne Shodan-Tag erkennen
    });
    sources["Team Cymru (ASN)"] = asn.errors ? asn.errors + " von " + ips.length + " ohne Antwort" : "ok";
    stat("asn", Object.keys(Object.keys(asn.info).reduce(function (a, ip) { a[(asn.info[ip] || {}).asn] = 1; return a; }, {})).length + " Netze");
    await blocklist(ipdata, rules, sources);
    result.vendors = X.detectVendors(rules, mail, hosts, await dns.txt(domain));

    var cveSet = {};
    Object.keys(ipdata).forEach(function (ip) { if (!ipdata[ip].cdn) ipdata[ip].vulns.forEach(function (c) { cveSet[c] = true; }); });
    var cves = Object.keys(cveSet).sort();
    result.cves = {};
    if (opts.cve !== false && cves.length) {
      log(cves.length + " CVEs anreichern (CVSS, EPSS, KEV) ...");
      await step("cve");
      result.cves = await enrichCves(cves, sources);
      feed("cve", cves.slice().sort(function (a, b) { return ((result.cves[b] || {}).cvss || 0) - ((result.cves[a] || {}).cvss || 0); }).slice(0, 30).map(function (c) {
        var x = result.cves[c] || {}; return c + (x.cvss ? " " + Number(x.cvss).toFixed(1) : "") + (x.kev ? " KEV" : "");
      }));
      stat("cve", cves.length + " CVEs");
    }
    result.lookalikes = null;
    if (opts.lookalikes !== false) {
      log("Ähnliche Domains suchen ...");
      await step("lookalikes");
      result.lookalikes = await X.lookalikes(domain, dns, rules, apexNs, log);
      log("  " + result.lookalikes.found.length + " registrierte ähnliche Domains");
      feed("lookalikes", result.lookalikes.found.slice(0, 20).map(function (x) { return "≈ " + x.domain + (x.mx ? " MX" : ""); }));
      stat("lookalikes", result.lookalikes.found.length + " ähnliche");
    }
    result.reputation = null;
    if (opts.sources !== false && root.ECSources) {
      log("Datenlecks, Blacklists und Cloud-Speicher prüfen ...");
      await step("sources");
      // Eigener Resolver: ein Ausfall einer Blacklist ist kein DNS-Fehler der geprüften Domain
      var rep = result.reputation = await root.ECSources.collect({ domain: domain, rules: rules, mail: mail, hosts: hosts, ips: ipdata, lookalikes: result.lookalikes,
        dns: new Resolver(), fetchJson: function (u, o) { return withRetry(function () { return fetchJson(u, o); }, 1); }, sources: sources });
      var listed = rep.mail.ips.filter(function (x) { return x.lists.length; }).length + rep.domains.own.length;
      feed("sources", rep.breaches.list.map(function (b) { return "LECK " + b.name; }).concat(rep.mail.ips.map(function (x) { return "BL " + x.ip + (x.lists.length ? " " + x.lists.join(",") : " sauber"); }),
        rep.buckets.found.map(function (b) { return b.kind + " " + b.name; })));
      stat("sources", rep.breaches.list.length + " Lecks, " + listed + " gelistet");
    }
    sources["DNS-over-HTTPS"] = dns.errors ? dns.errors + " von " + dns.queries + " Abfragen fehlgeschlagen" : "ok (" + dns.queries + " Abfragen)";
    if (mail.errors.length) notes.push("Nicht prüfbar wegen DNS-Fehlern: " + mail.errors.join(", ") + ".");
    result.tls = {}; result.web = {}; result.active = null; result.triage = {};
    result.meta.finished = new Date().toISOString().replace(/\.\d+Z$/, "Z");
    control.feed = null;
    return result;
  }

  root.ECCollect = { collect: collect, normalizeDomain: normalizeDomain, isPublicIp: isPublicIp, HOST_RE: HOST_RE, IPV4_RE: IPV4_RE, VERSION: VERSION,
                     _internal: { unquoteTxt: unquoteTxt, decodeGenericCaa: decodeGenericCaa, parseSpf: parseSpf, parseDmarc: parseDmarc,
                                  cvssFromRecord: cvssFromRecord, detailsFromRecord: detailsFromRecord, cvelistUrl: cvelistUrl, cveRecency: cveRecency } };
  if (typeof module === "object" && module.exports) module.exports = root.ECCollect;
})(typeof self !== "undefined" ? self : this);
