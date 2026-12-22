/* exposure-check Bewertungslogik (Browser und Node).
 * Muss mit exposure_check/evaluate.py übereinstimmen (tests/test_parity.py).
 */
(function (root, factory) {
  if (typeof module === "object" && module.exports) module.exports = factory();
  else root.ECEngine = factory();
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  var DATA_SOURCES = ["internetdb", "shodan"];

  function lookup(mapping, key, dflt) {
    mapping = mapping || [];
    for (var i = 0; i < mapping.length; i++) if (new RegExp(mapping[i][0]).test(key)) return mapping[i][1];
    return dflt;
  }
  function cmp(a, b) { return a < b ? -1 : a > b ? 1 : 0; }
  function sortedKeys(o) { return Object.keys(o || {}).sort(cmp); }

  function Collector(rules) { this.rules = rules; this.items = {}; }
  Collector.prototype.add = function (fid, asset, evidence, cves) {
    evidence = evidence || "";
    if (!this.items[fid]) {
      var rules = this.rules, f, group = null;
      if (fid.indexOf("port_") === 0) {
        var port = fid.slice(5), pr = rules.ports[port];
        group = pr.group;
        var grp = rules.port_groups[group];
        f = { id: fid, severity: pr.severity, category: grp.category,
              title: pr.service + " (Port " + port + ") öffentlich erreichbar",
              description: grp.description, recommendation: grp.recommendation };
      } else {
        var d = rules.findings[fid];
        f = { id: fid, severity: d.severity, category: d.category, title: d.title,
              description: d.description, recommendation: d.recommendation };
      }
      var key = group ? "port:" + group : fid, refs = rules.refs || {};
      f.group = group;
      f.refs = (refs.sets || {})[lookup(refs.map, key, "")] || {};
      f.effort = lookup((rules.effort || {}).map, key, "M");
      f.confirmed = !(rules.unconfirmed || []).some(function (p) { return new RegExp(p).test(fid); });
      var sla = rules.sla || {}, dflt = (sla["default"] || {})[f.severity];
      f.sla_days = lookup(sla.map, key, dflt === undefined ? null : dflt);
      f.triage = null;
      f.note = "";
      f.assets = [];
      this.items[fid] = f;
    }
    var it = this.items[fid];
    if (it.assets.some(function (a) { return a.asset === asset; })) return;
    var entry = { asset: asset, evidence: evidence };
    if (cves) entry.cves = cves.slice();
    it.assets.push(entry);
  };
  // Mildere Einstufung und eigene Texte für Dienste auf Shared Hosting
  Collector.prototype.soften = function (fid, severity) {
    var f = this.items[fid], sla = this.rules.sla || {}, dflt = (sla["default"] || {})[severity];
    var text = (this.rules.hosting.texts || {})[f.group] || {};
    f.severity = severity;
    f.description = text.description || f.description;
    f.recommendation = text.recommendation || f.recommendation;
    f.sla_days = lookup(sla.map, "port:" + f.group, dflt === undefined ? null : dflt);
  };
  Collector.prototype.findings = function () {
    var order = {};
    this.rules.severity_order.forEach(function (s, i) { order[s] = i; });
    var list = Object.keys(this.items).map(function (k) { return this.items[k]; }, this);
    list.sort(function (a, b) {
      return (order[a.severity] - order[b.severity]) || (b.assets.length - a.assets.length) || cmp(a.title, b.title);
    });
    return list;
  };

  // ------------------------------------------------------------- DNS & Mail
  function evalMail(mail, domain, c) {
    if (!mail) return;
    var errs = mail.errors || [];
    function err(k) { return errs.indexOf(k) >= 0; }
    var hasMx = (mail.mx || []).length > 0 && !mail.null_mx && !err("mx");
    var spf = mail.spf || {}, recs = spf.records || [];
    if (err("spf")) { /* nicht prüfbar */ }
    else if (recs.length === 0) {
      c.add("spf_missing", domain, "Kein TXT-Record mit v=spf1" + (hasMx ? "" : ", Domain ohne MX: \"v=spf1 -all\" empfohlen"));
    } else if (recs.length > 1) {
      c.add("spf_multiple", domain, recs.length + " SPF-Records gefunden");
    } else {
      var q = spf.all === undefined ? null : spf.all, ev = recs[0].slice(0, 300);
      if (q === "+all") c.add("spf_pass_all", domain, ev);
      else if (q === "?all") c.add("spf_neutral_all", domain, ev);
      else if (q === "~all") c.add("spf_softfail", domain, ev);
      else if (q === null) c.add("spf_no_all", domain, ev);
      if ((spf.lookups || 0) > 10) c.add("spf_too_many_lookups", domain, spf.lookups + " DNS-Lookups (Limit 10)");
      if (spf.ptr) c.add("spf_ptr", domain, ev);
    }

    var dmarc = mail.dmarc || {}, drecs = dmarc.records || [], tags = dmarc.tags || {};
    if (err("dmarc")) { /* nicht prüfbar */ }
    else if (drecs.length === 0) c.add("dmarc_missing", domain, "Kein TXT-Record unter _dmarc." + domain);
    else if (drecs.length > 1) c.add("dmarc_invalid", domain, drecs.length + " DMARC-Records gefunden");
    else {
      var p = (tags.p || "").toLowerCase();
      if (["none", "quarantine", "reject"].indexOf(p) < 0) c.add("dmarc_invalid", domain, drecs[0].slice(0, 300));
      else {
        if (p === "none") c.add("dmarc_p_none", domain, drecs[0].slice(0, 300));
        else if ((tags.sp || "").toLowerCase() === "none") c.add("dmarc_sp_none", domain, drecs[0].slice(0, 300));
        if (tags.pct !== undefined && tags.pct !== null) {
          if (/^[+-]?\d+$/.test(String(tags.pct).trim()) && parseInt(tags.pct, 10) < 100) c.add("dmarc_pct", domain, "pct=" + tags.pct);
        }
        if (!tags.rua) c.add("dmarc_no_rua", domain, drecs[0].slice(0, 300));
      }
    }

    if (hasMx) {
      var dkim = mail.dkim || {};
      if (!err("dkim")) {
        if (!(dkim.found || []).length) c.add("dkim_not_found", domain, (dkim.checked || []).length + " Selektoren geprüft");
        (dkim.keys || []).forEach(function (k) {
          if (k.bits !== null && k.bits !== undefined && k.type !== "ed25519" && k.bits < 2048) c.add("dkim_weak_key", k.selector + "._domainkey." + domain, k.bits + " Bit");
        });
      }
      var sts = mail.mta_sts || {};
      if (!err("mta_sts")) {
        if (!sts.txt) c.add("mta_sts_missing", domain, "Kein TXT-Record unter _mta-sts." + domain);
        else if (sts.mode === "testing") c.add("mta_sts_testing", domain, "mode: testing");
        else if (sts.mode === "none") c.add("mta_sts_missing", domain, "mode: none");
      }
      if (!err("tlsrpt") && !mail.tlsrpt) c.add("tlsrpt_missing", domain, "Kein TXT-Record unter _smtp._tls." + domain);
    }
    if (!err("caa") && !(mail.caa || []).length) c.add("caa_missing", domain, "Kein CAA-Record");
    if (mail.dnssec === false) c.add("dnssec_missing", domain, "Kein DS-Record in der übergeordneten Zone");
    if (!err("ns") && (mail.ns || []).length === 1) c.add("ns_single", domain, mail.ns[0]);
    if (mail.wildcard) c.add("wildcard_dns", domain, "*." + domain + " löst auf");
    (mail.mx_ptr || []).forEach(function (m) { if (m && m.ptr === false) c.add("mx_no_ptr", m.host, "Kein PTR-Eintrag für " + m.ip); });
    var nsIps = mail.ns_ips || {}, nets = {}, withIp = 0;
    sortedKeys(nsIps).forEach(function (n) {
      var list = nsIps[n] || [];
      if (list.length) withIp++;
      list.forEach(function (ip) { nets[String(ip).split(".").slice(0, 3).join(".")] = true; });
    });
    if (withIp >= 2 && Object.keys(nets).length === 1) c.add("ns_same_network", domain, "Alle " + withIp + " Nameserver in " + Object.keys(nets)[0] + ".0/24");
  }

  function evalDnsExtras(result, c) {
    (result.dangling || []).forEach(function (d) {
      var ev = "CNAME zeigt auf " + d.cname + (d.provider ? " (" + d.provider + ")" : "") + ", Ziel existiert nicht";
      c.add(d.takeover ? "subdomain_takeover" : "dangling_cname", d.name, ev);
    });
    ((result.lookalikes || {}).found || []).forEach(function (la) {
      var ev = la.mx ? "Mailserver (MX) vorhanden" : "kein Mailserver";
      if (la.same_ns) ev += ", identische Nameserver (evtl. eigene Domain)";
      if ((la.ips || []).length) ev += "; IP: " + la.ips[0];
      c.add("lookalike_domains", la.domain, ev);
    });
    var domain = result.meta.domain, sens = c.rules.sensitive_hosts ? new RegExp(c.rules.sensitive_hosts, "i") : null;
    (result.hosts || []).map(function (h) { return h; }).sort(function (a, b) { return cmp(a.name, b.name); }).forEach(function (h) {
      if (!sens || h.name.slice(-domain.length - 1) !== "." + domain) return;
      if (sens.test(h.name.slice(0, -domain.length - 1))) c.add("sensitive_hosts", h.name, (h.ips || []).slice(0, 3).join(", "));
    });
    var axfr = result.axfr || {};
    sortedKeys(axfr).forEach(function (ns) {
      if (axfr[ns] && axfr[ns].allowed) c.add("zone_transfer", ns, "Zonentransfer erlaubt, " + (axfr[ns].records || 0) + " Einträge geliefert");
    });
    var smtp = result.smtp || {};
    sortedKeys(smtp).forEach(function (mx) {
      var s = smtp[mx] || {};
      if (!s.starttls) { c.add("smtp_no_starttls", mx, "Antwort auf EHLO ohne STARTTLS"); return; }
      if (s.version === "SSLv3" || s.version === "TLSv1" || s.version === "TLSv1.1") c.add("smtp_tls_old", mx, "Ausgehandelt: " + s.version);
      if (s.verified === false) c.add("smtp_cert_invalid", mx, String(s.verify_error || "Zertifikat nicht gültig").slice(0, 200));
    });
  }

  // ------------------------------------------------------------- Weitere Quellen: Datenlecks, Blacklists, Cloud-Speicher
  var BUCKET_URI = { gcs: "gs://", s3: "s3://", azure: "azure://" };
  function evalSources(result, c) {
    var rep = result.reputation, domain = result.meta.domain;
    if (!rep) return;
    var leaks = (rep.breaches || {}).list || [];
    if (leaks.length) {
      c.add("breach_known", domain, leaks.slice(0, 6).map(function (b) { return b.name + " (" + (b.date || "Datum unbekannt") + ", " + b.count + " Konten)"; }).join("; ") +
        (leaks.length > 6 ? " und " + (leaks.length - 6) + " weitere" : ""));
    }
    ((rep.mail || {}).ips || []).forEach(function (x) {       // eine einzelne Liste kann sich irren, zwei sind ein Muster
      if (x.lists.length) c.add(x.lists.length >= 2 ? "mail_ip_blocklisted" : "mail_ip_listed_once", x.ip, "Gelistet bei: " + x.lists.join(", ") + "; " + x.why);
    });
    var dom = rep.domains || {};
    (dom.own || []).forEach(function (d) { c.add("domain_blocklisted", d, "Geführt in der Liste HaGeZi Threat Intelligence Feeds"); });
    (dom.lookalikes || []).forEach(function (d) { c.add("lookalike_blocklisted", d, "Geführt in der Liste HaGeZi Threat Intelligence Feeds"); });
    ((rep.buckets || {}).found || []).forEach(function (b) {
      var a = b.access || [], uri = BUCKET_URI[b.kind] + b.name + "/";
      if (!a.length) return;
      var ev = a.map(function (x) { return x === "write" ? "jeder darf Dateien hochladen" : "jeder darf die Dateiliste abrufen"; }).join(", ");
      c.add(!b.own ? "bucket_guess_open" : a.indexOf("write") >= 0 ? "bucket_public_write" : "bucket_public_list", uri, ev);
    });
  }

  // ------------------------------------------------------------- Netzwerk & Schwachstellen
  function cveBucket(info) {
    if (!info) return "vuln_high";
    if (info.kev) return "vuln_kev";
    var cvss = info.cvss;
    if (cvss === null || cvss === undefined) return "vuln_high";
    if (cvss >= 9) return "vuln_critical";
    if (cvss >= 7) return "vuln_high";
    return "vuln_other";
  }
  function fmtCve(cve, info) {
    if (!info) return cve + " (CVSS unbekannt)";
    var parts = [];
    parts.push(info.cvss !== null && info.cvss !== undefined ? "CVSS " + Number(info.cvss).toFixed(1) : "CVSS unbekannt");
    if (info.epss !== null && info.epss !== undefined) parts.push("EPSS " + Number(info.epss).toFixed(2));
    if (info.kev) parts.push("KEV");
    if (info.ransomware) parts.push("Ransomware");
    return cve + " (" + parts.join(", ") + ")";
  }
  function cveCompare(cves) {
    return function (a, b) {
      var ia = cves[a] || {}, ib = cves[b] || {};
      var ka = ia.kev ? 0 : 1, kb = ib.kev ? 0 : 1;
      if (ka !== kb) return ka - kb;
      var ca = ia.cvss !== null && ia.cvss !== undefined ? ia.cvss : -1;
      var cb = ib.cvss !== null && ib.cvss !== undefined ? ib.cvss : -1;
      if (ca !== cb) return cb - ca;
      var ea = ia.epss !== null && ia.epss !== undefined ? ia.epss : -1;
      var eb = ib.epss !== null && ib.epss !== undefined ? ib.epss : -1;
      if (ea !== eb) return eb - ea;
      return cmp(a, b);
    };
  }

  // Gemeinsame Sicht auf IPs: Hostnamen, aktive Ergebnisse, Drittanbieter-Erkennung.
  function ipContext(result) {
    var ipHosts = {}, ipOwn = {};
    (result.hosts || []).forEach(function (h) {
      (h.ips || []).forEach(function (ip) {
        (ipHosts[ip] = ipHosts[ip] || []).push(h.name);
        if (!h.provider) ipOwn[ip] = true;
      });
    });
    var active = (result.active && result.active.hosts) || {};
    var ips = {};
    Object.keys(result.ips || {}).forEach(function (k) { ips[k] = result.ips[k]; });
    Object.keys(active).forEach(function (ip) {
      if (!ips[ip]) ips[ip] = { hostnames: [], ports: [], tags: [], cpes: [], vulns: [], services: [], cdn: false };
    });
    var third = {};
    Object.keys(ips).forEach(function (ip) {
      var rec = ips[ip], viaProvider = !!ipHosts[ip] && !ipOwn[ip];
      third[ip] = !!(rec.shared || viaProvider) && !rec.manual && !active[ip];
    });
    return { ipHosts: ipHosts, active: active, ips: ips, third: third };
  }

  // Hosting-Panel (cPanel), erkannt an mehreren seiner Ports. Liefert den Namen oder "".
  function hostingPanel(ports, rules) {
    var h = rules.hosting || {}, own = {};
    (ports || []).forEach(function (p) { own[parseInt(p, 10)] = true; });
    var hits = (h.panel_ports || []).filter(function (p) { return own[p]; }).length;
    return hits > 0 && hits >= h.panel_min ? h.panel : "";
  }
  // Adressen auf Shared Hosting: Panel-Ports oder viele fremde Domains auf derselben IP. Manuell ergänzte und aktiv
  // geprüfte Adressen gelten als eigene Server, ausser beide Merkmale treffen zu.
  function hostingIps(result, rules) {
    var ctx = ipContext(result), out = {};
    sortedKeys(ctx.ips).forEach(function (ip) {
      var rec = ctx.ips[ip], act = ctx.active[ip];
      if (rec.cdn) return;
      var panel = hostingPanel((rec.ports || []).concat((act || []).map(function (s) { return s.port; })), rules);
      if ((panel && rec.shared) || ((panel || rec.shared) && !rec.manual && !act)) out[ip] = "Shared Hosting" + (panel ? " (" + panel + ")" : "");
    });
    return out;
  }

  function evalIps(result, c) {
    var rules = c.rules, ctx = ipContext(result);
    var hosting = hostingIps(result, rules), hostingPorts = (rules.hosting || {}).ports || {}, soft = {}, hard = {};
    var ipHosts = ctx.ipHosts, active = ctx.active, ips = ctx.ips, cves = result.cves || {};
    sortedKeys(ips).forEach(function (ip) {
      var rec = ips[ip];
      if (rec.cdn) return;
      var names = (ipHosts[ip] && ipHosts[ip].length) ? ipHosts[ip] : (rec.hostnames || []);
      var hostTxt = names.length ? "; Hosts: " + names.slice(0, 3).join(", ") + (names.length > 3 ? " (+" + (names.length - 3) + ")" : "") : "";
      var products = {}, sources = {};
      (rec.services || []).concat(active[ip] || []).forEach(function (s) {
        if (s.port === null || s.port === undefined) return;
        var label = [s.product, s.version].filter(function (x) { return x; }).join(" ");
        if (label) products[parseInt(s.port, 10)] = label;
        if (s.source === "nmap" || s.source === "connect") sources[parseInt(s.port, 10)] = s.source;
      });
      var portSet = {};
      (rec.ports || []).forEach(function (p) { portSet[parseInt(p, 10)] = true; });
      (active[ip] || []).forEach(function (s) { portSet[parseInt(s.port, 10)] = true; });
      var relevant = Object.keys(portSet).map(Number).sort(function (a, b) { return a - b; }).filter(function (port) {
        var pr = rules.ports[String(port)];
        return pr && !(pr.severity === "info" && (pr.group === "web" || pr.group === "mail"));
      });
      var vulns = rec.vulns || [];
      function addPort(port) {
        var ev = "Port " + port + "/tcp";
        if (products[port]) ev += "; Dienst: " + products[port];
        ev += hostTxt;
        if (hosting[ip] && hostingPorts[String(port)]) { ev += "; vermutlich " + hosting[ip]; soft[port] = true; }
        else hard[port] = true;
        if (sources[port]) ev += sources[port] === "nmap" ? " [nmap]" : " [aktiv bestätigt]";
        c.add("port_" + port, ip, ev);
      }
      if (ctx.third[ip]) {
        var parts = [], alarm = [];
        var crit = relevant.filter(function (port) { return rules.ports[String(port)].severity === "critical"; });
        // Offene Datenbank auf Shared Hosting: eigenes, milderes Finding statt Alarmzeichen
        if (hosting[ip]) {
          crit.filter(function (port) { return hostingPorts[String(port)]; }).forEach(function (port) {
            addPort(port);
            crit = crit.filter(function (p) { return p !== port; });
            relevant = relevant.filter(function (p) { return p !== port; });
          });
        }
        if (crit.length) alarm.push("kritische Ports: " + crit.join(", "));
        if ((rec.tags || []).some(function (t) { return rules.tags[t] === "host_compromised"; })) alarm.push("Hinweis auf Kompromittierung");
        if (rec.blocklisted) alarm.push("auf Bedrohungsliste");
        if (vulns.some(function (v) { return cves[v] && cves[v].kev; })) alarm.push("aktiv ausgenutzte Schwachstelle (KEV)");
        if (relevant.length) parts.push("Ports: " + relevant.join(", "));
        if (vulns.length) parts.push(vulns.length + " mögliche CVE(s)");
        // Alarmzeichen werden trotz unklarer Zuordnung gemeldet, alles andere bleibt ohne Bewertung
        if (alarm.length) c.add("third_party_exposed", ip, alarm.join(", ") + "; " + parts.join("; ") + hostTxt);
        else if (parts.length) c.add("shared_infra", ip, parts.join("; ") + hostTxt);
        return;
      }
      relevant.forEach(addPort);
      (rec.tags || []).forEach(function (tag) {
        var fid = rules.tags[tag];
        if (fid) c.add(fid, ip, "Shodan-Tag: " + tag + hostTxt);
      });
      // Software ohne Herstellersupport, erkannt an der Kennung (CPE), die Shodan liefert
      (rec.cpes || []).some(function (cpe) {
        return (rules.eol_cpes || []).some(function (e) {
          if (!new RegExp(e[0], "i").test(cpe)) return false;
          c.add("eol_product", ip, "Erkannte Software: " + cpe + " (" + e[1] + ")" + hostTxt);
          return true;
        });
      });
      if (rec.blocklisted) c.add("ip_blocklisted", ip, "Geführt in der Liste ipsum (mindestens 3 Blocklisten)" + hostTxt);
      var buckets = {}, bucketOrder = [];
      vulns.forEach(function (cve) {
        var b = cveBucket(cves[cve]);
        if (!buckets[b]) { buckets[b] = []; bucketOrder.push(b); }
        buckets[b].push(cve);
      });
      bucketOrder.forEach(function (fid) {
        var lst = buckets[fid].slice().sort(cveCompare(cves));
        var shown = lst.slice(0, 6).map(function (x) { return fmtCve(x, cves[x]); }).join(", ");
        var more = lst.length > 6 ? " und " + (lst.length - 6) + " weitere" : "";
        c.add(fid, ip, lst.length + " CVE(s): " + shown + more + hostTxt, lst);
      });
    });
    // Milder bewertet wird nur, wenn alle betroffenen Adressen Shared Hosting sind
    Object.keys(soft).forEach(function (port) { if (!hard[port]) c.soften("port_" + port, hostingPorts[port]); });
  }

  // ------------------------------------------------------------- TLS
  function issuerMatches(issuer, rules) {
    return !!issuer && (rules.interception_patterns || []).some(function (p) { return new RegExp(p, "i").test(issuer); });
  }
  function certCovers(cert, host) {
    var names = (cert.sans || []).concat([cert.subject || ""]);
    return names.some(function (name) {
      var n = String(name).toLowerCase();
      return n === host || (n.indexOf("*.") === 0 && host.slice(-(n.length - 1)) === n.slice(1) &&
        host.split(".").length === n.split(".").length);
    });
  }
  // Siehe evaluate.py: Proxy-Aussteller, imitiertes Host-Zertifikat, vertraut oder mehrfach verwendet.
  function isIntercepted(host, t, issuerHosts, rules) {
    var cert = t.cert || {};
    return issuerMatches(cert.issuer || "", rules) && certCovers(cert, host) && (t.verified === true || issuerHosts >= 2);
  }
  function interceptedHosts(result, rules) {
    var tls = result.tls || {}, perIssuer = {};
    Object.keys(tls).forEach(function (h) { var iss = (tls[h].cert || {}).issuer || ""; perIssuer[iss] = (perIssuer[iss] || 0) + 1; });
    return sortedKeys(tls).filter(function (h) {
      return isIntercepted(h, tls[h], perIssuer[(tls[h].cert || {}).issuer || ""] || 0, rules);
    });
  }

  function evalTls(result, c) {
    var tls = result.tls || {}, proxied = {};
    interceptedHosts(result, c.rules).forEach(function (h) { proxied[h] = true; });
    sortedKeys(tls).forEach(function (host) {
      var t = tls[host], cert = t.cert || {};
      if (proxied[host]) { c.add("tls_interception", host, "Aussteller: " + cert.issuer); return; }
      var issuer = cert.issuer ? "; Aussteller: " + cert.issuer : "";
      var kind = t.verify_kind;
      if (t.verified === false) {
        var fid = kind === "expired" ? "tls_cert_expired" : kind === "hostname" ? "tls_cert_hostname" : "tls_cert_untrusted";
        c.add(fid, host, (t.verify_error || "") + issuer);
      }
      var days = cert.days_left;
      if (days !== null && days !== undefined) {
        if (days < 0 && kind !== "expired") c.add("tls_cert_expired", host, "Abgelaufen am " + (cert.not_after || "").slice(0, 10));
        else if (days >= 0 && days < 30) c.add("tls_cert_expiring", host, "Läuft ab am " + (cert.not_after || "").slice(0, 10) + " (in " + days + " Tagen)");
      }
      if (cert.key_type === "RSA" && cert.key_bits && cert.key_bits < 2048) c.add("tls_weak_key", host, "RSA " + cert.key_bits + " Bit");
      var sig = (cert.sig_hash || "").toLowerCase();
      if (sig === "sha1" || sig === "md5") c.add("tls_weak_sig", host, "Signatur: " + cert.sig_hash);
      var protos = t.protocols || {};
      if (protos["TLSv1.0"] === true) c.add("tls_10", host, "Handshake mit TLS 1.0 erfolgreich");
      if (protos["TLSv1.1"] === true) c.add("tls_11", host, "Handshake mit TLS 1.1 erfolgreich");
      if (protos["TLSv1.3"] === false) c.add("tls_no_13", host, "Ausgehandelt: " + (t.version || "unbekannt"));
    });
  }

  // ------------------------------------------------------------- Web
  var HSTS_MIN = 15552000;
  function cookieIssues(cookie, ignore) {
    var parts = cookie.split(";").map(function (p) { return p.trim(); });
    var name = parts.length && parts[0] ? parts[0].split("=")[0] : "?";
    if (!name.trim()) return null;                 // Bruchstück ohne Namen, kein Cookie
    if (ignore && ignore.indexOf(name.trim().toLowerCase()) >= 0) return null;
    var attrs = {};
    parts.slice(1).forEach(function (p) { attrs[p.split("=")[0].trim().toLowerCase()] = true; });
    var missing = [["secure", "Secure"], ["httponly", "HttpOnly"], ["samesite", "SameSite"]]
      .filter(function (x) { return !attrs[x[0]]; }).map(function (x) { return x[1]; });
    return missing.length ? name + " (fehlt: " + missing.join(", ") + ")" : null;
  }
  var CORS_PROBE = "https://exposure-check.invalid";
  // Schwächen einer CSP: Ausnahmen in script-src (ersatzweise default-src), die den Schutz vor XSS aushebeln
  function cspWeak(csp) {
    var dirs = {};
    String(csp || "").split(";").forEach(function (part) {
      var toks = part.trim().toLowerCase().split(/\s+/).filter(function (t) { return t; });
      if (toks.length && !(toks[0] in dirs)) dirs[toks[0]] = toks.slice(1);
    });
    var src = "script-src" in dirs ? dirs["script-src"] : "default-src" in dirs ? dirs["default-src"] : null, weak = [];
    if (!src) return weak;
    var strict = src.some(function (t) { return t.indexOf("'nonce-") === 0 || t.indexOf("'sha") === 0 || t === "'strict-dynamic'"; });
    if (src.indexOf("'unsafe-inline'") >= 0 && !strict) weak.push("unsafe-inline");
    if (src.indexOf("'unsafe-eval'") >= 0) weak.push("unsafe-eval");
    if (src.some(function (t) { return t === "*" || t === "http:" || t === "https:" || t === "data:"; })) weak.push("Wildcard-Quelle");
    return weak;
  }
  function verParts(v) {
    return String(v).split(".").slice(0, 4).map(function (x) { var m = /^\d+/.exec(x); return m ? parseInt(m[0], 10) : 0; });
  }
  function verCmp(a, b) {
    var x = verParts(a), y = verParts(b);
    for (var i = 0; i < 4; i++) { var d = (x[i] || 0) - (y[i] || 0); if (d) return d; }
    return 0;
  }
  function inRanges(v, ranges) { return (ranges || []).some(function (r) { return verCmp(v, r[0]) >= 0 && verCmp(v, r[1]) < 0; }); }

  function evalWeb(result, c, domain) {
    var web = result.web || {}, rules = c.rules;
    sortedKeys(web).forEach(function (host) {
      var w = web[host], http = w.http;
      // Offen liegende Dateien und Seiten (nur aus der aktiven Tiefenprüfung)
      var byKind = {};
      (w.exposed || []).forEach(function (x) { if (x && x.kind && x.path) (byKind[x.kind] = byKind[x.kind] || []).push(String(x.path)); });
      sortedKeys(byKind).forEach(function (kind) {
        var fid = (rules.exposed_kinds || {})[kind];
        if (fid) c.add(fid, host, byKind[kind].slice(0, 4).join(", "));
      });
      if (w.trace) c.add("http_trace", host, "TRACE wird mit Status 200 beantwortet");
      if (!w.https) {
        if (http && !http.redirects_https) c.add("http_no_https", host, "HTTP-Status " + http.status + ", kein HTTPS");
        return;
      }
      if (http && !http.redirects_https && (http.status || 0) < 400) c.add("http_no_redirect", host, "HTTP-Status " + http.status);
      if (!w.same_site) return;
      var h = w.headers || {}, url = w.final_url || "";
      var hsts = h["strict-transport-security"];
      if (!hsts) c.add("hsts_missing", host, url);
      else {
        var m = /max-age\s*=\s*"?(\d+)/i.exec(hsts);
        if (m && parseInt(m[1], 10) < HSTS_MIN) c.add("hsts_short", host, hsts.slice(0, 200));
      }
      var csp = h["content-security-policy"] || "";
      if (!csp) c.add("csp_missing", host, url);
      if (!h["x-frame-options"] && csp.toLowerCase().indexOf("frame-ancestors") < 0) c.add("xfo_missing", host, url);
      if ((h["x-content-type-options"] || "").toLowerCase().trim() !== "nosniff") c.add("xcto_missing", host, url);
      if (!h["referrer-policy"]) c.add("referrer_missing", host, url);
      var server = h.server || "";
      if (/\d+\.\d+/.test(server)) c.add("server_version", host, "Server: " + server.slice(0, 120));
      if (h["x-powered-by"]) c.add("powered_by", host, "X-Powered-By: " + h["x-powered-by"].slice(0, 120));
      var bad = {};
      (w.cookies || []).forEach(function (ck) { var x = cookieIssues(ck, c.rules.cookie_attributes || []); if (x) bad[x] = true; });
      var badList = Object.keys(bad).sort(cmp);
      if (badList.length) c.add("cookie_insecure", host, badList.slice(0, 6).join("; "));
      var weak = cspWeak(csp);
      if (weak.length) c.add("csp_weak", host, weak.join(", "));
      var cors = w.cors || {};
      if (cors.credentials && cors.origin === CORS_PROBE) c.add("cors_reflect", host, "Fremde Herkunft wird in Access-Control-Allow-Origin übernommen, Allow-Credentials: true");
      var page = w.page || {};
      if ((page.mixed || []).length) c.add("mixed_content", host, page.mixed.slice(0, 4).join("; "));
      if ((page.no_sri || []).length) c.add("sri_missing", host, "Skripte von: " + page.no_sri.slice(0, 6).join(", "));
      if (page.generator && /\d+\.\d+/.test(page.generator)) c.add("cms_version", host, "generator: " + String(page.generator).slice(0, 80));
      var old = [];
      (page.libs || []).forEach(function (lib) {
        var def = (rules.js_libs || {})[lib.name];
        if (def && inRanges(lib.version, def.ranges)) old.push(def.label + " " + lib.version + " (" + def.note + ")");
      });
      if (old.length) c.add("js_lib_outdated", host, old.slice(0, 4).join("; "));
      if ((w.robots || []).length) c.add("robots_sensitive", host, w.robots.slice(0, 6).join(", "));
      if (w.security_txt_expired) c.add("securitytxt_expired", host, "Expires liegt in der Vergangenheit");
    });
    var checked = [domain, "www." + domain].filter(function (h) { return web[h] && ("security_txt" in web[h]); })
      .map(function (h) { return web[h]; });
    if (checked.length && !checked.some(function (w) { return w.security_txt; })) {
      c.add("securitytxt_missing", domain, "https://" + domain + "/.well-known/security.txt nicht gefunden");
    }
  }

  // ------------------------------------------------------------- Score
  function gradeFor(score, rules) {
    for (var i = 0; i < rules.grade_thresholds.length; i++) {
      if (score >= rules.grade_thresholds[i][0]) return rules.grade_thresholds[i][1];
    }
    return "F";
  }

  function computeScore(findings, result, rules) {
    var checks = (result.meta && result.meta.checks) || {}, ctx = ipContext(result);
    var ipsTotal = 0, ipsData = 0, ipsScored = 0, ipsErr = 0;
    Object.keys(ctx.ips).forEach(function (ip) {
      var rec = ctx.ips[ip];
      if (rec.cdn) return;
      ipsTotal++;
      if (!ctx.third[ip]) ipsScored++;
      if (!ctx.third[ip] && rec.source === "Fehler" && !ctx.active[ip]) ipsErr++;
      if (!ctx.third[ip] && (DATA_SOURCES.indexOf(rec.source) >= 0 || ctx.active[ip])) ipsData++;   // nur eigene IPs zählen als Abdeckung
    });
    var tlsN = Object.keys(result.tls || {}).length, webN = Object.keys(result.web || {}).length;
    var tlsOk = tlsN - interceptedHosts(result, rules).length;
    var hasActive = Object.keys(ctx.active).length > 0;
    // Ausfälle sind keine Entwarnung: schlägt mehr als ein Fünftel der Abfragen fehl oder sind SPF/DMARC
    // nicht abfragbar, gilt die Kategorie als nicht geprüft.
    var ipsOk = ipsData > 0 && ipsErr * 5 <= ipsScored;
    var thirdAlarm = findings.some(function (f) { return f.id === "third_party_exposed" && !f.triage; });
    var mailErr = (result.mail && result.mail.errors) || [];
    var checked = {
      netzwerk: !!(checks.intel && (ipsOk || thirdAlarm)) || !!(checks.active && hasActive),
      schwachstellen: !!(checks.intel && ipsOk),
      dns_mail: !!checks.dns_mail && result.mail !== null && result.mail !== undefined && mailErr.indexOf("spf") < 0 && mailErr.indexOf("dmarc") < 0,
      tls: !!checks.tls && tlsOk > 0,
      web: !!checks.web && webN > 0
    };
    var totals = { netzwerk: ipsScored, schwachstellen: ipsScored, tls: tlsN, web: webN };
    var caps = rules.caps, pen = rules.severity_penalty;
    var sums = {}, counts = {}, scored = {}, sev = {}, confirmed = {}, exposed = false, kev = false, triaged = 0;
    Object.keys(rules.categories).forEach(function (k) { sums[k] = 0; counts[k] = 0; scored[k] = 0; });
    rules.severity_order.forEach(function (s) { sev[s] = 0; confirmed[s] = 0; });
    findings.forEach(function (f) {
      if (f.triage) { triaged++; return; }
      var cat = f.category, n = f.assets.length, factor;
      if (cat === "dns_mail") factor = 1;
      else {
        var total = totals[cat] || 0;
        factor = 0.5 + (total > 0 ? Math.min(1, n / total) : 1);
        if (f.severity === "critical" || f.severity === "high") factor = Math.max(1, factor);
      }
      sums[cat] += pen[f.severity] * factor;
      counts[cat] += 1;
      if (f.severity !== "info") scored[cat] += 1;
      sev[f.severity] += 1;
      if (f.id === "vuln_kev") kev = true;
      if (f.confirmed !== false) {
        confirmed[f.severity] += 1;
        if (f.severity === "critical" && (caps.exposed_groups || []).indexOf(f.group) >= 0) exposed = true;
      }
    });
    var cats = {}, wsum = 0, total = 0, nChecked = 0, nCats = 0;
    Object.keys(rules.categories).forEach(function (key) {
      var meta = rules.categories[key];
      var isChecked = !!checked[key] || scored[key] > 0;
      var entry = { label: meta.label, weight: meta.weight, checked: isChecked, findings: counts[key], score: null, grade: null };
      nCats++;
      if (isChecked) {
        nChecked++;
        var s = Math.round(100 * Math.exp(-sums[key] / 100));
        entry.score = s; entry.grade = gradeFor(s, rules);
        wsum += meta.weight; total += meta.weight * s;
      }
      cats[key] = entry;
    });
    var overall = wsum ? Math.round(total / wsum) : 0;
    var capped = null, limits = [];
    if (exposed || confirmed.critical >= 3) limits.push([caps.exposed, "exposed"]);
    if (confirmed.critical) limits.push([caps.critical, "critical"]);
    if (kev) limits.push([caps.kev, "kev"]);
    if (confirmed.high) limits.push([caps.high, "high"]);
    limits.sort(function (a, b) { return a[0] - b[0]; });
    if (limits.length && overall > limits[0][0]) { overall = limits[0][0]; capped = limits[0][1]; }
    var gradable = wsum > 0 && (nChecked >= (caps.min_categories || 1) || limits.length > 0);
    return { overall: overall, grade: gradable ? gradeFor(overall, rules) : null, capped_by: capped, categories: cats, counts: sev,
             triaged: triaged, preliminary: nChecked < nCats,
             coverage: { checked: nChecked, total: nCats, ips_data: ipsData, ips_total: ipsScored, ips_third: ipsTotal - ipsScored } };
  }

  function evaluate(result, rules) {
    var domain = result.meta.domain;
    var c = new Collector(rules);
    evalMail(result.mail, domain, c);
    evalDnsExtras(result, c);
    evalSources(result, c);
    evalIps(result, c);
    evalTls(result, c);
    evalWeb(result, c, domain);
    var findings = c.findings(), triage = result.triage || {};
    findings.forEach(function (f) {
      var t = triage[f.id];
      var known = t && t.assets;
      if (t && t.status && (!known || !known.length || f.assets.every(function (a) { return known.indexOf(a.asset) >= 0; }))) { f.triage = t.status; f.note = t.note || ""; }
    });
    result.findings = findings;
    result.hosting = hostingIps(result, rules);
    result.score = computeScore(findings, result, rules);
    prioritize(findings, result, rules);
    planGains(findings, result, rules);
    result.score.ransomware = ransomware(findings, result, rules);
    return result;
  }

  // ------------------------------------------------------------- Asset-Wert und Priorität
  // Ein Befund auf einem wichtigen System (VPN, Mail, Portal, OT) kommt vor demselben Befund auf einem Testsystem.
  function assetValue(names, rules) {
    var av = rules.asset_value;
    if (!av || !names.length) return "medium";
    var hi = new RegExp(av.high, "i"), lo = new RegExp(av.low, "i");
    if (names.some(function (n) { return hi.test(n); })) return "high";
    if (names.every(function (n) { return lo.test(n); })) return "low";
    return "medium";
  }
  function prioritize(findings, result, rules) {
    var ctx = ipContext(result), rank = { high: 0, medium: 1, low: 2 };
    var order = rules.severity_order;
    findings.forEach(function (f) {
      var best = "low";
      f.assets.forEach(function (a) {
        var names = ctx.ipHosts[a.asset] || ((ctx.ips[a.asset] || {}).hostnames || []);
        if (!names.length) names = [a.asset];
        a.value = assetValue(names, rules);
        if (rank[a.value] < rank[best]) best = a.value;
      });
      f.asset_value = best;
      var sev = order.indexOf(f.severity);
      f.priority = f.severity === "info" || sev < 0 ? null : Math.min(6, 1 + sev + rank[best]);
    });
  }

  // ------------------------------------------------------------- Massnahmen-Planer
  // Wirkung je Massnahme: um wie viele Punkte steigt der Score, wenn genau dieses Finding behoben ist.
  function planGains(findings, result, rules) {
    var base = result.score;
    findings.forEach(function (f) {
      f.gain = 0;
      if (f.triage || f.severity === "info") return;
      var rest = findings.filter(function (x) { return x !== f; });
      var s = computeScore(rest, result, rules);
      f.gain = Math.max(0, s.overall - base.overall);
      if (s.grade && base.grade && s.grade !== base.grade && f.gain > 0) f.gain_grade = s.grade;
    });
  }

  // ------------------------------------------------------------- Ransomware-Anfälligkeit
  // Eigene, offene Heuristik aus von aussen sichtbaren Einfallstoren. Ganzzahlig gerechnet, damit Web und CLI gleich rechnen.
  function ransomware(findings, result, rules) {
    var cfg = rules.ransomware, cats = result.score.categories;
    if (!cfg || !(cats.netzwerk.checked || cats.dns_mail.checked)) return null;
    var open = findings.filter(function (f) { return !f.triage; });
    var lookMx = (((result.lookalikes || {}).found) || []).some(function (l) { return l.mx && !l.same_ns; });
    var remaining = 1000, signals = [];
    cfg.signals.forEach(function (sg) {
      var hit = open.some(function (f) {
        return (sg.ids && new RegExp(sg.ids).test(f.id)) || (sg.group && f.group === sg.group && (f.severity === "critical" || f.severity === "high"));
      }) || (sg.lookalike_mx === true && lookMx);
      if (!hit) return;
      remaining = Math.floor(remaining * (100 - sg.weight) / 100);
      signals.push({ label: sg.label, weight: sg.weight });
    });
    var index = Math.floor((1000 - remaining) / 10), level = "";
    for (var i = 0; i < cfg.levels.length; i++) { if (index >= cfg.levels[i][0]) { level = cfg.levels[i][1]; break; } }
    return { index: index, level: level, signals: signals, partial: !(cats.netzwerk.checked && cats.dns_mail.checked) };
  }

  // Vergleich zweier Stände (nur Web-Version): Schlüssel "id|asset"
  function findingKeys(result) {
    var keys = {};
    (result.findings || []).forEach(function (f) {
      if (f.severity === "info") return;
      f.assets.forEach(function (a) { keys[f.id + "|" + a.asset] = f.title + " (" + a.asset + ")"; });
    });
    return keys;
  }
  function diff(prevKeys, prevScore, result, rules) {
    var now = findingKeys(result), added = [], resolved = [], unknown = [], keys = { added: [], resolved: [], unknown: [] };
    var cats = (result.score && result.score.categories) || {};
    // Systeme, die dieser Lauf überhaupt gesehen hat. Fehlt eines (etwa weil ein Zertifikats-Log nicht antwortete),
    // ist sein Finding nicht behoben, sondern diesmal nicht prüfbar.
    var seen = {}, dom = (result.meta && result.meta.domain) || "";
    Object.keys(result.ips || {}).forEach(function (ip) { seen[ip] = true; });
    (result.hosts || []).forEach(function (h) { seen[h.name] = true; });
    (result.dangling || []).forEach(function (d) { seen[d.name] = true; });
    (((result.reputation || {}).mail || {}).ips || []).forEach(function (x) { seen[x.ip] = true; });
    function inScope(asset) {
      if (/^\d+\.\d+\.\d+\.\d+$/.test(asset)) return !!seen[asset];
      if (asset === dom || asset.indexOf("_domainkey") >= 0 || asset.slice(-dom.length - 1) !== "." + dom) return true;
      return !!seen[asset];
    }
    function checkedFor(key) {                  // «behoben» nur, wenn Kategorie und System diesmal wirklich geprüft wurden
      if (!rules) return true;
      if (!inScope(key.slice(key.indexOf("|") + 1))) return false;
      var id = key.split("|")[0], d = rules.findings[id];
      var cat = d ? d.category : id.indexOf("port_") === 0 ? "netzwerk" : null;
      return !cat || !cats[cat] || cats[cat].checked;
    }
    Object.keys(now).forEach(function (k) { if (!(k in prevKeys)) { added.push(now[k]); keys.added.push(k); } });
    Object.keys(prevKeys).forEach(function (k) { 
      if (k in now) return;
      var done = checkedFor(k);
      (done ? resolved : unknown).push(prevKeys[k]);
      (done ? keys.resolved : keys.unknown).push(k);
    });
    var comparable = result.score.grade && typeof prevScore === "number";
    return { added: added.sort(), resolved: resolved.sort(), unknown: unknown.sort(), delta: comparable ? result.score.overall - prevScore : null, keys: keys };
  }

  return { evaluate: evaluate, computeScore: computeScore, gradeFor: gradeFor, cookieIssues: cookieIssues,
           isIntercepted: isIntercepted, issuerMatches: issuerMatches, interceptedHosts: interceptedHosts,
           ipContext: ipContext, hostingPanel: hostingPanel, hostingIps: hostingIps, findingKeys: findingKeys, diff: diff };
});
