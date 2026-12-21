/* Scan-Bühne: Punkt-Weltkarte, die auf gefundene Systeme zoomt, und vier Analysten, die man ansprechen kann.
   Reine Darstellung. Die Bühne bekommt Ereignisse vom Sammler (Phasen, Hosts, Adressen) und liefert zwei Dinge zurück:
   gate() hält die Prüfung an, solange pausiert ist, turbo() meldet, ob doppelt so viele DNS-Abfragen parallel laufen sollen. */
(function (root) {
  "use strict";
  var WORLD = root.ECWorld;
  var C = { dot: "#22324f", dotHi: "#5d7bb0", accent: "#3ee6d2", ink: "#dce6f7", muted: "#8494b4", line: "#1c2943",
            critical: "#ff4d6a", high: "#ff8a3d", medium: "#ffc83d", low: "#6aa8ff", info: "#3ee6d2", ok: "#37e39b", shell: "#16233c", head: "#1b2a47", visor: "#050910" };
  var SEV = ["info", "low", "medium", "high", "critical"];
  var BOTS = [
    { id: "dns", name: "Dora", job: "DNS", color: "#3ee6d2", phases: ["dns", "resolve", "asn"],
      idle: "Ich frage das DNS ab und finde heraus, welche Systeme zu einer Domain gehören.", work: "Ich löse gerade Hostnamen auf und schaue, wo ihre Netze registriert sind." },
    { id: "ct", name: "Zerto", job: "Zertifikate", color: "#a78bfa", phases: ["ct", "lookalikes"],
      idle: "Ich durchsuche öffentliche Zertifikats-Logs nach Subdomains und suche Domains, die zum Verwechseln ähnlich sind.", work: "Ich blättere durch Zertifikats-Logs. Jede Subdomain, die je ein Zertifikat bekam, steht dort drin." },
    { id: "ports", name: "Portia", job: "Ports", color: "#ff8a3d", phases: ["ports", "cve"],
      idle: "Ich schlage bei Shodan nach, welche Ports und Schwachstellen bekannt sind. Ich selbst klopfe nirgends an.", work: "Ich schlage die gefundenen Adressen bei Shodan nach: offene Ports, Software, bekannte Lücken." },
    { id: "mail", name: "Mailo", job: "Mail", color: "#6aa8ff", phases: ["mail"],
      idle: "Ich prüfe SPF, DKIM und DMARC, also ob jemand Mails im Namen der Domain fälschen kann.", work: "Ich lese gerade die Mail-Einträge im DNS: SPF, DKIM, DMARC." }
  ];
  var PHASES = { dns: "DNS-Grunddaten abfragen", ct: "Zertifikats-Logs durchsuchen", resolve: "Hostnamen auflösen", mail: "E-Mail-Schutz prüfen",
                 ports: "Ports und Schwachstellen nachschlagen", asn: "Netze und Standorte zuordnen", cve: "Schwachstellen einordnen", lookalikes: "Ähnliche Domains suchen" };

  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967295; }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function rr(ctx, x, y, w, h, r) {
    ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }

  function create(opts) {
    var canvas = opts.canvas, bubble = opts.bubble, ctx = canvas.getContext("2d");
    var still = !!(root.matchMedia && root.matchMedia("(prefers-reduced-motion: reduce)").matches);
    function cells(g) {
      var out = [], stepLon = 360 / g.w, stepLat = (WORLD.latTop - WORLD.latBottom) / g.h;
      g.rows.forEach(function (hex, y) {
        for (var x = 0; x < g.w; x++) {
          if ((parseInt(hex.charAt(x >> 2), 16) >> (3 - (x & 3))) & 1) out.push([-180 + (x + 0.5) * stepLon, WORLD.latTop - (y + 0.5) * stepLat, hash(x + ":" + y)]);
        }
      });
      return out;
    }
    // Grobes Raster für die Weltansicht, feines für die Nahansicht
    var coarse = WORLD ? cells(WORLD) : [], fine = WORLD && WORLD.fine ? cells(WORLD.fine) : coarse, BOT = 1.3;
    var HOME = { lon: 8, lat: 12, z: 1 };
    var st = { w: 0, mh: 0, fh: 82, dpr: 1, t: 0, active: false, paused: false, turbo: false, phase: null, domain: "", hosts: 0, rules: null,
               cam: { lon: HOME.lon, lat: HOME.lat, z: 1 }, target: { lon: HOME.lon, lat: HOME.lat, z: 1 }, pings: [], byIp: {}, hostOf: {}, perCc: {}, cheer: 0, open: null, hover: null };
    var bots = BOTS.map(function (b, i) { return { def: b, home: 0.14 + i * 0.24, x: 0, tx: 0, wait: 1 + i, step: i * 1.3, dir: 1 }; });
    var waiters = [], changed = opts.onChange || function () {};

    function size() {
      var w = canvas.clientWidth || canvas.parentNode.clientWidth || 600;
      st.dpr = Math.min(2, root.devicePixelRatio || 1);
      st.w = w; st.mh = clamp(Math.round(w * 0.4), 150, 290);
      canvas.width = Math.round(w * st.dpr); canvas.height = Math.round((st.mh + st.fh) * st.dpr);
      canvas.style.height = (st.mh + st.fh) + "px";
      bots.forEach(function (b) { if (!b.x) { b.x = b.home * w; b.tx = b.x; } b.x = clamp(b.x, 20, w - 20); });
      placeBubble();
      if (still) draw();
    }
    function project(lon, lat) {
      var k = st.w / 360 * st.cam.z;
      return [st.w / 2 + (lon - st.cam.lon) * k, st.mh / 2 + (st.cam.lat - lat) * k];
    }
    function feetY() { return st.mh + st.fh - 22; }
    function activeBot() {
      if (!st.active || !st.phase) return null;
      for (var i = 0; i < bots.length; i++) if (bots[i].def.phases.indexOf(st.phase) >= 0) return bots[i];
      return null;
    }
    function retarget() {
      if (!st.pings.length) { st.target = { lon: HOME.lon, lat: HOME.lat, z: 1 }; return; }
      var a = Infinity, b = -Infinity, c = Infinity, d = -Infinity;
      st.pings.forEach(function (p) { a = Math.min(a, p.lon); b = Math.max(b, p.lon); c = Math.min(c, p.lat); d = Math.max(d, p.lat); });
      var z = Math.min(360 / ((b - a) * 1.5 + 34), (st.mh / (st.w / 360)) / ((d - c) * 1.6 + 16));
      st.target = { lon: (a + b) / 2, lat: (c + d) / 2 - 2 / clamp(z, 1, 4.6), z: clamp(z, 1, 4.6) };
    }

    // ------------------------------------------------------------- Zeichnen
    function drawMap(dt) {
      var close = st.cam.z >= 1.9, land = close ? fine : coarse;
      var k = st.w / 360 * st.cam.z, r = close ? clamp(0.5 + 0.3 * st.cam.z, 1.1, 1.9) : clamp(0.75 + 0.32 * st.cam.z, 1, 1.5);
      var sweep = still || st.active || st.pings.length || st.cheer > 0 ? -999 : ((st.t / 7) % 1.25 - 0.12) * st.w;
      ctx.save(); ctx.beginPath(); ctx.rect(0, 0, st.w, st.mh); ctx.clip();
      for (var i = 0; i < land.length; i++) {
        var x = st.w / 2 + (land[i][0] - st.cam.lon) * k, y = st.mh / 2 + (st.cam.lat - land[i][1]) * k;
        if (x < -4 || x > st.w + 4 || y < -4 || y > st.mh + 4) continue;
        var near = Math.abs(x - sweep) < 46, tw = !still && Math.sin(st.t * 1.3 + land[i][2] * 40) > 0.985;
        ctx.fillStyle = near ? C.dotHi : tw ? C.accent : C.dot;
        ctx.fillRect(x - r, y - r, r * 2, r * 2);
      }
      if (sweep > -100) {
        var g = ctx.createLinearGradient(sweep - 60, 0, sweep, 0);
        g.addColorStop(0, "rgba(62,230,210,0)"); g.addColorStop(1, "rgba(62,230,210,.16)");
        ctx.fillStyle = g; ctx.fillRect(sweep - 60, 0, 60, st.mh);
      }
      // Verbindungen und Treffer
      var first = st.pings[0];
      st.pings.forEach(function (p, idx) {
        var q = project(p.lon, p.lat); p.sx = q[0]; p.sy = q[1];
        if (idx && first) {
          var f = project(first.lon, first.lat);
          ctx.strokeStyle = "rgba(62,230,210,.2)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(f[0], f[1]);
          ctx.quadraticCurveTo((f[0] + q[0]) / 2, Math.min(f[1], q[1]) - 22, q[0], q[1]); ctx.stroke();
        }
      });
      var labels = 0, placed = [];
      st.pings.slice().sort(function (a, b) { return SEV.indexOf(a.sev) - SEV.indexOf(b.sev); }).forEach(function (p) {
        var col = C[p.sev] || C.accent, age = st.t - p.born, pulse = still ? 0.5 : (age * 0.6 + p.seed) % 1;
        ctx.strokeStyle = col; ctx.globalAlpha = 0.75 * (1 - pulse); ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(p.sx, p.sy, 4 + pulse * 13, 0, 6.2832); ctx.stroke();
        ctx.globalAlpha = 1; ctx.fillStyle = col; ctx.beginPath(); ctx.arc(p.sx, p.sy, 3.2, 0, 6.2832); ctx.fill();
      });
      ctx.font = '500 10px "IBM Plex Mono", ui-monospace, monospace'; ctx.textBaseline = "middle";
      st.pings.slice().sort(function (a, b) { return SEV.indexOf(b.sev) - SEV.indexOf(a.sev) || b.born - a.born; }).forEach(function (p) {
        if (labels >= 6 || st.cam.z < 1.3 || !p.label || p.sx < 0 || p.sx > st.w || p.sy < 26 || p.sy > st.mh) return;
        var tw = ctx.measureText(p.label).width, lx = clamp(p.sx + 9, 4, st.w - tw - 10), ly = clamp(p.sy - 11, 36, st.mh - 10);
        if (placed.some(function (q) { return Math.abs(q[1] - ly) < 15 && lx < q[0] + q[2] + 6 && q[0] < lx + tw + 6; })) return;
        placed.push([lx, ly, tw]);
        ctx.fillStyle = "rgba(7,13,24,.86)"; ctx.fillRect(lx - 3, ly - 7, tw + 6, 14);
        ctx.fillStyle = C[p.sev] || C.ink; ctx.fillText(p.label, lx, ly); labels++;
      });
      if (st.cheer > 0) {
        var e = 1 - st.cheer;
        ctx.strokeStyle = C.ok; ctx.globalAlpha = 1 - e; ctx.lineWidth = 2;
        ctx.beginPath(); ctx.arc(st.w / 2, st.mh / 2, e * st.w * 0.6, 0, 6.2832); ctx.stroke(); ctx.globalAlpha = 1;
      }
      ctx.restore();
      // Anzeige oben
      ctx.font = '500 11px "IBM Plex Mono", ui-monospace, monospace'; ctx.textBaseline = "top";
      ctx.fillStyle = "rgba(7,13,24,.78)"; ctx.fillRect(0, 0, st.w, 26);
      var left = st.cheer > 0 ? "Fertig. Der Report kommt." : st.paused ? "Pausiert. Einen Analysten anklicken, um weiterzumachen." : st.active ? "› " + (PHASES[st.phase] || "Prüfung läuft") + (st.turbo ? " (Turbo)" : "") :
        st.w < 420 ? "Tipp: Analysten antippen" : "Bereit. Tipp: Klick einen der Analysten an.";
      ctx.fillStyle = st.paused ? C.medium : C.accent; ctx.textAlign = "left"; ctx.fillText(left, 10, 9);
      if (st.active || st.pings.length) {
        var cc = {}; st.pings.forEach(function (p) { cc[p.cc] = 1; });
        var n = Object.keys(cc).length, right = st.hosts + " Hosts · " + st.pings.length + " Adressen" + (n ? " · " + n + (n === 1 ? " Land" : " Länder") : "");
        if (st.w >= 520) { ctx.fillStyle = C.muted; ctx.textAlign = "right"; ctx.fillText(right, st.w - 10, 9); }
      }
      ctx.textAlign = "left";
    }
    function drawBot(b, dt) {
      var d = b.def, fy = feetY(), act = activeBot() === b, speed = st.turbo ? 2.3 : 1, hop = 0, moving = false;
      if (!still && !st.paused) {
        if (st.cheer > 0) hop = Math.abs(Math.sin(st.t * 11 + b.home * 9)) * 9;
        else if (act) hop = Math.abs(Math.sin(st.t * 6 * speed)) * 5;
        b.wait -= dt * speed;
        if (b.wait <= 0 && !act) { b.tx = clamp(b.home * st.w + (Math.random() - 0.5) * Math.min(120, st.w * 0.16), 22, st.w - 22); b.wait = 1.5 + Math.random() * 3.5; }
        var dx = b.tx - b.x;
        if (Math.abs(dx) > 1 && !act) { b.dir = dx > 0 ? 1 : -1; b.x += b.dir * Math.min(Math.abs(dx), 34 * speed * dt); b.step += dt * 9 * speed; moving = true; }
      }
      var bx = Math.round(b.x), sit = st.paused ? 3 : 0, hovered = st.hover === b || st.open === b;
      b.box = [bx - 26, fy - 66, 52, 84];
      ctx.save(); ctx.translate(bx, fy); ctx.scale(BOT, BOT);
      var x = 0, y = (sit - hop) / BOT;
      ctx.fillStyle = "rgba(0,0,0,.35)"; ctx.beginPath(); ctx.ellipse(0, 1, 13 - hop * 0.4, 3, 0, 0, 6.2832); ctx.fill();
      if (moving && st.turbo) { ctx.strokeStyle = d.color; ctx.globalAlpha = 0.5; ctx.lineWidth = 1.5; for (var s = 0; s < 3; s++) { ctx.beginPath(); ctx.moveTo(x - b.dir * (16 + s * 5), y - 10 - s * 7); ctx.lineTo(x - b.dir * (26 + s * 5), y - 10 - s * 7); ctx.stroke(); } ctx.globalAlpha = 1; }
      var sw = moving ? Math.sin(b.step) * 2.5 : 0;
      ctx.fillStyle = d.color;
      if (!st.paused) { ctx.fillRect(x - 7, y - 6 + Math.max(0, sw), 5, 6 - Math.max(0, sw)); ctx.fillRect(x + 2, y - 6 + Math.max(0, -sw), 5, 6 - Math.max(0, -sw)); }
      else { ctx.fillRect(x - 10, y - 4, 8, 4); ctx.fillRect(x + 2, y - 4, 8, 4); }
      ctx.lineWidth = hovered ? 2 : 1.5; ctx.strokeStyle = d.color;
      rr(ctx, x - 9, y - 20, 18, 14, 4); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
      ctx.fillStyle = d.color; ctx.globalAlpha = act && !still ? 0.5 + 0.5 * Math.sin(st.t * 12) : 0.9; ctx.fillRect(x - 2, y - 15, 4, 4); ctx.globalAlpha = 1;
      // Arme: wer arbeitet, hält eine Lupe hoch
      ctx.beginPath(); ctx.moveTo(x - 9, y - 16); ctx.lineTo(x - 14, y - 10 + sw * 0.6);
      if (act && !st.paused) { ctx.moveTo(x + 9, y - 16); ctx.lineTo(x + 15, y - 24); ctx.stroke(); ctx.beginPath(); ctx.arc(x + 18, y - 28, 4.5, 0, 6.2832); }
      else { ctx.moveTo(x + 9, y - 16); ctx.lineTo(x + 14, y - 10 - sw * 0.6); }
      ctx.stroke();
      rr(ctx, x - 12, y - 35, 24, 15, 5); ctx.fillStyle = C.head; ctx.fill(); ctx.stroke();
      rr(ctx, x - 9, y - 31, 18, 7, 3); ctx.fillStyle = C.visor; ctx.fill();
      var blink = st.paused || (!still && (st.t * 0.9 + b.home * 7) % 4 < 0.12), look = moving ? b.dir * 1.5 : 0;
      ctx.fillStyle = d.color;
      ctx.fillRect(x - 6 + look, y - 28 + (blink ? 1 : 0), 3, blink ? 1 : 3); ctx.fillRect(x + 3 + look, y - 28 + (blink ? 1 : 0), 3, blink ? 1 : 3);
      ctx.beginPath(); ctx.moveTo(x, y - 35); ctx.lineTo(x, y - 41); ctx.stroke();
      ctx.beginPath(); ctx.arc(x, y - 43, act && !still ? 2.4 + Math.sin(st.t * 10) : 2.2, 0, 6.2832); ctx.fill();
      if (st.paused && !still) {
        ctx.font = '600 10px "IBM Plex Mono", ui-monospace, monospace'; ctx.textBaseline = "alphabetic";
        var zt = (st.t * 0.7 + b.home * 3) % 1; ctx.globalAlpha = 1 - zt; ctx.fillText("z", x + 10 + zt * 6, y - 40 - zt * 14); ctx.globalAlpha = 1;
      }
      ctx.restore();
      var x = bx, tip = fy + (y - 45) * BOT;
      // Suchstrahl vom Fühler zum jüngsten Treffer
      if (act && !st.paused && st.pings.length) {
        var p = st.pings[st.pings.length - 1];
        ctx.strokeStyle = d.color; ctx.globalAlpha = 0.45; ctx.lineWidth = 1; ctx.setLineDash([3, 5]); ctx.lineDashOffset = still ? 0 : -st.t * 40 * speed;
        ctx.beginPath(); ctx.moveTo(x, tip); ctx.lineTo(p.sx, clamp(p.sy, 0, st.mh)); ctx.stroke(); ctx.setLineDash([]); ctx.globalAlpha = 1;
      }
      ctx.font = '500 10px "IBM Plex Mono", ui-monospace, monospace'; ctx.textAlign = "center"; ctx.textBaseline = "top";
      ctx.fillStyle = hovered || act ? d.color : C.muted; ctx.fillText(d.job, x, fy + 7); ctx.textAlign = "left";
    }
    function draw(dt) {
      dt = dt || 0;
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      ctx.clearRect(0, 0, st.w, st.mh + st.fh);
      var ease = still ? 1 : Math.min(1, dt * 2.4);
      st.cam.lon += (st.target.lon - st.cam.lon) * ease; st.cam.lat += (st.target.lat - st.cam.lat) * ease; st.cam.z += (st.target.z - st.cam.z) * ease;
      drawMap(dt);
      ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(0, st.mh + 0.5); ctx.lineTo(st.w, st.mh + 0.5); ctx.stroke();
      bots.forEach(function (b) { drawBot(b, dt); });
      if (st.cheer > 0) st.cheer = Math.max(0, st.cheer - dt / 0.9);
      if (st.open) placeBubble();
    }
    var last = 0;
    function frame(ts) {
      var dt = Math.min(0.05, (ts - last) / 1000 || 0); last = ts;
      if (canvas.offsetParent !== null && !root.document.hidden) { st.t += dt; draw(dt); }
      root.requestAnimationFrame(frame);
    }

    // ------------------------------------------------------------- Sprechblase
    var el = { name: bubble.querySelector("[data-bot=name]"), text: bubble.querySelector("[data-bot=text]"),
               fast: bubble.querySelector("[data-bot=fast]"), pause: bubble.querySelector("[data-bot=pause]"), what: bubble.querySelector("[data-bot=what]") };
    function placeBubble() {
      if (!st.open) return;
      var bw = bubble.offsetWidth || 260;
      bubble.style.left = clamp(st.open.x - bw / 2, 4, Math.max(4, st.w - bw - 4)) + "px";
      bubble.style.bottom = (st.fh + 2) + "px";
    }
    function say(b, text) {
      st.open = b;
      el.name.textContent = b.def.name + " · " + b.def.job; el.text.textContent = text;
      el.fast.textContent = st.turbo ? "Wieder normal" : "Mach schneller";
      el.pause.textContent = st.paused ? "Weiter gehts" : "Mach Pause";
      bubble.classList.remove("hidden"); placeBubble();
      if (still) draw();
    }
    function greet(b) {
      say(b, st.paused ? "Wir machen gerade Pause. Soll es weitergehen?" : st.active ? (activeBot() === b ? b.def.work : "Ich bin gleich dran. " + b.def.idle) : "Hallo, ich bin " + b.def.name + ". " + b.def.idle);
    }
    function close() { st.open = null; bubble.classList.add("hidden"); if (still) draw(); }
    function setPaused(v) {
      st.paused = v;
      if (!v) { var w = waiters; waiters = []; w.forEach(function (f) { f(); }); }
      changed(state());
    }
    el.fast.addEventListener("click", function () {
      if (!st.open) return;
      st.turbo = !st.turbo;
      if (st.paused && st.turbo) setPaused(false);
      say(st.open, !st.turbo ? "Gut, wieder im normalen Tempo." : st.active ? "Los gehts! Ab dem nächsten Schritt frage ich doppelt so viele Namen gleichzeitig ab. Die fremden Server antworten deshalb aber nicht schneller." :
        "Bin startklar! Gib oben eine Domain ein, dann renne ich los.");
      changed(state());
    });
    el.pause.addEventListener("click", function () {
      if (!st.open) return;
      setPaused(!st.paused);
      say(st.open, st.paused ? (st.active ? "Okay, Kaffeepause. Die Prüfung hält nach der laufenden Abfrage an. Klick mich an, wenn es weitergehen soll." : "Gerade läuft keine Prüfung. Ich setze mich trotzdem kurz hin.") : "Weiter gehts!");
    });
    el.what.addEventListener("click", function () { var b = st.open; if (b) say(b, st.active && activeBot() === b ? b.def.work : b.def.idle); });

    function botAt(evt) {
      var r = canvas.getBoundingClientRect(), x = evt.clientX - r.left, y = evt.clientY - r.top;
      for (var i = 0; i < bots.length; i++) { var bx = bots[i].box; if (bx && x >= bx[0] && x <= bx[0] + bx[2] && y >= bx[1] && y <= bx[1] + bx[3]) return bots[i]; }
      return null;
    }
    canvas.addEventListener("click", function (e) { var b = botAt(e); if (b) greet(b); else close(); });
    canvas.addEventListener("mousemove", function (e) { var b = botAt(e); if (b !== st.hover) { st.hover = b; canvas.style.cursor = b ? "pointer" : "default"; if (still) draw(); } });
    canvas.addEventListener("mouseleave", function () { st.hover = null; });
    canvas.addEventListener("keydown", function (e) {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); var i = st.open ? (bots.indexOf(st.open) + 1) % bots.length : 0; greet(bots[i]); }
      else if (e.key === "Escape") close();
    });

    // ------------------------------------------------------------- Schnittstelle
    function worst(rec) {
      var s = 0, ports = (st.rules && st.rules.ports) || {};
      (rec.ports || []).forEach(function (p) { var pr = ports[String(p)]; if (pr) s = Math.max(s, SEV.indexOf(pr.severity)); });
      if ((rec.vulns || []).length) s = Math.max(s, 2);
      return SEV[Math.max(0, s)];
    }
    function begin(domain, rules) {
      st.active = true; st.phase = "dns"; st.domain = domain; st.rules = rules || null; st.hosts = 0; st.pings = []; st.byIp = {}; st.hostOf = {}; st.perCc = {}; st.cheer = 0;
      retarget(); changed(state()); if (still) draw();
    }
    function on(type, data) {
      if (type === "phase") st.phase = data;
      else if (type === "hosts") {
        st.hosts = data.length;
        data.forEach(function (h) { (h.ips || []).forEach(function (ip) { if (!st.hostOf[ip]) st.hostOf[ip] = h.name; }); });
      } else if (type === "asn" && WORLD) {
        Object.keys(data).sort().forEach(function (ip) {
          var cc = data[ip] && data[ip].cc, pos = WORLD.cc[cc];
          if (!pos || st.byIp[ip]) return;
          var name = st.hostOf[ip] || ip, short = name === st.domain ? name : name.slice(-st.domain.length - 1) === "." + st.domain ? name.slice(0, -st.domain.length - 1) : name;
          var n = st.perCc[cc] = (st.perCc[cc] || 0) + 1, rad = 1.25 * Math.sqrt(n - 1), ang = (n - 1) * 2.39996;
          var p = { ip: ip, cc: cc, lon: pos[0] + Math.cos(ang) * rad * 1.3, lat: pos[1] + Math.sin(ang) * rad, sev: "info", born: st.t, seed: hash(ip + "s"), label: short.slice(0, 22) };
          st.byIp[ip] = p; st.pings.push(p);
        });
        retarget();
      } else if (type === "ips") {
        Object.keys(data).forEach(function (ip) { if (st.byIp[ip]) st.byIp[ip].sev = worst(data[ip]); });
      }
      if (still) draw();
    }
    function end(ok) {
      st.active = false; st.phase = null;
      if (st.paused) setPaused(false);
      changed(state());
      if (!ok || still || root.document.hidden) { if (still) draw(); return Promise.resolve(); }
      st.cheer = 1;
      return new Promise(function (res) { root.setTimeout(res, 900); });
    }
    function gate() { return st.paused && st.active ? new Promise(function (res) { waiters.push(res); }) : Promise.resolve(); }
    function state() {
      return { active: st.active, paused: st.paused, turbo: st.turbo, phase: st.phase, hosts: st.hosts, pings: st.pings.length, zoom: st.target.z,
               countries: Object.keys(st.pings.reduce(function (a, p) { a[p.cc] = 1; return a; }, {})).length,
               bots: bots.map(function (b) { return { id: b.def.id, x: b.x, y: feetY() - 26 }; }) };
    }

    size();
    if (root.ResizeObserver) new root.ResizeObserver(size).observe(canvas.parentNode); else root.addEventListener("resize", size);
    if (still) draw(); else root.requestAnimationFrame(frame);
    return { begin: begin, on: on, end: end, gate: gate, turbo: function () { return st.turbo; }, state: state, close: close };
  }

  root.ECStage = { create: create };
})(typeof self !== "undefined" ? self : this);
