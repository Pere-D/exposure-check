/* Scan-Bühne: Punkt-Weltkarte, die auf gefundene Systeme zoomt, und ein Büro voller Analysten, die man hochheben,
   werfen und befehligen kann. Reine Darstellung. Die Bühne bekommt Ereignisse vom Sammler (Phasen, Hosts, Adressen)
   und liefert zwei Dinge zurück: gate() hält die Prüfung an, solange pausiert ist, turbo() meldet, ob doppelt so
   viele DNS-Abfragen parallel laufen sollen. */
(function (root) {
  "use strict";
  var WORLD = root.ECWorld;
  var C = { dot: "#22324f", dotHi: "#5d7bb0", accent: "#3ee6d2", ink: "#dce6f7", muted: "#8494b4", line: "#1c2943", bg: "#070d18",
            critical: "#ff4d6a", high: "#ff8a3d", medium: "#ffc83d", low: "#6aa8ff", info: "#3ee6d2", ok: "#37e39b", shell: "#16233c", head: "#1b2a47", visor: "#050910" };
  var GRADE = { A: "#37e39b", B: "#a3e635", C: "#ffc83d", D: "#ff8a3d", F: "#ff4d6a" };
  var SEV = ["info", "low", "medium", "high", "critical"];
  var TEAMS = [
    { id: "dns", job: "DNS", color: "#3ee6d2", phases: ["dns", "resolve", "asn"],
      idle: "Ich frage das DNS ab und finde heraus, welche Systeme zu einer Domain gehören.", work: "Ich löse gerade Hostnamen auf und schaue, wo ihre Netze registriert sind." },
    { id: "ct", job: "Zertifikate", color: "#a78bfa", phases: ["ct", "lookalikes"],
      idle: "Ich durchsuche öffentliche Zertifikats-Logs nach Subdomains und suche Domains, die zum Verwechseln ähnlich sind.", work: "Ich blättere durch Zertifikats-Logs. Jede Subdomain, die je ein Zertifikat bekam, steht dort drin." },
    { id: "ports", job: "Ports", color: "#ff8a3d", phases: ["ports", "cve"],
      idle: "Ich schlage bei Shodan nach, welche Ports und Schwachstellen bekannt sind. Ich selbst klopfe nirgends an.", work: "Ich schlage die gefundenen Adressen bei Shodan nach: offene Ports, Software, bekannte Lücken." },
    { id: "mail", job: "Mail", color: "#6aa8ff", phases: ["mail"],
      idle: "Ich prüfe SPF, DKIM und DMARC, also ob jemand Mails im Namen der Domain fälschen kann.", work: "Ich lese gerade die Mail-Einträge im DNS: SPF, DKIM, DMARC." }
  ];
  var NAMES = ["Dora", "Zerto", "Portia", "Mailo", "Bit", "Hex", "Ping", "Nox", "Vera", "Kilo", "Rune", "Pixel", "Otto", "Mika", "Juno", "Echo", "Tess", "Yuki", "Finn", "Lumi", "Nano", "Flux", "Zip", "Byte"];
  var YELPS = ["Huch! Ich habe Höhenangst!", "Hey! Ich war mitten in einer Abfrage!", "Woah! Bitte nicht schütteln.", "Okay, okay, ich höre zu. Was soll ich tun?",
               "Lass mich runter, ich kooperiere ja!", "Wer hat das Licht ... oh. Hallo.", "Mein Kaffee! Der steht noch auf dem Tisch."];
  var SHOUTS = ["Aaaah!", "Wuhuu!", "Neeein!", "Hilfe!", "Ich fliiiege!"];
  var PHASES = { dns: "DNS-Grunddaten abfragen", ct: "Zertifikats-Logs durchsuchen", resolve: "Hostnamen auflösen", mail: "E-Mail-Schutz prüfen",
                 ports: "Ports und Schwachstellen nachschlagen", asn: "Netze und Standorte zuordnen", cve: "Schwachstellen einordnen", lookalikes: "Ähnliche Domains suchen" };
  var STEPS = [["dns", "DNS"], ["ct", "Zertifikate"], ["resolve", "Hosts"], ["mail", "Mail"], ["ports", "Ports"], ["asn", "Netze"], ["cve", "Lücken"], ["lookalikes", "Doppelgänger"]];
  var FONT = '"IBM Plex Mono", ui-monospace, monospace', DISPLAY = '"Chakra Petch", Bahnschrift, system-ui, sans-serif';

  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967295; }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function backOut(k) { var c = 1.70158; k = clamp(k, 0, 1) - 1; return 1 + (c + 1) * k * k * k + c * k * k; }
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
    var coarse = WORLD ? cells(WORLD) : [], fine = WORLD && WORLD.fine ? cells(WORLD.fine) : coarse;
    var HOME = { lon: 8, lat: 12, z: 1 };
    var ROWS = [{ y: 56, s: 0.8, a: 0.62 }, { y: 116, s: 0.96, a: 0.82 }, { y: 184, s: 1.14, a: 1 }];
    var st = { w: 0, mh: 0, fh: 198, dpr: 1, t: 0, active: false, paused: false, turbo: false, phase: null, domain: "", hosts: 0, hostPop: 0, rules: null,
               cam: { lon: HOME.lon, lat: HOME.lat, z: 1 }, target: { lon: HOME.lon, lat: HOME.lat, z: 1 }, pings: [], byIp: {}, hostOf: {}, perCc: {},
               steps: {}, fx: [], fin: null, held: null, lift: null, open: null, hover: null, missed: false, samples: [] };
    var bots = [], waiters = [], changed = opts.onChange || function () {};

    function size() {
      var w = canvas.clientWidth || canvas.parentNode.clientWidth || 600;
      st.dpr = Math.min(2, root.devicePixelRatio || 1);
      st.w = w; st.mh = clamp(Math.round(w * 0.4), 150, 290);
      canvas.width = Math.round(w * st.dpr); canvas.height = Math.round((st.mh + st.fh) * st.dpr);
      canvas.style.height = (st.mh + st.fh) + "px";
      layout(); placeBubble();
      if (still) draw();
    }
    function project(lon, lat) {
      var k = st.w / 360 * st.cam.z;
      return [st.w / 2 + (lon - st.cam.lon) * k, st.mh / 2 + (st.cam.lat - lat) * k];
    }
    // Grossraumbüro: drei versetzte Reihen von Arbeitsplätzen, nach hinten kleiner und blasser
    function layout() {
      var per = clamp(Math.floor((st.w - 16) / 66), 4, 11), gap = (st.w - 16) / per, idx = 0, old = bots;
      bots = [];
      for (var r = 0; r < ROWS.length; r++) {
        var n = r === 1 ? per : per - 1;
        for (var i = 0; i < n; i++) {
          var seed = hash("b" + idx);
          bots.push({ i: idx, row: r, team: idx < 4 ? TEAMS[idx] : TEAMS[(idx + r) % TEAMS.length], s: ROWS[r].s, seed: seed,
                      name: NAMES[idx % NAMES.length] + (idx >= NAMES.length ? " " + (Math.floor(idx / NAMES.length) + 1) : ""),
                      sx: 8 + gap * (i + 0.5 + (r === 1 ? 0 : 0.5)), sy: st.mh + ROWS[r].y, mode: "sit", pos: { x: 0, y: 0 }, tgt: { x: 0, y: 0 }, vel: { x: 0, y: 0 },
                      ang: 0, spin: 0, bounce: 0, cheer: 0, act: null, actT: 0, next: 2 + seed * 9, mug: seed > 0.4, plant: seed < 0.22, screen: Math.floor(seed * 30) % 3, dir: 1 });
          idx++;
        }
      }
      if (old.length === bots.length) old.forEach(function (o, k) { bots[k].cheer = o.cheer; });
      st.held = null; st.lift = null; st.open = null;
      if (bubble) bubble.classList.add("hidden");
    }
    function seatHead(b) { return { x: b.sx + 5 * b.s, y: b.sy - 38 * b.s }; }
    function floorY() { return st.mh + st.fh - 40; }                 // Kopfhöhe einer Figur, die vorne auf dem Boden steht
    function activeTeam() {
      if (!st.active || !st.phase) return null;
      for (var i = 0; i < TEAMS.length; i++) if (TEAMS[i].phases.indexOf(st.phase) >= 0) return TEAMS[i];
      return null;
    }
    function teamOf(phase) { for (var i = 0; i < TEAMS.length; i++) if (TEAMS[i].phases.indexOf(phase) >= 0) return TEAMS[i]; return null; }
    function retarget() {
      if (!st.pings.length) { st.target = { lon: HOME.lon, lat: HOME.lat, z: 1 }; return; }
      var a = Infinity, b = -Infinity, c = Infinity, d = -Infinity;
      st.pings.forEach(function (p) { a = Math.min(a, p.lon); b = Math.max(b, p.lon); c = Math.min(c, p.lat); d = Math.max(d, p.lat); });
      var z = Math.min(360 / ((b - a) * 1.5 + 34), (st.mh / (st.w / 360)) / ((d - c) * 1.6 + 16));
      st.target = { lon: (a + b) / 2, lat: (c + d) / 2 - 2 / clamp(z, 1, 4.6), z: clamp(z, 1, 4.6) };
    }

    // ------------------------------------------------------------- Effekte: Datenpakete, Häkchen, Konfetti
    function packet(x0, y0, x1, y1, color, delay) { st.fx.push({ k: "packet", x0: x0, y0: y0, x1: x1, y1: y1, c: color, t: -(delay || 0), d: 0.7 }); }
    function teamDone(team) {
      if (!team || still) return;
      var aim = st.pings.length ? st.pings[st.pings.length - 1] : null;
      bots.forEach(function (b, n) {
        if (b.team !== team || b.mode !== "sit") return;
        b.cheer = 1.1;
        st.fx.push({ k: "tick", x: b.sx - 17 * b.s, y: b.sy - 44 * b.s, c: team.color, t: -(n % 5) * 0.05, d: 1.3 });
        packet(b.sx - 17 * b.s, b.sy - 34 * b.s, aim && aim.sx ? aim.sx : st.w / 2, aim && aim.sy ? clamp(aim.sy, 30, st.mh - 20) : st.mh / 2, team.color, (n % 7) * 0.06);
      });
    }
    function confetti(n) {
      var cols = [C.accent, "#a78bfa", C.high, C.low, C.ok, C.medium];
      for (var i = 0; i < n; i++) {
        var a = -Math.PI / 2 + (Math.random() - 0.5) * 2.2, v = 180 + Math.random() * 320;
        st.fx.push({ k: "conf", x: st.w / 2 + (Math.random() - 0.5) * 60, y: st.mh / 2, vx: Math.cos(a) * v, vy: Math.sin(a) * v - 120, r: Math.random() * 6.28, vr: (Math.random() - 0.5) * 14,
                     c: cols[i % cols.length], t: 0, d: 2.2 + Math.random() * 0.8, w: 4 + Math.random() * 4 });
      }
    }
    function drawFx(dt) {
      for (var i = st.fx.length - 1; i >= 0; i--) {
        var f = st.fx[i]; f.t += dt;
        if (f.t < 0) continue;
        var k = f.t / f.d;
        if (k >= 1) { st.fx.splice(i, 1); continue; }
        if (f.k === "packet") {
          var cx = (f.x0 + f.x1) / 2, cy = Math.min(f.y0, f.y1) - 50;
          for (var s = 0; s < 4; s++) {
            var q = clamp(k - s * 0.045, 0, 1), u = 1 - q;
            ctx.globalAlpha = (1 - s * 0.24) * (1 - k * 0.3); ctx.fillStyle = f.c;
            ctx.beginPath(); ctx.arc(u * u * f.x0 + 2 * u * q * cx + q * q * f.x1, u * u * f.y0 + 2 * u * q * cy + q * q * f.y1, 2.6 - s * 0.5, 0, 6.2832); ctx.fill();
          }
        } else if (f.k === "tick") {
          var sc = backOut(Math.min(1, k * 4)), y = f.y - k * 10;
          ctx.globalAlpha = k > 0.7 ? (1 - k) / 0.3 : 1; ctx.strokeStyle = f.c; ctx.lineWidth = 2.2; ctx.lineCap = "round"; ctx.lineJoin = "round";
          ctx.beginPath(); ctx.moveTo(f.x - 5 * sc, y); ctx.lineTo(f.x - 1.5 * sc, y + 4 * sc); ctx.lineTo(f.x + 6 * sc, y - 5 * sc); ctx.stroke(); ctx.lineCap = "butt"; ctx.lineJoin = "miter";
        } else if (f.k === "conf") {
          f.vy += 520 * dt; f.vx *= 1 - dt * 0.9; f.x += f.vx * dt; f.y += f.vy * dt; f.r += f.vr * dt;
          ctx.save(); ctx.translate(f.x, f.y); ctx.rotate(f.r); ctx.globalAlpha = k > 0.75 ? (1 - k) / 0.25 : 1; ctx.fillStyle = f.c;
          ctx.fillRect(-f.w / 2, -f.w * 0.3 * Math.abs(Math.cos(f.r * 2)), f.w, f.w * 0.6 * Math.abs(Math.cos(f.r * 2)) + 1); ctx.restore();
        }
        ctx.globalAlpha = 1;
      }
    }

    // ------------------------------------------------------------- Karte
    function drawMap(dt) {
      var close = st.cam.z >= 1.9, land = close ? fine : coarse;
      var k = st.w / 360 * st.cam.z, r = close ? clamp(0.5 + 0.3 * st.cam.z, 1.1, 1.9) : clamp(0.75 + 0.32 * st.cam.z, 1, 1.5);
      var sweep = still || st.active || st.pings.length || st.fin ? -999 : ((st.t / 7) % 1.25 - 0.12) * st.w;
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
      // Verbindungen wachsen vom ersten Treffer aus
      var first = st.pings[0];
      st.pings.forEach(function (p, idx) {
        var q = project(p.lon, p.lat); p.sx = q[0]; p.sy = q[1];
        if (idx && first) {
          var f = project(first.lon, first.lat), grow = still ? 1 : clamp((st.t - p.born) / 0.6, 0, 1), mx = (f[0] + q[0]) / 2, my = Math.min(f[1], q[1]) - 22;
          if (grow <= 0) return;
          ctx.strokeStyle = "rgba(62,230,210,.22)"; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(f[0], f[1]);
          for (var s = 1; s <= 12; s++) { var a = s / 12 * grow, u = 1 - a; ctx.lineTo(u * u * f[0] + 2 * u * a * mx + a * a * q[0], u * u * f[1] + 2 * u * a * my + a * a * q[1]); }
          ctx.stroke();
        }
      });
      // Treffer: fallen herein, schlagen eine Welle und pulsieren dann
      st.pings.slice().sort(function (a, b) { return SEV.indexOf(a.sev) - SEV.indexOf(b.sev); }).forEach(function (p) {
        var col = C[p.sev] || C.accent, age = st.t - p.born;
        if (age < 0 && !still) return;
        var land2 = still ? 1 : clamp(age / 0.28, 0, 1), pulse = still ? 0.5 : (age * 0.6 + p.seed) % 1, py = p.sy - (1 - land2) * (1 - land2) * 46;
        if (!still && age < 0.9 && age > 0.2) { ctx.strokeStyle = col; ctx.globalAlpha = 1 - (age - 0.2) / 0.7; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(p.sx, p.sy, 4 + (age - 0.2) * 46, 0, 6.2832); ctx.stroke(); }
        if (p.flash > 0) { ctx.fillStyle = col; ctx.globalAlpha = p.flash * 0.5; ctx.beginPath(); ctx.arc(p.sx, p.sy, 6 + (1 - p.flash) * 18, 0, 6.2832); ctx.fill(); p.flash = Math.max(0, p.flash - dt * 1.6); }
        ctx.strokeStyle = col; ctx.globalAlpha = 0.7 * (1 - pulse) * land2; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(p.sx, p.sy, 4 + pulse * 13, 0, 6.2832); ctx.stroke();
        ctx.globalAlpha = 1; ctx.fillStyle = col; ctx.beginPath(); ctx.arc(p.sx, py, 3.2, 0, 6.2832); ctx.fill();
      });
      var labels = 0, placed = [];
      ctx.font = "500 10px " + FONT; ctx.textBaseline = "middle";
      st.pings.slice().sort(function (a, b) { return SEV.indexOf(b.sev) - SEV.indexOf(a.sev) || b.born - a.born; }).forEach(function (p) {
        if (labels >= 6 || st.cam.z < 1.3 || !p.label || st.t < p.born || p.sx < 0 || p.sx > st.w || p.sy < 26 || p.sy > st.mh - 26) return;
        var text = p.label + (p.port ? " :" + p.port : ""), tw = ctx.measureText(text).width, lx = clamp(p.sx + 9, 4, st.w - tw - 10), ly = clamp(p.sy - 11, 36, st.mh - 34);
        if (placed.some(function (q) { return Math.abs(q[1] - ly) < 15 && lx < q[0] + q[2] + 6 && q[0] < lx + tw + 6; })) return;
        placed.push([lx, ly, tw]);
        ctx.fillStyle = "rgba(7,13,24,.86)"; ctx.fillRect(lx - 3, ly - 7, tw + 6, 14);
        ctx.fillStyle = C[p.sev] || C.ink; ctx.fillText(text, lx, ly); labels++;
      });
      ctx.restore();
      drawHud(dt);
    }
    function drawHud(dt) {
      ctx.fillStyle = "rgba(7,13,24,.78)"; ctx.fillRect(0, 0, st.w, 26);
      ctx.font = "500 11px " + FONT; ctx.textBaseline = "top"; ctx.textAlign = "left";
      var left = st.fin ? "Fertig." : st.paused ? "Pausiert. Einen Analysten hochheben, um weiterzumachen." : st.active ? "› " + (PHASES[st.phase] || "Prüfung läuft") + (st.turbo ? " (Turbo)" : "") :
        st.w < 420 ? "Tipp: Analysten antippen" : "Bereit. Tipp: Heb einen der Analysten hoch oder wirf ihn.";
      ctx.fillStyle = st.paused ? C.medium : C.accent; ctx.fillText(left, 10, 9);
      if ((st.active || st.pings.length) && st.w >= 520) {
        var cc = {}; st.pings.forEach(function (p) { cc[p.cc] = 1; });
        var n = Object.keys(cc).length, right = st.hosts + " Hosts · " + st.pings.length + " Adressen" + (n ? " · " + n + (n === 1 ? " Land" : " Länder") : "");
        st.hostPop = Math.max(0, st.hostPop - dt * 3);
        ctx.fillStyle = st.hostPop > 0 ? C.accent : C.muted; ctx.textAlign = "right"; ctx.fillText(right, st.w - 10, 9); ctx.textAlign = "left";
      }
      // Schritt-Anzeige am unteren Kartenrand: offen, läuft, erledigt
      if (!st.active && !st.fin && !Object.keys(st.steps).length) return;
      var wide = st.w >= 600, y = st.mh - 14, slot = (st.w - 20) / STEPS.length;
      ctx.fillStyle = "rgba(7,13,24,.78)"; ctx.fillRect(0, st.mh - 27, st.w, 27);
      ctx.font = "500 10px " + FONT; ctx.textBaseline = "middle";
      STEPS.forEach(function (sp, i) {
        var s = st.steps[sp[0]], x = 10 + slot * i + (wide ? 8 : slot / 2), col = s && s.state === "done" ? C.ok : s && s.state === "run" ? C.accent : "#3a4c72";
        if (s && s.state === "skip") col = "#2a3a5c";
        ctx.strokeStyle = col; ctx.fillStyle = col; ctx.lineWidth = 1.5;
        if (s && s.state === "done") {
          var pop = still ? 1 : backOut((st.t - s.at) / 0.35);
          ctx.beginPath(); ctx.arc(x, y, Math.max(0.1, 6 * pop), 0, 6.2832); ctx.fill();
          ctx.strokeStyle = C.bg; ctx.lineWidth = 1.8; ctx.beginPath(); ctx.moveTo(x - 3, y); ctx.lineTo(x - 1, y + 2.4); ctx.lineTo(x + 3.2, y - 2.6); ctx.stroke();
        } else if (s && s.state === "run") {
          ctx.beginPath(); ctx.arc(x, y, 5.5, 0, 6.2832); ctx.globalAlpha = 0.3; ctx.stroke(); ctx.globalAlpha = 1;
          var a0 = still ? 0 : st.t * 5; ctx.beginPath(); ctx.arc(x, y, 5.5, a0, a0 + 2.2); ctx.stroke();
        } else { ctx.beginPath(); ctx.arc(x, y, 3, 0, 6.2832); ctx.fill(); }
        if (wide) { ctx.fillStyle = s && s.state === "done" ? C.ink : s && s.state === "run" ? C.accent : "#5b6b8c"; ctx.fillText(sp[1], x + 11, y + 0.5); }
      });
    }

    // ------------------------------------------------------------- Figuren
    // Kopf mit Visier, Kopfhörer und Fühler. eyes: open, shut, big, happy, dizzy
    function head(x, y, col, eyes, lookX, lookY, alive) {
      ctx.fillStyle = col; ctx.fillRect(x - 15, y - 4, 3, 8); ctx.fillRect(x + 12, y - 4, 3, 8);
      rr(ctx, x - 13, y - 9, 26, 18, 6); ctx.fillStyle = C.head; ctx.fill(); ctx.stroke();
      rr(ctx, x - 10, y - 5, 20, 10, 4); ctx.fillStyle = C.visor; ctx.fill();
      ctx.fillStyle = col; ctx.strokeStyle = col;
      if (eyes === "shut") { ctx.fillRect(x - 7, y, 4, 1.2); ctx.fillRect(x + 3, y, 4, 1.2); }
      else if (eyes === "happy") { ctx.lineWidth = 1.5; ctx.beginPath(); ctx.arc(x - 5, y + 1, 2.4, Math.PI, 0); ctx.stroke(); ctx.beginPath(); ctx.arc(x + 5, y + 1, 2.4, Math.PI, 0); ctx.stroke(); }
      else if (eyes === "dizzy") {
        ctx.lineWidth = 1.3;
        [-5, 5].forEach(function (ex) { ctx.beginPath(); ctx.moveTo(x + ex - 2, y - 2); ctx.lineTo(x + ex + 2, y + 2); ctx.moveTo(x + ex + 2, y - 2); ctx.lineTo(x + ex - 2, y + 2); ctx.stroke(); });
      } else if (eyes === "big") {
        ctx.beginPath(); ctx.arc(x - 5, y - 0.5, 2.8, 0, 6.2832); ctx.arc(x + 5, y - 0.5, 2.8, 0, 6.2832); ctx.fill();
        ctx.fillStyle = "#fff"; ctx.fillRect(x - 6, y - 2, 1.4, 1.4); ctx.fillRect(x + 4, y - 2, 1.4, 1.4); ctx.fillStyle = col;
        ctx.beginPath(); ctx.arc(x, y + 3.2, 1.2, 0, 6.2832); ctx.fill();
      } else { ctx.fillRect(x - 7 + lookX, y - 2 + lookY, 3.4, 3.4); ctx.fillRect(x + 3.6 + lookX, y - 2 + lookY, 3.4, 3.4); }
      ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(x, y - 9); ctx.lineTo(x, y - 15); ctx.stroke();
      if (alive) { var ga = ctx.globalAlpha; ctx.globalAlpha = ga * 0.35; ctx.beginPath(); ctx.arc(x, y - 17, 5 + Math.sin(st.t * 10) * 1.2, 0, 6.2832); ctx.fill(); ctx.globalAlpha = ga; }
      ctx.beginPath(); ctx.arc(x, y - 17, 2.3, 0, 6.2832); ctx.fill();
    }
    // Was ein sitzender Analyst nebenbei tut: Kaffee, strecken, umschauen, nicken
    function behave(b, dt, busy) {
      if (still || st.paused || b.cheer > 0) return;
      if (b.act) { b.actT += dt; if (b.actT > (b.act === "sip" ? 1.6 : b.act === "stretch" ? 1.2 : 1.4)) { b.act = null; b.next = (busy ? 9 : 4) + Math.random() * 10; } return; }
      b.next -= dt;
      if (b.next <= 0) { var r = Math.random(); b.act = r < 0.4 && b.mug ? "sip" : r < 0.6 ? "stretch" : r < 0.85 ? "look" : "nod"; b.actT = 0; b.dir = Math.random() < 0.5 ? -1 : 1; }
    }
    // Arbeitsplatz mit Stuhl, Tisch, Bildschirm und (falls er nicht gerade unterwegs ist) dem Analysten
    function drawStation(b, dt) {
      var d = b.team, act = activeTeam() === d && !st.paused, speed = (st.turbo ? 2.3 : 1) * (act ? 2.2 : 1), away = b.mode !== "sit", dim = ROWS[b.row].a;
      var hovered = st.hover === b, fin = st.fin, look = -1.6, lookY = 1, eyes = "open";
      if (b.bounce > 0) b.bounce = Math.max(0, b.bounce - dt * 3.2);
      if (b.cheer > 0) b.cheer = Math.max(0, b.cheer - dt);
      behave(b, dt, act);
      ctx.save(); ctx.translate(b.sx, b.sy); ctx.scale(b.s, b.s); ctx.globalAlpha = dim;
      // Bildschirmlicht, wenn das Team gerade arbeitet
      if (act && !still) { ctx.fillStyle = d.color; ctx.globalAlpha = dim * (0.07 + 0.03 * Math.sin(st.t * 9 + b.seed * 20)); ctx.beginPath(); ctx.ellipse(-4, -22, 30, 22, 0, 0, 6.2832); ctx.fill(); ctx.globalAlpha = dim; }
      rr(ctx, -7, -41, 24, 27, 6); ctx.fillStyle = "#0e172b"; ctx.fill(); ctx.strokeStyle = "#243556"; ctx.lineWidth = 1; ctx.stroke();
      if (!away) {
        var x0 = 5, y0 = -38 - Math.sin(b.bounce * 3.1416) * 6, tilt = 0, up = 0;
        var wave = fin && fin.good ? Math.max(0, Math.sin(fin.t * 5.5 - b.sx * 0.02 - b.row * 0.8)) : 0;
        if (b.cheer > 0) { up = Math.min(1, b.cheer * 3); eyes = "happy"; y0 -= Math.abs(Math.sin(b.cheer * 12)) * 3; }
        else if (wave > 0) { up = wave; eyes = "happy"; y0 -= wave * 5; }
        else if (fin && !fin.good && fin.t > 0.6) { eyes = "big"; up = 0.55; }
        else if (st.paused) { eyes = "shut"; tilt = 0.16; y0 += 2; }
        else if (st.lift && st.lift !== b && st.lift.mode !== "sit") { look = st.lift.pos.x > b.sx ? 1.6 : -1.6; lookY = st.lift.pos.y < b.sy - 40 ? -1.2 : 0.6; }
        else if (b.act === "look") { look = b.dir * 1.8; lookY = -0.4; }
        else if (b.act === "nod") { y0 += Math.abs(Math.sin(b.actT * 9)) * 1.6; }
        else if (b.act === "stretch") { up = Math.sin(clamp(b.actT / 1.2, 0, 1) * 3.1416) * 0.9; eyes = "shut"; }
        if (eyes === "open" && !still && (st.t * 0.9 + b.seed * 7) % 4 < 0.12) eyes = "shut";
        var type = still || st.paused ? 0 : st.t * 9 * speed + b.seed * 20, b1 = Math.sin(type) > 0 ? -1.6 : 0, b2 = Math.sin(type + 2) > 0 ? -1.6 : 0;
        ctx.strokeStyle = d.color; ctx.lineWidth = hovered ? 2.1 : 1.5;
        rr(ctx, x0 - 9, y0 + 10, 18, 15, 5); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
        ctx.fillStyle = d.color; ctx.globalAlpha = dim * (act && !still ? 0.5 + 0.5 * Math.sin(st.t * 12 + b.seed * 9) : 0.9); ctx.fillRect(x0 - 2, y0 + 15, 4, 4); ctx.globalAlpha = dim;
        // Arme: tippen, jubeln, strecken oder Kaffee trinken
        ctx.lineCap = "round"; ctx.beginPath();
        if (up > 0) {
          var sw = st.fin || b.cheer > 0 ? Math.sin(st.t * 16 + b.seed * 6) * 2 : 0;
          ctx.moveTo(x0 - 9, y0 + 13); ctx.lineTo(x0 - 15 - sw, y0 + 13 - 19 * up); ctx.moveTo(x0 + 9, y0 + 13); ctx.lineTo(x0 + 15 + sw, y0 + 13 - 19 * up);
        } else if (b.act === "sip") {
          var lift = Math.sin(clamp(b.actT / 1.6, 0, 1) * 3.1416);
          ctx.moveTo(x0 - 9, y0 + 13); ctx.lineTo(x0 - 5, -19); ctx.moveTo(x0 + 9, y0 + 13); ctx.lineTo(x0 + 12 - lift * 3, -19 - lift * 15);
        } else { ctx.moveTo(x0 - 9, y0 + 13); ctx.lineTo(x0 - 5, -19 + b1); ctx.moveTo(x0 + 9, y0 + 13); ctx.lineTo(x0 + 6, -19 + b2); }
        ctx.stroke(); ctx.lineCap = "butt";
        if (b.act === "sip") { var l2 = Math.sin(clamp(b.actT / 1.6, 0, 1) * 3.1416); ctx.fillStyle = "#c9d6ee"; ctx.fillRect(x0 + 9 - l2 * 3, -24 - l2 * 15, 6, 6); }
        ctx.save(); ctx.translate(x0, y0); ctx.rotate(tilt);
        head(0, 0, d.color, eyes, look, lookY, act && !still);
        ctx.restore();
        if (st.paused && !still) {
          ctx.font = "600 10px " + FONT; ctx.textBaseline = "alphabetic"; ctx.fillStyle = d.color;
          var zt = (st.t * 0.6 + b.seed * 3) % 1; ctx.globalAlpha = dim * (1 - zt); ctx.fillText("z", x0 + 14 + zt * 6, y0 - 12 - zt * 14); ctx.globalAlpha = dim;
        }
      }
      // Tisch, Bildschirm und Kleinkram stehen vor der Figur
      ctx.fillStyle = "#0b1324"; ctx.fillRect(-27, -15, 54, 15);
      ctx.fillStyle = "#2a3d63"; ctx.fillRect(-29, -18, 58, 3);
      ctx.fillStyle = "#31466f"; ctx.fillRect(-2, -20, 14, 2); ctx.fillRect(-18, -22, 3, 4);
      if (b.mug && b.act !== "sip") {
        ctx.fillStyle = "#c9d6ee"; ctx.fillRect(17, -24, 6, 6);
        if (!still && !st.paused) { ctx.strokeStyle = "rgba(201,214,238,.45)"; ctx.lineWidth = 1; var sm = (st.t * 0.7 + b.seed) % 1; ctx.globalAlpha = dim * (1 - sm); ctx.beginPath(); ctx.moveTo(20, -26 - sm * 8); ctx.quadraticCurveTo(22 + Math.sin(sm * 6) * 2, -29 - sm * 8, 20, -32 - sm * 8); ctx.stroke(); ctx.globalAlpha = dim; }
      }
      if (b.plant) { ctx.fillStyle = "#31466f"; ctx.fillRect(-29, -23, 5, 5); ctx.strokeStyle = C.ok; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(-26.5, -23); ctx.lineTo(-29, -29); ctx.moveTo(-26.5, -23); ctx.lineTo(-26, -31); ctx.moveTo(-26.5, -23); ctx.lineTo(-23.5, -28); ctx.stroke(); }
      rr(ctx, -27, -37, 20, 15, 2.5); ctx.fillStyle = C.visor; ctx.fill(); ctx.strokeStyle = act ? d.color : "#31466f"; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = d.color;
      if (away) { ctx.font = "700 10px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText("?", -17, -29); ctx.textAlign = "left"; }
      else if (fin && fin.t > 0.5 && fin.grade) { ctx.font = "700 11px " + DISPLAY; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = GRADE[fin.grade] || C.ink; ctx.fillText(fin.grade, -17, -29); ctx.textAlign = "left"; }
      else if (!st.paused) {
        for (var l = 0; l < 3; l++) {
          var v = still ? 0.6 : (Math.sin(st.t * (2 + l) * speed * 0.7 + b.seed * 30 + l * 2) + 1) / 2;
          ctx.globalAlpha = (act ? 0.95 : 0.4) * dim;
          if (b.screen === 1) ctx.fillRect(-24 + l * 5, -25 - v * 8, 3.2, 1 + v * 8);          // Balken
          else ctx.fillRect(-24, -34 + l * 3.8, 4 + v * 10, 1.7);                             // Zeilen
        }
      }
      ctx.restore();
      var h = seatHead(b);
      b.box = away ? null : [h.x - 16 * b.s, h.y - 20 * b.s, 32 * b.s, 46 * b.s];
    }
    // Figur ausserhalb des Stuhls: festgehalten, schwebend, im Flug, benommen, auf dem Rückweg
    function moveFree(b, dt) {
      var sh = seatHead(b), fl = floorY(), k;
      if (b.mode === "held") { b.ang += (clamp(-b.pvx * 0.0022, -1.1, 1.1) - b.ang) * Math.min(1, dt * 9); b.pvx *= 1 - Math.min(1, dt * 6); }
      else if (b.mode === "hover") { var e = still ? 1 : Math.min(1, dt * 9); b.pos.x += (b.tgt.x - b.pos.x) * e; b.pos.y += (b.tgt.y - b.pos.y) * e; b.ang *= 1 - Math.min(1, dt * 5); }
      else if (b.mode === "fly") {
        b.vel.y += 1700 * dt; b.pos.x += b.vel.x * dt; b.pos.y += b.vel.y * dt; b.ang += b.spin * dt;
        if (b.pos.x < 18) { b.pos.x = 18; b.vel.x = Math.abs(b.vel.x) * 0.55; b.spin = -b.spin * 0.6; }
        if (b.pos.x > st.w - 18) { b.pos.x = st.w - 18; b.vel.x = -Math.abs(b.vel.x) * 0.55; b.spin = -b.spin * 0.6; }
        if (b.pos.y < 34) { b.pos.y = 34; b.vel.y = Math.abs(b.vel.y) * 0.4; }
        if (b.pos.y > fl) {
          b.pos.y = fl;
          if (Math.abs(b.vel.y) < 150) { b.mode = "dazed"; b.timer = 1; b.ang = 0; b.say = "Uff."; b.sayT = 1; }
          else { b.vel.y = -Math.abs(b.vel.y) * 0.42; b.vel.x *= 0.72; b.spin *= 0.5; }
        }
      } else if (b.mode === "dazed") { b.timer -= dt; if (b.timer <= 0 || still) b.mode = "walk"; }
      else if (b.mode === "walk") {
        var dx = sh.x - b.pos.x, sp = (st.turbo ? 320 : 190) * dt;
        b.dir = dx > 0 ? 1 : -1; b.step = (b.step || 0) + dt * 16;
        if (Math.abs(dx) <= sp || still) { b.mode = "drop"; b.dropT = 0; b.from = { x: sh.x, y: b.pos.y }; b.arc = 34; }
        else b.pos.x += b.dir * sp;
      } else if (b.mode === "drop") {
        b.dropT += still ? 1 : dt / 0.38; k = Math.min(1, b.dropT);
        b.pos.x = b.from.x + (sh.x - b.from.x) * k; b.pos.y = b.from.y + (sh.y - b.from.y) * k * k - Math.sin(k * 3.1416) * (b.arc || 0);
        b.ang *= 1 - Math.min(1, dt * 10);
        if (b.dropT >= 1) { b.mode = "sit"; b.bounce = 1; b.ang = 0; b.arc = 0; }
      }
      if (b.sayT > 0) b.sayT -= dt;
    }
    function drawFree(b, dt) {
      moveFree(b, dt);
      if (b.mode === "sit") return;
      var d = b.team, held = b.mode === "held", fly = b.mode === "fly", dazed = b.mode === "dazed", walk = b.mode === "walk";
      var wig = still ? 0 : held ? 0.75 + Math.min(0.6, Math.abs(b.pvx) / 900) : fly ? 1 : dazed || walk ? 0 : b.mode === "drop" ? 0.3 : 0.5;
      var t = st.t * (held || fly ? 18 : 11) + b.seed * 9;
      ctx.save(); ctx.translate(b.pos.x, b.pos.y); ctx.scale(1.2, 1.2); ctx.rotate(b.ang + (held || b.mode === "hover" ? Math.sin(t * 0.5) * 0.12 * wig : 0));
      ctx.strokeStyle = d.color; ctx.lineCap = "round"; ctx.lineWidth = 4;
      ctx.beginPath();
      if (dazed) { ctx.moveTo(-4, 24); ctx.lineTo(-12, 28); ctx.moveTo(4, 24); ctx.lineTo(12, 28); }
      else if (walk) { var s1 = Math.sin(b.step), s2 = Math.sin(b.step + 3.1416); ctx.moveTo(-4, 24); ctx.lineTo(-4 + s1 * 6, 32 - Math.max(0, s1) * 3); ctx.moveTo(4, 24); ctx.lineTo(4 + s2 * 6, 32 - Math.max(0, s2) * 3); }
      else { ctx.moveTo(-4, 24); ctx.lineTo(-4 + Math.sin(t) * 7 * wig, 33 - Math.abs(Math.cos(t)) * 4 * wig); ctx.moveTo(4, 24); ctx.lineTo(4 + Math.sin(t + 3.1) * 7 * wig, 33 - Math.abs(Math.cos(t + 3.1)) * 4 * wig); }
      ctx.stroke(); ctx.lineWidth = 1.5;
      rr(ctx, -9, 10, 18, 15, 5); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
      ctx.fillStyle = d.color; ctx.fillRect(-2, 15, 4, 4);
      ctx.beginPath();
      if (walk) { var a1 = Math.sin(b.step + 3.1416) * 5; ctx.moveTo(-9, 14); ctx.lineTo(-13 + a1, 22); ctx.moveTo(9, 14); ctx.lineTo(13 - a1, 22); }
      else if (dazed) { ctx.moveTo(-9, 14); ctx.lineTo(-15, 23); ctx.moveTo(9, 14); ctx.lineTo(15, 23); }
      else { ctx.moveTo(-9, 14); ctx.lineTo(-17, 13 - 8 * wig + Math.sin(t * 1.3) * 7 * wig); ctx.moveTo(9, 14); ctx.lineTo(17, 13 - 8 * wig + Math.sin(t * 1.3 + 2.4) * 7 * wig); }
      ctx.stroke(); ctx.lineCap = "butt";
      head(0, 0, d.color, dazed ? "dizzy" : walk ? "open" : "big", walk ? b.dir * 1.6 : 0, 0, !still && !dazed);
      ctx.restore();
      if (dazed && !still) {             // Sternchen kreisen um den Kopf
        ctx.fillStyle = C.medium;
        for (var s = 0; s < 3; s++) { var a = st.t * 5 + s * 2.094; ctx.fillRect(b.pos.x + Math.cos(a) * 17 - 1.5, b.pos.y - 26 + Math.sin(a) * 5 - 1.5, 3, 3); }
      }
      if (b.sayT > 0 && b.say) {
        ctx.font = "600 11px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "alphabetic";
        var tw = ctx.measureText(b.say).width, bx = clamp(b.pos.x, tw / 2 + 8, st.w - tw / 2 - 8), by = Math.max(40, b.pos.y - 34);
        ctx.fillStyle = "rgba(7,13,24,.9)"; ctx.fillRect(bx - tw / 2 - 5, by - 12, tw + 10, 16);
        ctx.fillStyle = d.color; ctx.globalAlpha = clamp(b.sayT * 3, 0, 1); ctx.fillText(b.say, bx, by); ctx.globalAlpha = 1; ctx.textAlign = "left";
      }
      b.box = [b.pos.x - 22, b.pos.y - 24, 44, 66];
    }

    // ------------------------------------------------------------- Finale: Note enthüllen
    function drawFinale(dt) {
      var f = st.fin; f.t += dt;
      var k = clamp(f.t / 0.4, 0, 1), cx = st.w / 2, cy = st.mh / 2 + 4, col = GRADE[f.grade] || C.muted, R = Math.min(64, st.mh * 0.3);
      ctx.save(); ctx.beginPath(); ctx.rect(0, 0, st.w, st.mh); ctx.clip();
      ctx.fillStyle = "rgba(6,10,18," + (0.78 * k) + ")"; ctx.fillRect(0, 26, st.w, st.mh - 26);
      for (var w = 0; w < 3; w++) {                                    // Stosswellen
        var wt = (f.t - 0.25 - w * 0.22) / 1.1;
        if (wt > 0 && wt < 1) { ctx.strokeStyle = col; ctx.globalAlpha = (1 - wt) * 0.6; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(cx, cy, R + wt * st.w * 0.5, 0, 6.2832); ctx.stroke(); }
      }
      ctx.globalAlpha = 1;
      var sweep = clamp((f.t - 0.15) / 0.9, 0, 1), eased = 1 - Math.pow(1 - sweep, 3), frac = f.grade ? (f.score || 0) / 100 : 0;
      ctx.lineWidth = 9; ctx.strokeStyle = "#1c2943"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, 6.2832); ctx.stroke();
      if (frac * eased > 0.002) { ctx.strokeStyle = col; ctx.shadowColor = col; ctx.shadowBlur = 16; ctx.beginPath(); ctx.arc(cx, cy, R, -Math.PI / 2, -Math.PI / 2 + 6.2832 * frac * eased); ctx.stroke(); ctx.shadowBlur = 0; }
      ctx.strokeStyle = "#31466f"; ctx.lineWidth = 3; ctx.setLineDash([1, 6.3]); ctx.beginPath(); ctx.arc(cx, cy, R + 9, 0, 6.2832); ctx.stroke(); ctx.setLineDash([]);
      if (f.t > 0.35) {
        var pop = Math.max(0.01, backOut((f.t - 0.35) / 0.45));
        ctx.save(); ctx.translate(cx, cy - 4); ctx.scale(pop, pop);
        ctx.font = "700 " + Math.round(R * 0.95) + "px " + DISPLAY; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = col;
        ctx.shadowColor = col; ctx.shadowBlur = 22; ctx.fillText(f.grade || "?", 0, 0); ctx.shadowBlur = 0; ctx.restore();
        ctx.font = "500 12px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = C.muted;
        ctx.fillText(f.grade ? Math.round((f.score || 0) * eased) + " / 100" : "keine Note", cx, cy + R * 0.52);
      }
      var tk = clamp((f.t - 0.8) / 0.4, 0, 1);
      if (tk > 0 && st.mh >= 210) {
        ctx.globalAlpha = tk; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.font = "700 17px " + DISPLAY; ctx.fillStyle = C.ink; ctx.fillText(f.domain || "", cx, cy - R - 28 + (1 - tk) * 8);
        ctx.font = "500 11px " + FONT; ctx.fillStyle = f.good ? C.muted : col; ctx.fillText(f.text || "", cx, cy + R + 24 - (1 - tk) * 8);
        ctx.globalAlpha = 1;
      }
      ctx.restore(); ctx.textAlign = "left";
      if (f.good && !f.burst && f.t > 0.55) { f.burst = true; confetti(f.grade === "A" ? 110 : 60); }
      if (!f.good && f.t > 0.5) { ctx.fillStyle = col; ctx.globalAlpha = 0.05 + 0.04 * Math.sin(f.t * 9); ctx.fillRect(0, 0, st.w, st.mh + st.fh); ctx.globalAlpha = 1; }
    }

    function draw(dt) {
      dt = dt || 0;
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      ctx.clearRect(0, 0, st.w, st.mh + st.fh);
      var ease = still ? 1 : Math.min(1, dt * 2.4);
      st.cam.lon += (st.target.lon - st.cam.lon) * ease; st.cam.lat += (st.target.lat - st.cam.lat) * ease; st.cam.z += (st.target.z - st.cam.z) * ease;
      drawMap(dt);
      if (st.fin) drawFinale(dt);
      ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(0, st.mh + 0.5); ctx.lineTo(st.w, st.mh + 0.5); ctx.stroke();
      ROWS.forEach(function (row, r) {
        ctx.fillStyle = "rgba(28,41,67,.35)"; ctx.fillRect(0, st.mh + row.y, st.w, 1);
        bots.forEach(function (b) { if (b.row === r) drawStation(b, dt); });
      });
      bots.forEach(function (b) { if (b.mode !== "sit") drawFree(b, dt); });
      drawFx(dt);
      if (st.open) placeBubble();
    }
    var last = 0;
    function frame(ts) {
      var dt = Math.min(0.05, (ts - last) / 1000 || 0); last = ts;
      if (canvas.offsetParent !== null && !root.document.hidden) { st.t += dt; draw(dt); }
      root.requestAnimationFrame(frame);
    }

    // ------------------------------------------------------------- Sprechblase und Befehle
    var el = { name: bubble.querySelector("[data-bot=name]"), text: bubble.querySelector("[data-bot=text]"), fast: bubble.querySelector("[data-bot=fast]"),
               pause: bubble.querySelector("[data-bot=pause]"), what: bubble.querySelector("[data-bot=what]"), down: bubble.querySelector("[data-bot=down]") };
    function placeBubble() {
      var b = st.open;
      if (!b) return;
      var bw = bubble.offsetWidth || 280, bh = bubble.offsetHeight || 130, total = st.mh + st.fh, left, top;
      if (st.w < 520) { left = (st.w - bw) / 2; top = b.pos.y > total / 2 ? 30 : total - bh - 6; }
      else { left = b.pos.x < st.w / 2 ? b.pos.x + 34 : b.pos.x - bw - 34; top = b.pos.y - bh / 2; }
      bubble.style.left = clamp(left, 4, Math.max(4, st.w - bw - 4)) + "px";
      bubble.style.top = clamp(top, 4, Math.max(4, total - bh - 4)) + "px";
    }
    function say(b, text) {
      st.open = b;
      el.name.textContent = b.name + " · " + b.team.job; el.text.textContent = text;
      el.fast.textContent = st.turbo ? "Wieder normal" : "Mach schneller";
      el.pause.textContent = st.paused ? "Weiter gehts" : "Mach Pause";
      bubble.classList.remove("hidden"); placeBubble();
      if (still) draw();
    }
    function hideBubble() { st.open = null; bubble.classList.add("hidden"); }
    // Hochheben, festhalten, loslassen oder werfen, absetzen
    function pick(b, px, py) {
      if (st.lift && st.lift !== b) drop(st.lift);
      if (b.mode === "sit") { var h = seatHead(b); b.pos = { x: h.x, y: h.y }; }
      b.mode = "held"; b.grab = { x: b.pos.x - px, y: b.pos.y - py }; b.moved = false; b.start = { x: px, y: py }; b.pvx = 0; b.sayT = 0;
      st.samples = [{ t: root.performance.now(), x: px, y: py }];
      st.held = b; st.lift = b; hideBubble();
    }
    function release() {
      var b = st.held;
      if (!b) return;
      st.held = null;
      // Die Bewegung der letzten Zehntelsekunde entscheidet: loslassen oder werfen
      var now = root.performance.now(), old = null, lastS = st.samples[st.samples.length - 1], vx = 0, vy = 0;
      for (var i = st.samples.length - 1; i >= 0; i--) { if (now - st.samples[i].t <= 120) old = st.samples[i]; }
      if (old && lastS && lastS !== old && lastS.t > old.t && now - lastS.t < 90) { var dts = (lastS.t - old.t) / 1000; vx = (lastS.x - old.x) / dts; vy = (lastS.y - old.y) / dts; }
      var speed = Math.sqrt(vx * vx + vy * vy);
      if (speed > 420 && !still) {
        var cap = Math.min(1, 1500 / speed);
        b.mode = "fly"; b.vel = { x: vx * cap, y: vy * cap }; b.spin = clamp(vx * 0.012, -14, 14); st.lift = null;
        b.say = SHOUTS[(b.i + Math.floor(st.t * 3)) % SHOUTS.length]; b.sayT = 1.1;
        changed(state()); return;
      }
      b.mode = "hover";
      var h = seatHead(b);
      b.tgt = b.moved ? { x: b.pos.x, y: b.pos.y } : { x: h.x, y: Math.max(40, h.y - 64) };     // nur angetippt: von selbst hochschweben
      say(b, YELPS[(b.i + Math.floor(st.t)) % YELPS.length] + (st.paused ? " (Wir machen übrigens gerade Pause.)" : ""));
      changed(state());
    }
    function drop(b) {
      if (!b || b.mode === "sit") return;
      b.mode = "drop"; b.dropT = 0; b.from = { x: b.pos.x, y: b.pos.y }; b.arc = 0;
      if (st.lift === b) st.lift = null;
      if (st.held === b) st.held = null;
      if (st.open === b) hideBubble();
      if (still) { draw(); draw(); }
      changed(state());
    }
    function close() { if (st.lift) drop(st.lift); hideBubble(); if (still) draw(); }
    function setPaused(v) {
      st.paused = v;
      if (!v) { var w = waiters; waiters = []; w.forEach(function (f) { f(); }); }
      changed(state());
    }
    function explain(b) { return st.active && activeTeam() === b.team ? b.team.work : st.active ? "Mein Team ist gleich dran. " + b.team.idle : b.team.idle; }
    el.fast.addEventListener("click", function () {
      st.turbo = !st.turbo;
      if (st.paused && st.turbo) setPaused(false);
      if (st.open) say(st.open, !st.turbo ? "Gut, wieder im normalen Tempo." : st.active ? "Los gehts! Ab dem nächsten Schritt fragen wir doppelt so viele Namen gleichzeitig ab. Die fremden Server antworten deshalb aber nicht schneller." :
        "Alle tippen schon wie wild! Gib oben eine Domain ein, dann legen wir richtig los.");
      changed(state());
    });
    el.pause.addEventListener("click", function () {
      setPaused(!st.paused);
      if (st.open) say(st.open, st.paused ? (st.active ? "Okay, Kaffeepause für alle. Die Prüfung hält nach der laufenden Abfrage an. Sag Bescheid, wenn es weitergehen soll." : "Gerade läuft keine Prüfung. Wir machen trotzdem alle kurz die Augen zu.") : "Aufwachen, Leute! Weiter gehts.");
    });
    el.what.addEventListener("click", function () { if (st.open) say(st.open, explain(st.open)); });
    el.down.addEventListener("click", function () { if (st.lift) drop(st.lift); else hideBubble(); });

    function point(evt) { var r = canvas.getBoundingClientRect(); return { x: evt.clientX - r.left, y: evt.clientY - r.top }; }
    function botAt(pt) {
      function hit(b) { var bx = b.box; return bx && pt.x >= bx[0] && pt.x <= bx[0] + bx[2] && pt.y >= bx[1] && pt.y <= bx[1] + bx[3]; }
      var i;
      for (i = 0; i < bots.length; i++) if (bots[i].mode !== "sit" && hit(bots[i])) return bots[i];
      for (var r = ROWS.length - 1; r >= 0; r--) for (i = bots.length - 1; i >= 0; i--) if (bots[i].row === r && bots[i].mode === "sit" && hit(bots[i])) return bots[i];
      return null;
    }
    canvas.addEventListener("pointerdown", function (e) {
      if (st.fin && st.fin.skip) { st.fin.skip(); return; }
      var pt = point(e), b = botAt(pt);
      if (!b) { st.missed = true; return; }
      st.missed = false; e.preventDefault();
      pick(b, pt.x, pt.y);
      try { canvas.setPointerCapture(e.pointerId); } catch (err) { /* ohne Capture geht es auch */ }
      canvas.style.cursor = "grabbing";
      if (still) draw();
    });
    canvas.addEventListener("pointermove", function (e) {
      var pt = point(e), b = st.held;
      if (b) {
        var now = root.performance.now(), prev = st.samples[st.samples.length - 1];
        if (prev && now > prev.t) b.pvx = b.pvx * 0.6 + ((pt.x - prev.x) / ((now - prev.t) / 1000)) * 0.4;
        st.samples.push({ t: now, x: pt.x, y: pt.y }); if (st.samples.length > 12) st.samples.shift();
        if (Math.abs(pt.x - b.start.x) + Math.abs(pt.y - b.start.y) > 5) b.moved = true;
        b.pos.x = clamp(pt.x + b.grab.x, 18, st.w - 18); b.pos.y = clamp(pt.y + b.grab.y, 30, floorY());
        if (still) draw();
        return;
      }
      var h = botAt(pt);
      if (h !== st.hover) { st.hover = h; canvas.style.cursor = h ? "grab" : "default"; if (still) draw(); }
    });
    function up() { if (st.held) { release(); canvas.style.cursor = "default"; } else if (st.missed && st.lift) close(); st.missed = false; }
    canvas.addEventListener("pointerup", up);
    canvas.addEventListener("pointercancel", up);
    canvas.addEventListener("mouseleave", function () { st.hover = null; });
    canvas.addEventListener("keydown", function (e) {
      if (st.fin && st.fin.skip) { st.fin.skip(); return; }
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        var next = bots[((st.lift ? st.lift.i : -1) + 1) % bots.length], h = seatHead(next);
        pick(next, h.x, h.y); st.samples = []; release();
      } else if (e.key === "Escape") close();
    });

    // ------------------------------------------------------------- Schnittstelle
    function worst(rec) {
      var s = 0, port = null, ports = (st.rules && st.rules.ports) || {};
      (rec.ports || []).forEach(function (p) { var pr = ports[String(p)], v = pr ? SEV.indexOf(pr.severity) : -1; if (v > s) { s = v; port = p; } });
      if ((rec.vulns || []).length) s = Math.max(s, 2);
      return { sev: SEV[Math.max(0, s)], port: s >= 3 ? port : null };
    }
    function setStep(phase) {
      var prev = st.phase, seen = false;
      if (prev && st.steps[prev] && st.steps[prev].state === "run") { st.steps[prev] = { state: "done", at: st.t }; teamDone(teamOf(prev)); }
      st.phase = phase;
      if (!phase) return;
      STEPS.forEach(function (sp) {                        // übersprungene Schritte (per Option abgeschaltet) als solche zeigen
        if (sp[0] === phase) seen = true;
        else if (!seen && !st.steps[sp[0]]) st.steps[sp[0]] = { state: "skip", at: st.t };
      });
      st.steps[phase] = { state: "run", at: st.t };
    }
    function begin(domain, rules) {
      st.active = true; st.phase = null; st.domain = domain; st.rules = rules || null; st.hosts = 0; st.pings = []; st.byIp = {}; st.hostOf = {}; st.perCc = {};
      st.steps = {}; st.fin = null; st.fx = [];
      setStep("dns"); retarget(); changed(state()); if (still) draw();
    }
    function on(type, data) {
      if (type === "phase") setStep(data);
      else if (type === "hosts") {
        st.hosts = data.length; st.hostPop = 1;
        data.forEach(function (h) { (h.ips || []).forEach(function (ip) { if (!st.hostOf[ip]) st.hostOf[ip] = h.name; }); });
      } else if (type === "asn" && WORLD) {
        Object.keys(data).sort().forEach(function (ip, n0) {
          var cc = data[ip] && data[ip].cc, pos = WORLD.cc[cc];
          if (!pos || st.byIp[ip]) return;
          var name = st.hostOf[ip] || ip, short = name === st.domain ? name : name.slice(-st.domain.length - 1) === "." + st.domain ? name.slice(0, -st.domain.length - 1) : name;
          var n = st.perCc[cc] = (st.perCc[cc] || 0) + 1, rad = 1.25 * Math.sqrt(n - 1), ang = (n - 1) * 2.39996;
          var p = { ip: ip, cc: cc, lon: pos[0] + Math.cos(ang) * rad * 1.3, lat: pos[1] + Math.sin(ang) * rad, sev: "info", born: st.t + (still ? 0 : Math.min(1.2, n0 * 0.05)),
                    seed: hash(ip + "s"), label: short.slice(0, 22), flash: 0, port: null };
          st.byIp[ip] = p; st.pings.push(p);
        });
        retarget();
      } else if (type === "ips") {
        Object.keys(data).forEach(function (ip) {
          var p = st.byIp[ip];
          if (!p) return;
          var w = worst(data[ip]);
          if (w.sev !== p.sev) { p.sev = w.sev; p.port = w.port; p.flash = SEV.indexOf(w.sev) >= 2 ? 1 : 0; }
        });
      }
      if (still) draw();
    }
    // Abschluss. summary: { grade, score, text, domain, quick }. Das Versprechen löst sich nach dem Finale oder beim ersten Klick.
    function end(ok, summary) {
      setStep(null); st.active = false;
      STEPS.forEach(function (sp) { if (!st.steps[sp[0]]) st.steps[sp[0]] = { state: "skip", at: st.t }; });
      if (st.paused) setPaused(false);
      changed(state());
      if (!ok) { st.steps = {}; if (still) draw(); return Promise.resolve(); }
      summary = summary || {};
      if (still || root.document.hidden || canvas.offsetParent === null) { if (still) draw(); return Promise.resolve(); }
      var good = !!summary.grade && "ABC".indexOf(summary.grade) >= 0;
      return new Promise(function (res) {
        var done = false, timer = root.setTimeout(finish, summary.quick ? 1500 : 2900);
        function finish() { if (done) return; done = true; root.clearTimeout(timer); if (st.fin) st.fin.skip = null; res(); }
        st.fin = { t: 0, grade: summary.grade || null, score: summary.score || 0, text: summary.text || "", domain: summary.domain || st.domain, good: good, burst: false, skip: finish };
      });
    }
    function gate() { return st.paused && st.active ? new Promise(function (res) { waiters.push(res); }) : Promise.resolve(); }
    function state() {
      return { active: st.active, paused: st.paused, turbo: st.turbo, phase: st.phase, hosts: st.hosts, pings: st.pings.length, zoom: st.target.z,
               countries: Object.keys(st.pings.reduce(function (a, p) { a[p.cc] = 1; return a; }, {})).length,
               steps: STEPS.map(function (sp) { return (st.steps[sp[0]] || {}).state || "open"; }), finale: st.fin ? { grade: st.fin.grade, good: st.fin.good } : null,
               lifted: st.lift ? st.lift.i : null, held: st.held ? st.held.i : null,
               bots: bots.map(function (b) { var h = b.mode === "sit" ? seatHead(b) : b.pos; return { i: b.i, name: b.name, team: b.team.id, row: b.row, mode: b.mode, x: h.x, y: h.y }; }) };
    }

    size();
    if (root.ResizeObserver) {
      var lastW = st.w;
      new root.ResizeObserver(function () { var w = canvas.clientWidth; if (w && Math.abs(w - lastW) > 1) { lastW = w; size(); } }).observe(canvas.parentNode);
    } else root.addEventListener("resize", size);
    if (still) draw(); else root.requestAnimationFrame(frame);
    return { begin: begin, on: on, end: end, gate: gate, turbo: function () { return st.turbo; }, state: state, close: close };
  }

  root.ECStage = { create: create };
})(typeof self !== "undefined" ? self : this);
