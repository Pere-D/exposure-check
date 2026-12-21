/* Scan-Bühne: Punkt-Weltkarte, die auf gefundene Systeme zoomt, und vier Analysten, die man ansprechen kann.
   Reine Darstellung. Die Bühne bekommt Ereignisse vom Sammler (Phasen, Hosts, Adressen) und liefert zwei Dinge zurück:
   gate() hält die Prüfung an, solange pausiert ist, turbo() meldet, ob doppelt so viele DNS-Abfragen parallel laufen sollen. */
(function (root) {
  "use strict";
  var WORLD = root.ECWorld;
  var C = { dot: "#22324f", dotHi: "#5d7bb0", accent: "#3ee6d2", ink: "#dce6f7", muted: "#8494b4", line: "#1c2943",
            critical: "#ff4d6a", high: "#ff8a3d", medium: "#ffc83d", low: "#6aa8ff", info: "#3ee6d2", ok: "#37e39b", shell: "#16233c", head: "#1b2a47", visor: "#050910" };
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
    var st = { w: 0, mh: 0, fh: 196, held: null, lift: null, dpr: 1, t: 0, active: false, paused: false, turbo: false, phase: null, domain: "", hosts: 0, rules: null,
               cam: { lon: HOME.lon, lat: HOME.lat, z: 1 }, target: { lon: HOME.lon, lat: HOME.lat, z: 1 }, pings: [], byIp: {}, hostOf: {}, perCc: {}, cheer: 0, open: null, hover: null };
    var bots = [];
    var waiters = [], changed = opts.onChange || function () {};

    function size() {
      var w = canvas.clientWidth || canvas.parentNode.clientWidth || 600;
      st.dpr = Math.min(2, root.devicePixelRatio || 1);
      st.w = w; st.mh = clamp(Math.round(w * 0.4), 150, 290);
      canvas.width = Math.round(w * st.dpr); canvas.height = Math.round((st.mh + st.fh) * st.dpr);
      canvas.style.height = (st.mh + st.fh) + "px";
      layout();
      placeBubble();
      if (still) draw();
    }
    function project(lon, lat) {
      var k = st.w / 360 * st.cam.z;
      return [st.w / 2 + (lon - st.cam.lon) * k, st.mh / 2 + (st.cam.lat - lat) * k];
    }
    // Grossraumbüro: drei versetzte Reihen von Arbeitsplätzen, nach hinten kleiner und blasser
    var ROWS = [{ y: 56, s: 0.8, a: 0.62 }, { y: 116, s: 0.96, a: 0.82 }, { y: 184, s: 1.14, a: 1 }];
    function layout() {
      var per = clamp(Math.floor((st.w - 16) / 66), 4, 11), gap = (st.w - 16) / per, idx = 0, old = bots;
      bots = [];
      for (var r = 0; r < ROWS.length; r++) {
        var n = r === 1 ? per : per - 1;
        for (var i = 0; i < n; i++) {
          var team = TEAMS[(idx + r) % TEAMS.length];
          bots.push({ i: idx, row: r, team: idx < 4 ? TEAMS[idx] : team, name: NAMES[idx % NAMES.length] + (idx >= NAMES.length ? " " + (Math.floor(idx / NAMES.length) + 1) : ""), s: ROWS[r].s,
                      sx: 8 + gap * (i + 0.5 + (r === 1 ? 0 : 0.5)), sy: st.mh + ROWS[r].y, mode: "sit", pos: { x: 0, y: 0 }, tgt: { x: 0, y: 0 }, seed: hash("b" + idx), bounce: 0 });
          idx++;
        }
      }
      if (old.length !== bots.length) { st.held = null; st.lift = null; st.open = null; if (bubble) bubble.classList.add("hidden"); }
      else old.forEach(function (o, k) { if (o.mode !== "sit") { bots[k].mode = "hover"; bots[k].pos = o.pos; bots[k].tgt = o.tgt; if (st.lift === o) st.lift = bots[k]; if (st.held === o) st.held = bots[k]; if (st.open === o) st.open = bots[k]; } });
    }
    function seatHead(b) { return { x: b.sx + 5 * b.s, y: b.sy - 38 * b.s }; }
    function activeTeam() {
      if (!st.active || !st.phase) return null;
      for (var i = 0; i < TEAMS.length; i++) if (TEAMS[i].phases.indexOf(st.phase) >= 0) return TEAMS[i];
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
      var left = st.cheer > 0 ? "Fertig. Der Report kommt." : st.paused ? "Pausiert. Einen Analysten hochheben, um weiterzumachen." : st.active ? "› " + (PHASES[st.phase] || "Prüfung läuft") + (st.turbo ? " (Turbo)" : "") :
        st.w < 420 ? "Tipp: Analysten antippen" : "Bereit. Tipp: Heb einen der Analysten hoch.";
      ctx.fillStyle = st.paused ? C.medium : C.accent; ctx.textAlign = "left"; ctx.fillText(left, 10, 9);
      if (st.active || st.pings.length) {
        var cc = {}; st.pings.forEach(function (p) { cc[p.cc] = 1; });
        var n = Object.keys(cc).length, right = st.hosts + " Hosts · " + st.pings.length + " Adressen" + (n ? " · " + n + (n === 1 ? " Land" : " Länder") : "");
        if (st.w >= 520) { ctx.fillStyle = C.muted; ctx.textAlign = "right"; ctx.fillText(right, st.w - 10, 9); }
      }
      ctx.textAlign = "left";
    }
    function head(x, y, col, eyes, lookX, lookY, big, alive) {
      rr(ctx, x - 12, y - 8, 24, 15, 5); ctx.fillStyle = C.head; ctx.fill(); ctx.stroke();
      rr(ctx, x - 9, y - 4, 18, 7, 3); ctx.fillStyle = C.visor; ctx.fill();
      ctx.fillStyle = col;
      if (eyes === "shut") { ctx.fillRect(x - 6, y, 3, 1); ctx.fillRect(x + 3, y, 3, 1); }
      else if (big) { ctx.beginPath(); ctx.arc(x - 4.5, y - 0.5, 2.4, 0, 6.2832); ctx.arc(x + 4.5, y - 0.5, 2.4, 0, 6.2832); ctx.fill(); }
      else { ctx.fillRect(x - 6 + lookX, y - 1.5 + lookY, 3, 3); ctx.fillRect(x + 3 + lookX, y - 1.5 + lookY, 3, 3); }
      ctx.beginPath(); ctx.moveTo(x, y - 8); ctx.lineTo(x, y - 14); ctx.stroke();
      ctx.beginPath(); ctx.arc(x, y - 16, alive ? 2.4 + Math.sin(st.t * 10) * 0.8 : 2.1, 0, 6.2832); ctx.fill();
    }
    // Arbeitsplatz mit Stuhl, Tisch, Bildschirm und (falls er nicht gerade in der Luft hängt) dem Analysten
    function drawStation(b, dt) {
      var d = b.team, act = activeTeam() === d && !st.paused, speed = (st.turbo ? 2.3 : 1) * (act ? 2.2 : 1), away = b.mode !== "sit";
      var hovered = st.hover === b, look = 0, lookY = 1;
      if (st.lift && st.lift !== b) { look = st.lift.pos.x > b.sx ? 1.5 : -1.5; lookY = -1; }
      if (b.bounce > 0) b.bounce = Math.max(0, b.bounce - dt * 3.2);
      ctx.save(); ctx.translate(b.sx, b.sy); ctx.scale(b.s, b.s);
      var dim = ROWS[b.row].a; ctx.globalAlpha = dim;
      rr(ctx, -6, -39, 22, 25, 5); ctx.fillStyle = "#0e172b"; ctx.fill(); ctx.strokeStyle = "#243556"; ctx.lineWidth = 1; ctx.stroke();
      if (!away) {
        var x0 = 5, lean = st.paused ? 2 : 0, y0 = -Math.sin(b.bounce * 3.1416) * 5 + lean;
        var type = still || st.paused ? 0 : st.t * 9 * speed + b.seed * 20, b1 = Math.sin(type) > 0 ? -1.5 : 0, b2 = Math.sin(type + 2) > 0 ? -1.5 : 0;
        ctx.strokeStyle = d.color; ctx.lineWidth = hovered ? 2 : 1.5;
        rr(ctx, x0 - 9, y0 - 31, 18, 14, 4); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
        ctx.fillStyle = d.color; ctx.globalAlpha = dim * (act && !still ? 0.5 + 0.5 * Math.sin(st.t * 12 + b.seed * 9) : 0.9); ctx.fillRect(x0 - 2, y0 - 26, 4, 4); ctx.globalAlpha = dim;
        ctx.beginPath(); ctx.moveTo(x0 - 9, y0 - 27); ctx.lineTo(x0 - 5, -19 + b1); ctx.moveTo(x0 + 9, y0 - 27); ctx.lineTo(x0 + 6, -19 + b2); ctx.stroke();
        var blink = !still && (st.t * 0.9 + b.seed * 7) % 4 < 0.12;
        head(x0, y0 - 38, d.color, st.paused || blink ? "shut" : "open", st.lift ? look : -1.5, lookY, false, act && !still);
        if (st.paused && !still) {
          ctx.font = '600 10px "IBM Plex Mono", ui-monospace, monospace'; ctx.textBaseline = "alphabetic"; ctx.fillStyle = d.color;
          var zt = (st.t * 0.6 + b.seed * 3) % 1; ctx.globalAlpha = 1 - zt; ctx.fillText("z", x0 + 12 + zt * 6, y0 - 46 - zt * 14); ctx.globalAlpha = dim;
        }
      }
      // Tisch und Bildschirm stehen vor der Figur
      ctx.fillStyle = "#0b1324"; ctx.fillRect(-26, -15, 52, 15);
      ctx.fillStyle = "#2a3d63"; ctx.fillRect(-28, -18, 56, 3);
      ctx.fillStyle = "#31466f"; ctx.fillRect(-2, -20, 14, 2); ctx.fillRect(-18, -22, 3, 4);
      rr(ctx, -26, -35, 18, 13, 2); ctx.fillStyle = C.visor; ctx.fill(); ctx.strokeStyle = act ? d.color : "#31466f"; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = d.color;
      if (away) { ctx.font = '700 9px "IBM Plex Mono", ui-monospace, monospace'; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillText("?", -17, -28); ctx.textAlign = "left"; }
      else if (!st.paused) {
        for (var l = 0; l < 3; l++) {
          var wv = still ? 8 : 4 + ((Math.sin(st.t * (2 + l) * speed * 0.7 + b.seed * 30 + l * 2) + 1) * 4.5);
          ctx.globalAlpha = (act ? 0.95 : 0.4) * dim; ctx.fillRect(-23, -32 + l * 3.4, wv, 1.6);
        }
      }
      ctx.restore();
      var h = seatHead(b);
      b.box = away ? null : [h.x - 15 * b.s, h.y - 18 * b.s, 30 * b.s, 42 * b.s];
    }
    // Hochgehobener Analyst: ganze Figur, strampelt mit Armen und Beinen
    function drawLifted(b, dt) {
      var d = b.team, held = b.mode === "held";
      if (b.mode === "hover") { var e = still ? 1 : Math.min(1, dt * 9); b.pos.x += (b.tgt.x - b.pos.x) * e; b.pos.y += (b.tgt.y - b.pos.y) * e; }
      else if (b.mode === "drop") {
        b.dropT += still ? 1 : dt / 0.36;
        var k = Math.min(1, b.dropT), sh = seatHead(b); k = k * k;
        b.pos.x = b.from.x + (sh.x - b.from.x) * k; b.pos.y = b.from.y + (sh.y - b.from.y) * k;
        if (b.dropT >= 1) { b.mode = "sit"; b.bounce = 1; return; }
      }
      var wig = still ? 0 : held ? 1 : b.mode === "drop" ? 0.4 : 0.55, t = st.t * (held ? 17 : 11) + b.seed * 9;
      ctx.save(); ctx.translate(b.pos.x, b.pos.y); ctx.scale(1.22, 1.22); ctx.rotate(Math.sin(t * 0.55) * 0.2 * wig);
      ctx.strokeStyle = d.color; ctx.lineCap = "round"; ctx.lineWidth = 4;
      ctx.beginPath(); ctx.moveTo(-4, 21); ctx.lineTo(-4 + Math.sin(t) * 6 * wig, 30 - Math.abs(Math.cos(t)) * 3 * wig);
      ctx.moveTo(4, 21); ctx.lineTo(4 + Math.sin(t + 3.1) * 6 * wig, 30 - Math.abs(Math.cos(t + 3.1)) * 3 * wig); ctx.stroke();
      ctx.lineWidth = 1.5;
      rr(ctx, -9, 7, 18, 14, 4); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
      ctx.fillStyle = d.color; ctx.fillRect(-2, 12, 4, 4);
      ctx.beginPath(); ctx.moveTo(-9, 11); ctx.lineTo(-16, 11 - 7 * wig + Math.sin(t * 1.3) * 6 * wig); ctx.moveTo(9, 11); ctx.lineTo(16, 11 - 7 * wig + Math.sin(t * 1.3 + 2.4) * 6 * wig); ctx.stroke();
      ctx.lineCap = "butt";
      head(0, 0, d.color, "open", 0, 0, true, !still);
      ctx.restore();
      if (held && !still) {
        ctx.font = '700 12px "IBM Plex Mono", ui-monospace, monospace'; ctx.textAlign = "center"; ctx.textBaseline = "alphabetic";
        ctx.fillStyle = d.color; ctx.globalAlpha = 0.5 + 0.5 * Math.sin(st.t * 14); ctx.fillText("!", b.pos.x + 20, b.pos.y - 16); ctx.globalAlpha = 1; ctx.textAlign = "left";
      }
      b.box = [b.pos.x - 20, b.pos.y - 22, 40, 62];
    }
    function draw(dt) {
      dt = dt || 0;
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      ctx.clearRect(0, 0, st.w, st.mh + st.fh);
      var ease = still ? 1 : Math.min(1, dt * 2.4);
      st.cam.lon += (st.target.lon - st.cam.lon) * ease; st.cam.lat += (st.target.lat - st.cam.lat) * ease; st.cam.z += (st.target.z - st.cam.z) * ease;
      drawMap(dt);
      ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(0, st.mh + 0.5); ctx.lineTo(st.w, st.mh + 0.5); ctx.stroke();
      ROWS.forEach(function (row, r) {
        ctx.fillStyle = "rgba(28,41,67,.35)"; ctx.fillRect(0, st.mh + row.y, st.w, 1);
        bots.forEach(function (b) { if (b.row === r) drawStation(b, dt); });
      });
      bots.forEach(function (b) { if (b.mode !== "sit") drawLifted(b, dt); });
      if (st.cheer > 0) st.cheer = Math.max(0, st.cheer - dt / 0.9);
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
    // Hochheben, festhalten, loslassen, absetzen
    function pick(b, px, py) {
      if (st.lift && st.lift !== b) drop(st.lift);
      if (b.mode === "sit") { var h = seatHead(b); b.pos = { x: h.x, y: h.y }; }
      b.mode = "held"; b.grab = { x: b.pos.x - px, y: b.pos.y - py }; b.moved = false; b.start = { x: px, y: py };
      st.held = b; st.lift = b; hideBubble();
    }
    function release() {
      var b = st.held;
      if (!b) return;
      st.held = null; b.mode = "hover";
      var h = seatHead(b);
      b.tgt = b.moved ? { x: b.pos.x, y: b.pos.y } : { x: h.x, y: Math.max(40, h.y - 64) };     // nur angetippt: von selbst hochschweben
      say(b, YELPS[(b.i + Math.floor(st.t)) % YELPS.length] + (st.paused ? " (Wir machen übrigens gerade Pause.)" : ""));
      changed(state());
    }
    function drop(b) {
      if (!b || b.mode === "sit") return;
      b.mode = "drop"; b.dropT = 0; b.from = { x: b.pos.x, y: b.pos.y };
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
      for (var r = ROWS.length - 1; r >= 0; r--) for (i = bots.length - 1; i >= 0; i--) if (bots[i].row === r && hit(bots[i])) return bots[i];
      return null;
    }
    canvas.addEventListener("pointerdown", function (e) {
      var pt = point(e), b = botAt(pt);
      if (!b) { st.missed = true; return; }
      st.missed = false; e.preventDefault();
      pick(b, pt.x, pt.y);
      try { canvas.setPointerCapture(e.pointerId); } catch (err) { /* ohne Capture geht es auch */ }
      if (still) draw();
    });
    canvas.addEventListener("pointermove", function (e) {
      var pt = point(e), b = st.held;
      if (b) {
        if (Math.abs(pt.x - b.start.x) + Math.abs(pt.y - b.start.y) > 5) b.moved = true;
        b.pos.x = clamp(pt.x + b.grab.x, 18, st.w - 18); b.pos.y = clamp(pt.y + b.grab.y, 26, st.mh + st.fh - 44);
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
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        var next = bots[((st.lift ? st.lift.i : -1) + 1) % bots.length], h = seatHead(next);
        pick(next, h.x, h.y); release();
      } else if (e.key === "Escape") close();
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
               lifted: st.lift ? st.lift.i : null, held: st.held ? st.held.i : null,
               bots: bots.map(function (b) { var h = b.mode === "sit" ? seatHead(b) : b.pos; return { i: b.i, name: b.name, team: b.team.id, row: b.row, mode: b.mode, x: h.x, y: h.y }; }) };
    }

    size();
    if (root.ResizeObserver) new root.ResizeObserver(size).observe(canvas.parentNode); else root.addEventListener("resize", size);
    if (still) draw(); else root.requestAnimationFrame(frame);
    return { begin: begin, on: on, end: end, gate: gate, turbo: function () { return st.turbo; }, state: state, close: close };
  }

  root.ECStage = { create: create };
})(typeof self !== "undefined" ? self : this);
