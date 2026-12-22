/* Scan-Bühne: Punkt-Weltkarte, die auf gefundene Systeme zoomt, und ein Grossraumbüro voller Analysten, die mit dem Rücken
   zu uns an ihren Bildschirmen sitzen. Läuft eine Prüfung, arbeiten fast alle mit: das Team, das dran ist, tippt im Fokus,
   die anderen lesen mit und prüfen gegen. Nur ein, zwei Analysten machen trotzdem Pause. Ohne Prüfung schauen sie Videos,
   suchen nach Rezepten oder spielen Karten. Man kann sie hochheben,
   schütteln, werfen und befehligen. Wer geworfen wird, fliegt aus der Bühne hinaus über die ganze Seite: Fliegende Figuren
   zeichnet eine durchsichtige Ebene über dem Fenster, die keine Klicks abfängt. Ab und zu büxt auch einer von selbst aus. Reine Darstellung: die Bühne bekommt Ereignisse vom Sammler (Phasen, Zeilen, Hosts,
   Adressen) und liefert zwei Dinge zurück: gate() hält die Prüfung an, solange pausiert ist, turbo() meldet, ob doppelt
   so viele DNS-Abfragen parallel laufen sollen.
   Breite Fenster (opts.wide): die Bühne füllt die ganze Breite, die Wand hinter dem Büro trägt links Titel und Eingabe (HTML)
   und rechts die Karte. st.mx und st.mw sind linker Rand und Breite der Karte, st.u vergrössert das Büro mit dem Fenster. */
(function (root) {
  "use strict";
  var WORLD = root.ECWorld;
  var C = { dot: "#22324f", dotHi: "#5d7bb0", accent: "#3ee6d2", ink: "#dce6f7", muted: "#8494b4", line: "#1c2943", bg: "#070d18", wall: "#070d18",
            critical: "#ff4d6a", high: "#ff8a3d", medium: "#ffc83d", low: "#6aa8ff", info: "#3ee6d2", ok: "#37e39b",
            shell: "#16233c", head: "#1b2a47", visor: "#050910", chair: "#0f182c", chairLine: "#273b62", desk: "#1a2744", deskEdge: "#0e1730" };
  var GRADE = { A: "#37e39b", B: "#a3e635", C: "#ffc83d", D: "#ff8a3d", F: "#ff4d6a" };
  var SEV = ["info", "low", "medium", "high", "critical"];
  var TEAMS = [
    { id: "dns", job: "DNS", color: "#3ee6d2", phases: ["dns", "resolve", "asn"], cmd: { dns: "dig", resolve: "resolve", asn: "whois" },
      idle: "Ich frage das DNS ab und finde heraus, welche Systeme zu einer Domain gehören.", work: "Ich löse gerade Hostnamen auf und schaue, wo ihre Netze registriert sind. Was ich finde, siehst du auf meinem Bildschirm." },
    { id: "ct", job: "Zertifikate", color: "#a78bfa", phases: ["ct", "lookalikes"], cmd: { ct: "crt", lookalikes: "typo" },
      idle: "Ich durchsuche öffentliche Zertifikats-Logs nach Subdomains und suche Domains, die zum Verwechseln ähnlich sind.", work: "Ich blättere durch Zertifikats-Logs. Jede Subdomain, die je ein Zertifikat bekam, steht dort drin." },
    { id: "ports", job: "Ports", color: "#ff8a3d", phases: ["ports", "cve"], cmd: { ports: "shodan", cve: "cve" },
      idle: "Ich schlage bei Shodan nach, welche Ports und Schwachstellen bekannt sind. Ich selbst klopfe nirgends an.", work: "Ich schlage die gefundenen Adressen bei Shodan nach: offene Ports, Software, bekannte Lücken." },
    { id: "mail", job: "Mail", color: "#6aa8ff", phases: ["mail", "sources"], cmd: { mail: "mailsec", sources: "leaks" },
      idle: "Ich prüfe SPF, DKIM und DMARC, also ob jemand Mails im Namen der Domain fälschen kann.", work: "Ich lese gerade die Mail-Einträge im DNS: SPF, DKIM, DMARC, MTA-STS." }
  ];
  var NAMES = ["Dora", "Zerto", "Portia", "Mailo", "Bit", "Hex", "Ping", "Nox", "Vera", "Kilo", "Rune", "Pixel", "Otto", "Mika", "Juno", "Echo", "Tess", "Yuki",
               "Finn", "Lumi", "Nano", "Flux", "Zip", "Byte", "Ada", "Kiro", "Sumo", "Lex", "Omi", "Rio", "Tilda", "Quinn", "Vito", "Wim"];
  var YELPS = ["Huch! Ich habe Höhenangst!", "Hey! Ich war mitten in einer Folge!", "Woah! Bitte nicht schütteln.", "Okay, okay, ich höre zu. Was soll ich tun?",
               "Lass mich runter, ich kooperiere ja!", "Wer hat das Licht ... oh. Hallo.", "Mein Kaffee! Der steht noch auf dem Tisch."];
  var SHOUTS = ["Aaaah!", "Wuhuu!", "Neeein!", "Hilfe!", "Ich fliiiege!", "Nicht schon wieder!"];
  var BUMPS = ["Hey!", "Autsch!", "Pass doch auf!", "Ich arbeite hier!", "Mein Kaffee!"];
  var PHASES = { dns: "DNS-Grunddaten abfragen", ct: "Zertifikats-Logs durchsuchen", resolve: "Hostnamen auflösen", mail: "E-Mail-Schutz prüfen",
                 ports: "Ports und Schwachstellen nachschlagen", asn: "Netze und Standorte zuordnen", cve: "Schwachstellen einordnen", lookalikes: "Ähnliche Domains suchen",
                 sources: "Datenlecks, Blacklists und Cloud-Speicher prüfen" };
  var STEPS = [["dns", "DNS"], ["ct", "CT-Logs"], ["resolve", "Hosts"], ["mail", "Mail"], ["ports", "Ports"], ["asn", "Netze"], ["cve", "Lücken"], ["lookalikes", "Ähnliche"], ["sources", "Lecks"]];
  // Was auf dem Bildschirm steht, solange eine Abfrage noch keine Antwort hat
  var WAIT = { dns: ["dig MX {d}", "dig NS {d}"], ct: ["GET crt.sh ?q=%.{d}", "GET certspotter {d}"], resolve: ["resolve *.{d}"],
               mail: ["dig TXT _dmarc.{d}", "dig TXT {d}"], ports: ["GET internetdb"], asn: ["whois origin.asn"], cve: ["GET cisa kev", "GET first epss"],
               lookalikes: ["dig typo-{d}"], sources: ["GET haveibeenpwned", "dig dnsbl", "GET gs://{d}"] };
  var CHILL = ["video", "search", "repo", "series", "chat", "cards"];
  var QUERIES = ["wie lange schläft eine katze", "beste pizza in der nähe", "ist heute schon freitag", "wie zentriere ich ein div", "rezept tiramisu ohne ei",
                 "warum ist der himmel blau", "kaffee wie viel ist zu viel", "lustige ziegen video"];
  var SUBS = ["Wer hat das Licht ausgemacht?", "Noch eine Folge, dann schlafen.", "Das war so nicht geplant.", "Hinter dir!", "Wir müssen reden.", "Ich hab da ein Gefühl ..."];
  var CHATS = [["Mittag?", 0], ["bin dabei", 1], ["Meeting verschoben", 0], ["schon wieder?", 1], ["wer hat meinen Joghurt", 0], ["ich nicht", 1], ["ok", 0]];
  var FONT = '"IBM Plex Mono", ui-monospace, monospace', DISPLAY = '"Chakra Petch", Bahnschrift, system-ui, sans-serif';
  var TAU = 6.2832;

  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } return (h >>> 0) / 4294967295; }
  function clamp(v, a, b) { return Math.max(a, Math.min(b, v)); }
  function backOut(k) { var c = 1.70158; k = clamp(k, 0, 1) - 1; return 1 + (c + 1) * k * k * k + c * k * k; }
  function easeOut(k) { k = clamp(k, 0, 1); return 1 - Math.pow(1 - k, 3); }
  function rr(ctx, x, y, w, h, r) {
    ctx.beginPath(); ctx.moveTo(x + r, y); ctx.arcTo(x + w, y, x + w, y + h, r); ctx.arcTo(x + w, y + h, x, y + h, r);
    ctx.arcTo(x, y + h, x, y, r); ctx.arcTo(x, y, x + w, y, r); ctx.closePath();
  }
  function teamOf(phase) { for (var i = 0; i < TEAMS.length; i++) if (TEAMS[i].phases.indexOf(phase) >= 0) return TEAMS[i]; return null; }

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
    // Drei Reihen von Arbeitsplätzen, hinten klein und blass, vorne gross. y: Sitzfläche relativ zum Kartenrand.
    var ROWS = [{ y: 104, s: 0.68, a: 0.62 }, { y: 196, s: 0.88, a: 0.82 }, { y: 300, s: 1.1, a: 1 }];
    var st = { w: 0, mh: 0, fh: 322, wide: false, mx: 0, mw: 0, ix: 10, iw: 0, u: 1, fs: 1.2, dpr: 1, t: 0, active: false, paused: false, turbo: false, phase: null, domain: "", hosts: 0, hostPop: 0, rules: null,
               cam: { lon: HOME.lon, lat: HOME.lat, z: 1 }, target: { lon: HOME.lon, lat: HOME.lat, z: 1 }, pings: [], byIp: {}, hostOf: {}, perCc: {},
               steps: {}, stats: {}, feeds: {}, teamDone: {}, toasts: [], fx: [], fin: null, held: null, lift: null, open: null, hover: null, missed: false,
               samples: [], shake: 0, escape: 22 };
    var bots = [], waiters = [], changed = opts.onChange || function () {};
    // Ebene über dem ganzen Fenster: dort fliegen geworfene Figuren, Staub und Sprechblasen, auch ausserhalb der Bühne
    var doc = root.document, sky = doc.createElement("canvas"), main = ctx, skyCtx = sky.getContext("2d"), skyDirty = false;
    sky.className = "stage-sky"; sky.setAttribute("aria-hidden", "true"); doc.body.appendChild(sky);
    // Fensterränder in Bühnen-Koordinaten
    function bounds() {
      var r = canvas.getBoundingClientRect(), vw = root.innerWidth || st.w, vh = root.innerHeight || st.mh + st.fh;
      return { l: -r.left, r: vw - r.left, t: -r.top, b: vh - r.top, x: r.left, y: r.top, vw: vw, vh: vh };
    }

    function size() {
      var w = canvas.clientWidth || canvas.parentNode.clientWidth || 600;
      st.dpr = Math.min(2, root.devicePixelRatio || 1);
      st.w = w; st.wide = !!(opts.wide && opts.wide());
      if (st.wide) {
        // Wand und Büro teilen sich die Fensterhöhe, damit beides ohne Scrollen zu sehen ist
        var total = clamp((root.innerHeight || 800) - 88, 640, 960), inner = Math.min(1240, w - 40);
        st.mh = clamp(Math.round(total * 0.48), 350, 440); st.u = clamp((total - st.mh) / 322, 0.86, 1.45); st.fh = Math.round(322 * st.u);
        st.mx = Math.round((w - inner) / 2 + inner * 0.54); st.mw = w - st.mx - 24; st.ix = Math.round((w - inner) / 2) + 6; st.iw = inner;
      } else { st.mh = clamp(Math.round(w * 0.36), 140, 270); st.u = 1; st.fh = 322; st.mx = 0; st.mw = w; st.ix = 10; st.iw = w - 20; }
      st.fs = 1.2 * Math.max(1, st.u);
      (opts.host || canvas.parentNode).style.setProperty("--wall", st.mh + "px");
      canvas.width = Math.round(w * st.dpr); canvas.height = Math.round((st.mh + st.fh) * st.dpr);
      canvas.style.height = (st.mh + st.fh) + "px";
      layout(); placeBubble();
      if (still) draw();
    }
    function project(lon, lat) {
      var k = st.mw / 360 * st.cam.z;
      return [st.mx + st.mw / 2 + (lon - st.cam.lon) * k, st.mh / 2 + (st.cam.lat - lat) * k];
    }
    function layout() {
      var idx = 0, old = bots, perTeam = {};
      bots = [];
      ROWS.forEach(function (row, r) {
        var s = row.s * st.u, gap = 76 * s, n = clamp(Math.floor((st.w - 12) / gap), 3, st.wide ? 30 : 14), x0 = (st.w - n * gap) / 2;
        for (var i = 0; i < n; i++) {
          var seed = hash("b" + idx) * 97 % 1, team = idx < 4 ? TEAMS[idx] : TEAMS[(idx * 3 + r) % TEAMS.length];
          perTeam[team.id] = (perTeam[team.id] || 0) + 1;
          bots.push({ i: idx, row: r, team: team, slot: perTeam[team.id] - 1, s: s, seed: seed,
                      name: NAMES[idx % NAMES.length] + (idx >= NAMES.length ? " " + (Math.floor(idx / NAMES.length) + 1) : ""),
                      sx: x0 + gap * (i + 0.5) + (r === 1 ? gap * 0.18 : 0), sy: st.mh + row.y * st.u, mode: "sit", pos: { x: 0, y: 0 }, tgt: { x: 0, y: 0 },
                      vel: { x: 0, y: 0 }, fs: st.fs, ang: 0, spin: 0, bounce: 0, cheer: 0, bump: 0, act: null, actT: 0, next: 2 + seed * 9,
                      mug: seed > 0.35, plant: seed < 0.18, chill: CHILL[(idx * 5 + r * 2 + Math.floor(seed * 2)) % CHILL.length], chillAt: -seed * 20, chillNext: 12 + seed * 18,
                      flick: 0, turn: 0, dir: 1, say: "", sayT: 0 });
          idx++;
        }
      });
      if (old.length === bots.length) old.forEach(function (o, k) { bots[k].cheer = o.cheer; bots[k].chill = o.chill; });
      // Während einer Prüfung arbeiten alle, bis auf etwa jeden Zwölften. Die vier Teamchefs vorne links sind nie darunter.
      bots.filter(function (b) { return b.i >= 4; }).sort(function (a, b) { return hash("lazy" + a.i) - hash("lazy" + b.i); })
          .slice(0, Math.max(1, Math.round(bots.length / 12))).forEach(function (b) { b.lazy = true; });
      st.held = null; st.lift = null; st.open = null;
      if (bubble) bubble.classList.add("hidden");
    }
    function seatHead(b) { return { x: b.sx, y: b.sy - 54 * b.s }; }
    function floorY() { return st.mh + st.fh - 38 * st.fs; }            // Kopfhöhe einer Figur, die vorne auf dem Boden steht
    function activeTeam() { return st.active && st.phase ? teamOf(st.phase) : null; }
    // Arbeitet gerade: alle ausser den paar Faulen, solange die Prüfung läuft und nicht pausiert ist
    function working(b) { return st.active && !st.paused && !st.fin && !b.lazy; }
    function leading(b) { return working(b) && activeTeam() === b.team; }
    function retarget() {
      if (!st.pings.length) { st.target = { lon: HOME.lon, lat: HOME.lat, z: 1 }; return; }
      var a = Infinity, b = -Infinity, c = Infinity, d = -Infinity;
      st.pings.forEach(function (p) { a = Math.min(a, p.lon); b = Math.max(b, p.lon); c = Math.min(c, p.lat); d = Math.max(d, p.lat); });
      var z = Math.min(360 / ((b - a) * 1.5 + 34), (st.mh / (st.mw / 360)) / ((d - c) * 1.6 + 16));
      st.target = { lon: (a + b) / 2, lat: (c + d) / 2 - 2 / clamp(z, 1, 4.6), z: clamp(z, 1, 4.6) };
    }

    // ------------------------------------------------------------- Effekte: Datenpakete, Staub, Häkchen
    function stepX(phase) {
      var i = STEPS.map(function (s) { return s[0]; }).indexOf(phase), slot = st.iw / STEPS.length;
      return st.ix + slot * Math.max(0, i) + (st.wide ? 0 : st.w >= 600 ? 8 : slot / 2);
    }
    function teamDone(team, phase) {
      if (!team) return;
      st.teamDone[team.id] = { at: st.t, phase: phase };
      var label = (STEPS.filter(function (s) { return s[0] === phase; })[0] || [0, phase])[1];
      st.toasts.push({ text: label + (st.stats[phase] ? " · " + st.stats[phase] : ""), color: team.color, at: st.t });
      if (st.toasts.length > 3) st.toasts.shift();
      if (still) return;
      bots.forEach(function (b, n) {
        if (b.team !== team || b.mode !== "sit") return;
        b.cheer = 1.2; b.act = null;
        st.fx.push({ k: "packet", x0: b.sx, y0: b.sy - 86 * b.s, x1: stepX(phase), y1: st.mh - 14, c: team.color, t: -(n % 9) * 0.04, d: 0.75 });
      });
    }
    function dust(x, y, n, col) {
      for (var i = 0; i < n; i++) {
        var a = (i / n) * TAU + Math.random() * 0.4, v = 60 + Math.random() * 120;
        st.fx.push({ k: "dust", x: x, y: y, vx: Math.cos(a) * v, vy: Math.sin(a) * v * 0.6, c: col, t: 0, d: 0.6 + Math.random() * 0.3, r: 1.2 + Math.random() * 1.6 });
      }
    }
    function drawFx(dt) {
      for (var i = st.fx.length - 1; i >= 0; i--) {
        var f = st.fx[i]; f.t += dt;
        if (f.t < 0) continue;
        var k = f.t / f.d;
        if (k >= 1) { st.fx.splice(i, 1); continue; }
        if (f.k === "packet") {
          var cx = (f.x0 + f.x1) / 2, cy = Math.min(f.y0, f.y1) - 40;
          for (var s = 0; s < 4; s++) {
            var q = easeOut(clamp(k - s * 0.05, 0, 1)), u = 1 - q;
            ctx.globalAlpha = (1 - s * 0.24) * (1 - k * 0.2); ctx.fillStyle = f.c;
            ctx.beginPath(); ctx.arc(u * u * f.x0 + 2 * u * q * cx + q * q * f.x1, u * u * f.y0 + 2 * u * q * cy + q * q * f.y1, 2.4 - s * 0.45, 0, TAU); ctx.fill();
          }
        } else if (f.k === "dust") {
          f.vx *= 1 - dt * 3; f.vy *= 1 - dt * 3; f.x += f.vx * dt; f.y += f.vy * dt;
          ctx.globalAlpha = (1 - k) * 0.7; ctx.fillStyle = f.c; ctx.fillRect(f.x - f.r, f.y - f.r, f.r * 2, f.r * 2);
        }
        ctx.globalAlpha = 1;
      }
    }

    // ------------------------------------------------------------- Karte
    function drawMap(dt) {
      var close = st.cam.z >= 1.9, land = close ? fine : coarse;
      var k = st.mw / 360 * st.cam.z, mid = st.mx + st.mw / 2, r = close ? clamp(0.5 + 0.3 * st.cam.z, 1.1, 1.9) : clamp(0.75 + 0.32 * st.cam.z, 1, 1.5);
      var beam = st.fin && st.fin.t < 0.7 ? st.mx + (st.fin.t / 0.6) * (st.mw + 80) - 40 : -999;
      var sweep = still || st.active || st.pings.length || st.fin ? beam : st.mx + ((st.t / 7) % 1.25 - 0.12) * st.mw;
      ctx.save(); ctx.beginPath(); ctx.rect(0, 0, st.w, st.mh); ctx.clip();
      for (var i = 0; i < land.length; i++) {
        var x = mid + (land[i][0] - st.cam.lon) * k, y = st.mh / 2 + (st.cam.lat - land[i][1]) * k;
        if (x < -4 || x > st.w + 4 || y < -4 || y > st.mh + 4) continue;
        var near = Math.abs(x - sweep) < 46, tw = !still && Math.sin(st.t * 1.3 + land[i][2] * 40) > 0.985;
        ctx.fillStyle = near ? C.dotHi : tw ? C.accent : C.dot;
        ctx.fillRect(x - r, y - r, r * 2, r * 2);
      }
      if (sweep > -100) {
        var g = ctx.createLinearGradient(sweep - 60, 0, sweep, 0);
        g.addColorStop(0, "rgba(62,230,210,0)"); g.addColorStop(1, "rgba(62,230,210,.18)");
        ctx.fillStyle = g; ctx.fillRect(sweep - 60, 0, 60, st.mh);
      }
      // Links steht der Text an der Wand: die Karte läuft dort aus
      if (st.wide) {
        var fade = ctx.createLinearGradient(st.mx - 40, 0, st.mx + 90, 0);
        fade.addColorStop(0, C.wall); fade.addColorStop(1, "rgba(7,13,24,0)");
        ctx.fillStyle = C.wall; ctx.fillRect(0, 0, st.mx - 39, st.mh); ctx.fillStyle = fade; ctx.fillRect(st.mx - 40, 0, 130, st.mh);
        var top = ctx.createLinearGradient(0, 0, 0, 70);      // oben geht die Wand ohne Kante in den Seitenkopf über
        top.addColorStop(0, C.wall); top.addColorStop(1, "rgba(7,13,24,0)");
        ctx.fillStyle = top; ctx.fillRect(st.mx, 0, st.w - st.mx, 70);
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
        if (!still && age < 0.9 && age > 0.2) { ctx.strokeStyle = col; ctx.globalAlpha = 1 - (age - 0.2) / 0.7; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(p.sx, p.sy, 4 + (age - 0.2) * 46, 0, TAU); ctx.stroke(); }
        if (p.flash > 0) { ctx.fillStyle = col; ctx.globalAlpha = p.flash * 0.5; ctx.beginPath(); ctx.arc(p.sx, p.sy, 6 + (1 - p.flash) * 18, 0, TAU); ctx.fill(); p.flash = Math.max(0, p.flash - dt * 1.6); }
        ctx.strokeStyle = col; ctx.globalAlpha = 0.7 * (1 - pulse) * land2; ctx.lineWidth = 1.5;
        ctx.beginPath(); ctx.arc(p.sx, p.sy, 4 + pulse * 13, 0, TAU); ctx.stroke();
        ctx.globalAlpha = 1; ctx.fillStyle = col; ctx.beginPath(); ctx.arc(p.sx, py, 3.2, 0, TAU); ctx.fill();
      });
      var labels = 0, placed = [];
      ctx.font = "500 " + (st.wide ? 12 : 10) + "px " + FONT; ctx.textBaseline = "middle"; ctx.textAlign = "left";
      st.pings.slice().sort(function (a, b) { return SEV.indexOf(b.sev) - SEV.indexOf(a.sev) || b.born - a.born; }).forEach(function (p) {
        if (labels >= 6 || st.fin || st.cam.z < 1.3 || !p.label || st.t < p.born || p.sx < 0 || p.sx > st.w || p.sy < 26 || p.sy > st.mh - 26) return;
        var text = p.label + (p.port ? " :" + p.port : ""), tw = ctx.measureText(text).width, lx = clamp(p.sx + 9, st.mx + 4, st.w - tw - 10), ly = clamp(p.sy - 11, 36, st.mh - 34);
        if (placed.some(function (q) { return Math.abs(q[1] - ly) < 15 && lx < q[0] + q[2] + 6 && q[0] < lx + tw + 6; })) return;
        placed.push([lx, ly, tw]);
        ctx.fillStyle = "rgba(7,13,24,.86)"; ctx.fillRect(lx - 3, ly - 7, tw + 6, 14);
        ctx.fillStyle = C[p.sev] || C.ink; ctx.fillText(text, lx, ly); labels++;
      });
      ctx.restore();
    }
    function drawHud(dt) {
      var idle = !st.active && !st.fin && !st.paused, hx = st.wide ? st.mx : 10, hy = st.wide ? 14 : 9;
      if (!st.wide) { ctx.fillStyle = "rgba(7,13,24,.8)"; ctx.fillRect(0, 0, st.w, 26); }
      ctx.font = "500 " + (st.wide ? 12 : 11) + "px " + FONT; ctx.textBaseline = "top"; ctx.textAlign = "left";
      var left = st.fin ? "Auswertung" : st.paused ? "Pausiert. Einen Analysten hochheben, um weiterzumachen." : st.active ? "› " + (PHASES[st.phase] || "Prüfung läuft") + (st.turbo ? " (Turbo)" : "") :
        st.w < 440 ? "Tipp: Analysten antippen" : "Tipp: Heb einen Analysten hoch oder wirf ihn über die Seite.";
      ctx.fillStyle = st.paused ? C.medium : idle ? C.muted : C.accent;
      if (st.wide && idle) { ctx.textAlign = "right"; ctx.fillText(left, st.w - 24, st.mh - 24); ctx.textAlign = "left"; } else ctx.fillText(left, hx, hy);
      if ((st.active || st.pings.length) && st.mw >= 520) {
        var cc = {}; st.pings.forEach(function (p) { cc[p.cc] = 1; });
        var n = Object.keys(cc).length, right = st.hosts + " Hosts · " + st.pings.length + " Adressen" + (n ? " · " + n + (n === 1 ? " Land" : " Länder") : "");
        st.hostPop = Math.max(0, st.hostPop - dt * 3);
        ctx.fillStyle = st.hostPop > 0 ? C.accent : C.muted; ctx.textAlign = "right"; ctx.fillText(right, st.w - (st.wide ? 24 : 10), hy); ctx.textAlign = "left";
      }
      if (!st.active && !st.fin && !Object.keys(st.steps).length) return;
      // Schritt-Anzeige am unteren Kartenrand: offen, läuft, erledigt
      var wide = st.w >= 600, y = st.mh - 14;
      ctx.fillStyle = "rgba(7,13,24,.82)"; ctx.fillRect(0, st.mh - 27, st.w, 27);
      ctx.font = "500 " + (st.wide ? 12 : 10) + "px " + FONT; ctx.textBaseline = "middle";
      STEPS.forEach(function (sp) {
        var s = st.steps[sp[0]], x = stepX(sp[0]), col = s && s.state === "done" ? C.ok : s && s.state === "run" ? C.accent : "#3a4c72";
        if (s && s.state === "skip") col = "#2a3a5c";
        ctx.strokeStyle = col; ctx.fillStyle = col; ctx.lineWidth = 1.5;
        if (s && s.state === "done") {
          var pop = still ? 1 : backOut((st.t - s.at) / 0.35), ring = still ? 1 : clamp((st.t - s.at) / 0.6, 0, 1);
          if (ring < 1) { ctx.globalAlpha = 1 - ring; ctx.beginPath(); ctx.arc(x, y, 6 + ring * 12, 0, TAU); ctx.stroke(); ctx.globalAlpha = 1; }
          ctx.beginPath(); ctx.arc(x, y, Math.max(0.1, 6 * pop), 0, TAU); ctx.fill();
          ctx.strokeStyle = C.bg; ctx.lineWidth = 1.8; ctx.beginPath(); ctx.moveTo(x - 3, y); ctx.lineTo(x - 1, y + 2.4); ctx.lineTo(x + 3.2, y - 2.6); ctx.stroke();
        } else if (s && s.state === "run") {
          ctx.beginPath(); ctx.arc(x, y, 5.5, 0, TAU); ctx.globalAlpha = 0.3; ctx.stroke(); ctx.globalAlpha = 1;
          var a0 = still ? 0 : st.t * 5; ctx.beginPath(); ctx.arc(x, y, 5.5, a0, a0 + 2.2); ctx.stroke();
        } else { ctx.beginPath(); ctx.arc(x, y, 3, 0, TAU); ctx.fill(); }
        if (wide) { ctx.fillStyle = s && s.state === "done" ? C.ink : s && s.state === "run" ? C.accent : "#5b6b8c"; ctx.fillText(sp[1], x + 11, y + 0.5); }
      });
      // Meldung, wenn ein Schritt fertig ist: steigt aus der Schritt-Anzeige auf und verblasst
      ctx.font = "600 11px " + FONT; ctx.textBaseline = "middle"; ctx.textAlign = "center";
      st.toasts = st.toasts.filter(function (m) { return st.t - m.at < 2.2 && !st.fin; });
      var tx = st.mx + st.mw / 2;
      st.toasts.forEach(function (m, n) {
        var age = st.t - m.at, k = still ? 0.5 : age / 2.2, ty = st.mh - 44 - (st.toasts.length - 1 - n) * 22 - easeOut(age / 0.4) * 6;
        var text = "✓ " + m.text, tw = ctx.measureText(text).width + 22;
        ctx.globalAlpha = k > 0.75 ? (1 - k) / 0.25 : Math.min(1, age / 0.15);
        ctx.fillStyle = "rgba(7,13,24,.92)"; rr(ctx, tx - tw / 2, ty - 10, tw, 20, 10); ctx.fill();
        ctx.strokeStyle = m.color; ctx.lineWidth = 1; ctx.stroke();
        ctx.fillStyle = m.color; ctx.fillText(text, tx, ty + 0.5);
        ctx.globalAlpha = 1;
      });
      ctx.textAlign = "left";
    }

    // ------------------------------------------------------------- Bildschirme
    function lines(team) { return st.feeds[team.id] || []; }
    function text(t, x, y, size, col, weight) { ctx.font = (weight || 500) + " " + size + "px " + FONT; ctx.fillStyle = col; ctx.fillText(t, x, y); }
    function fit(t, w, size) { var n = Math.max(3, Math.floor(w / (size * 0.6))); return t.length > n ? t.slice(0, n - 1) + "…" : t; }
    function screenMode(b) {
      if (b.mode !== "sit") return "away";
      if (st.fin && st.fin.t > 0.9 && st.fin.grade) return "grade";
      if (st.paused) return "sleep";
      var done = st.teamDone[b.team.id];
      if (done && st.t - done.at < 2.4 && !(activeTeam() === b.team && st.phase !== done.phase)) return "done";
      if (working(b)) return "term";
      return b.chill;
    }
    // Inhalt eines Bildschirms in lokalen Koordinaten: Terminal mit echten Funden, Erledigt-Anzeige oder Freizeit
    function drawScreen(b, x, y, w, h) {
      var mode = screenMode(b), t = st.t + b.seed * 50, team = b.team;
      ctx.save(); ctx.beginPath(); ctx.rect(x, y, w, h); ctx.clip();
      ctx.textBaseline = "top"; ctx.textAlign = "left";
      if (mode === "term") {
        ctx.fillStyle = "#03070e"; ctx.fillRect(x, y, w, h);
        // Wer nicht im Team ist, das dran ist, liest dessen Funde mit und prüft gegen
        var lead = activeTeam(), own = lead === team, src = own || !lead ? team : lead;
        var feed = lines(src), rowsN = 4, off = Math.min(((own ? b.slot : b.i) % 3) * 2, Math.max(0, feed.length - rowsN)), end = Math.max(0, feed.length - off), from = Math.max(0, end - rowsN);
        text(fit(team.id + "@ec $ " + (own ? team.cmd[st.phase] || "scan" : lead ? "tail -f " + lead.id : "init"), w - 4, 5), x + 2, y + 2, 5, team.color, 600);
        var shown = feed.slice(from, end);
        if (!shown.length) {
          var spin = "|/-\\"[Math.floor(t * 8) % 4];
          (WAIT[st.phase] || ["warte"]).forEach(function (ln, n) { text(fit(ln.replace("{d}", st.domain), w - 10, 5), x + 2, y + 9 + n * 6.3, 5, "#9fb3d6"); });
          text(spin + " warte", x + 2, y + 9 + (WAIT[st.phase] || [0]).length * 6.3, 5, C.muted);
        }
        shown.forEach(function (ln, n) {
          var newest = n === shown.length - 1 && off === 0;
          text(fit(ln, w - 4, 5), x + 2, y + 9 + n * 6.3, 5, newest ? "#ffffff" : "#9fb3d6");
        });
        if (Math.floor(t * 2.5) % 2) { ctx.fillStyle = team.color; ctx.fillRect(x + 2, y + h - 5, 3, 1.4); }
      } else if (mode === "done") {
        var age = st.t - st.teamDone[team.id].at, pop = still ? 1 : backOut(age / 0.4);
        ctx.fillStyle = "#06150f"; ctx.fillRect(x, y, w, h);
        ctx.strokeStyle = C.ok; ctx.lineWidth = 2.2 * pop; ctx.lineCap = "round"; ctx.lineJoin = "round";
        ctx.beginPath(); ctx.moveTo(x + w / 2 - 7 * pop, y + 9); ctx.lineTo(x + w / 2 - 2 * pop, y + 9 + 5 * pop); ctx.lineTo(x + w / 2 + 8 * pop, y + 9 - 6 * pop); ctx.stroke();
        ctx.lineCap = "butt"; ctx.lineJoin = "miter";
        var ph = st.teamDone[team.id].phase, label = (STEPS.filter(function (s) { return s[0] === ph; })[0] || [0, "fertig"])[1];
        ctx.textAlign = "center";
        text(fit(label, w - 4, 5.5), x + w / 2, y + 17, 5.5, C.ok, 700);
        if (st.stats[ph]) text(fit(st.stats[ph], w - 4, 5), x + w / 2, y + 23.5, 5, "#bfeedd");
        ctx.textAlign = "left";
      } else if (mode === "grade") {
        ctx.fillStyle = "#03070e"; ctx.fillRect(x, y, w, h);
        ctx.font = "700 20px " + DISPLAY; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = GRADE[st.fin.grade] || C.ink;
        ctx.fillText(st.fin.grade, x + w / 2, y + h / 2 + 1); ctx.textAlign = "left";
      } else if (mode === "sleep") {
        ctx.fillStyle = "#02050a"; ctx.fillRect(x, y, w, h);
        var bx = x + 4 + Math.abs(((t * 9) % ((w - 14) * 2)) - (w - 14)), by = y + 3 + Math.abs(((t * 6) % ((h - 10) * 2)) - (h - 10));
        text("ec", bx, by, 5.5, team.color, 700);
      } else if (mode === "away") {
        ctx.fillStyle = "#03070e"; ctx.fillRect(x, y, w, h);
        ctx.textAlign = "center"; text("bin gleich", x + w / 2, y + h / 2 - 6, 5, C.muted); text("zurück", x + w / 2, y + h / 2 + 1, 5, C.muted); ctx.textAlign = "left";
      } else if (mode === "video") {
        ctx.fillStyle = "#0d0d10"; ctx.fillRect(x, y, w, h);
        var hue = Math.floor(b.seed * 360), g = ctx.createLinearGradient(0, y, 0, y + h - 7);
        g.addColorStop(0, "hsl(" + hue + ",45%,32%)"); g.addColorStop(1, "hsl(" + ((hue + 40) % 360) + ",40%,16%)");
        ctx.fillStyle = g; ctx.fillRect(x, y, w, h - 7);
        ctx.fillStyle = "rgba(255,255,255,.75)"; ctx.beginPath(); ctx.arc(x + ((t * 7) % (w + 10)) - 5, y + h - 14 - Math.abs(Math.sin(t * 3)) * 6, 2.6, 0, TAU); ctx.fill();
        ctx.fillStyle = "rgba(0,0,0,.35)"; ctx.fillRect(x, y + h - 9, w, 2 + 7);
        var prog = (t * 0.015 + b.seed) % 1;
        ctx.fillStyle = "#4a4a52"; ctx.fillRect(x + 2, y + h - 5, w - 4, 1.5);
        ctx.fillStyle = "#ff3b3b"; ctx.fillRect(x + 2, y + h - 5, (w - 4) * prog, 1.5); ctx.beginPath(); ctx.arc(x + 2 + (w - 4) * prog, y + h - 4.3, 1.6, 0, TAU); ctx.fill();
      } else if (mode === "search") {
        ctx.fillStyle = "#eef2f8"; ctx.fillRect(x, y, w, h);
        var q = QUERIES[Math.floor(b.seed * 31 + st.t / 14) % QUERIES.length], typed = q.slice(0, Math.floor(((t * 4) % (q.length + 14))));
        ctx.fillStyle = "#fff"; ctx.strokeStyle = "#c5cede"; ctx.lineWidth = 0.6; rr(ctx, x + 3, y + 3, w - 6, 6.5, 3); ctx.fill(); ctx.stroke();
        text(fit(typed, w - 10, 4.4), x + 5.5, y + 4.2, 4.4, "#28324a");
        for (var r = 0; r < 3; r++) {
          ctx.fillStyle = "#3b6fd8"; ctx.fillRect(x + 4, y + 13 + r * 7, 14 + hash(b.i + ":" + r) * (w - 24), 1.6);
          ctx.fillStyle = "#a3acbd"; ctx.fillRect(x + 4, y + 15.6 + r * 7, w - 10 - hash(r + ":" + b.i) * 12, 1);
        }
      } else if (mode === "repo") {
        ctx.fillStyle = "#0d1117"; ctx.fillRect(x, y, w, h);
        text("repo  ★ " + (1 + Math.floor(b.seed * 9)) + "." + Math.floor(b.seed * 97 % 10) + "k", x + 2, y + 2, 4.6, "#8b949e");
        var cols = Math.floor((w - 4) / 3.6), shades = ["#161b22", "#0e4429", "#006d32", "#26a641", "#39d353"];
        for (var cx = 0; cx < cols; cx++) for (var cy = 0; cy < 5; cy++) {
          var v = hash(b.i + ":" + cx + ":" + cy), lit = !still && Math.floor(t * 2) % (cols * 5) === cx * 5 + cy;
          ctx.fillStyle = lit ? "#7ee787" : shades[v < 0.4 ? 0 : v < 0.6 ? 1 : v < 0.78 ? 2 : v < 0.92 ? 3 : 4];
          ctx.fillRect(x + 2 + cx * 3.6, y + 10 + cy * 3.6, 2.8, 2.8);
        }
        ctx.fillStyle = "#30363d"; ctx.fillRect(x + 2, y + h - 6, w - 18, 1.2);
      } else if (mode === "series") {
        ctx.fillStyle = "#000"; ctx.fillRect(x, y, w, h);
        var g2 = ctx.createLinearGradient(x, 0, x + w, 0);
        g2.addColorStop(0, "#1b1840"); g2.addColorStop(1, "#3b1e3a");
        ctx.fillStyle = g2; ctx.fillRect(x, y + 3, w, h - 12);
        ctx.fillStyle = "#07060f";
        ctx.fillRect(x + w * 0.28, y + h - 22, 5, 13); ctx.beginPath(); ctx.arc(x + w * 0.28 + 2.5, y + h - 24, 3, 0, TAU); ctx.fill();
        var sway = Math.sin(t * 1.2) * 1.5;
        ctx.fillRect(x + w * 0.62 + sway, y + h - 20, 5, 11); ctx.beginPath(); ctx.arc(x + w * 0.62 + 2.5 + sway, y + h - 22, 2.8, 0, TAU); ctx.fill();
        ctx.textAlign = "center"; text(fit(SUBS[Math.floor(b.seed * 13 + t / 3.5) % SUBS.length], w - 2, 4.2), x + w / 2, y + h - 7.5, 4.2, "#f2f2f2"); ctx.textAlign = "left";
      } else if (mode === "chat") {
        ctx.fillStyle = "#111827"; ctx.fillRect(x, y, w, h);
        var step = Math.floor(t / 2.4), shownC = [];
        for (var c = 3; c >= 0; c--) shownC.push(CHATS[(step - c + CHATS.length * 9 + Math.floor(b.seed * 7)) % CHATS.length]);
        shownC.forEach(function (m, n) {
          ctx.font = "500 4.4px " + FONT;
          var tw = Math.min(w - 10, ctx.measureText(m[0]).width + 5), bx2 = m[1] ? x + w - tw - 2 : x + 2, by2 = y + 2 + n * 7.5;
          ctx.fillStyle = m[1] ? "#2563eb" : "#374151"; rr(ctx, bx2, by2, tw, 6, 2); ctx.fill();
          text(fit(m[0], tw - 3, 4.4), bx2 + 2.5, by2 + 0.9, 4.4, "#eef2ff");
        });
      } else {                                                  // Karten legen
        ctx.fillStyle = "#0f4d32"; ctx.fillRect(x, y, w, h);
        for (var col = 0; col < 5; col++) for (var n2 = 0; n2 <= col % 3; n2++) {
          var kx = x + 3 + col * ((w - 6) / 5), ky = y + 6 + n2 * 4;
          ctx.fillStyle = "#f8fafc"; ctx.fillRect(kx, ky, 7, 9);
          ctx.fillStyle = (col + n2) % 2 ? "#dc2626" : "#111827"; ctx.fillRect(kx + 1.5, ky + 1.5, 1.6, 1.6);
        }
        var fly = (t * 0.35) % 1;
        if (!still && fly < 0.5) { ctx.fillStyle = "#f8fafc"; ctx.fillRect(x + 3 + fly * 2 * (w - 12), y + h - 10 - Math.sin(fly * 2 * Math.PI) * 8, 7, 9); }
      }
      if (b.flick > 0) { ctx.globalAlpha = b.flick / 0.18; ctx.fillStyle = "#cfe0f7"; for (var fy = 0; fy < h; fy += 2) ctx.fillRect(x, y + fy, w * Math.random(), 1); ctx.globalAlpha = 1; }
      // Spiegelung auf dem Glas
      ctx.fillStyle = "rgba(255,255,255,.045)"; ctx.beginPath(); ctx.moveTo(x, y); ctx.lineTo(x + w * 0.45, y); ctx.lineTo(x, y + h * 0.8); ctx.closePath(); ctx.fill();
      ctx.restore();
    }

    // ------------------------------------------------------------- Figuren
    // Gesicht mit Visier, Kopfhörer und Fühler. eyes: open, shut, big, happy, dizzy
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
        ctx.beginPath(); ctx.arc(x - 5, y - 0.5, 2.8, 0, TAU); ctx.arc(x + 5, y - 0.5, 2.8, 0, TAU); ctx.fill();
        ctx.fillStyle = "#fff"; ctx.fillRect(x - 6, y - 2, 1.4, 1.4); ctx.fillRect(x + 4, y - 2, 1.4, 1.4); ctx.fillStyle = col;
        ctx.beginPath(); ctx.arc(x, y + 3.2, 1.2, 0, TAU); ctx.fill();
      } else { ctx.fillRect(x - 7 + lookX, y - 2 + lookY, 3.4, 3.4); ctx.fillRect(x + 3.6 + lookX, y - 2 + lookY, 3.4, 3.4); }
      ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(x, y - 9); ctx.lineTo(x, y - 15); ctx.stroke();
      if (alive) { var ga = ctx.globalAlpha; ctx.globalAlpha = ga * 0.35; ctx.beginPath(); ctx.arc(x, y - 17, 5 + Math.sin(st.t * 10) * 1.2, 0, TAU); ctx.fill(); ctx.globalAlpha = ga; }
      ctx.beginPath(); ctx.arc(x, y - 17, 2.3, 0, TAU); ctx.fill();
    }
    // Hinterkopf mit Kopfhörerbügel, Lüftungsschlitzen und Fühler
    function backHead(x, y, col, focus, tilt) {
      ctx.save(); ctx.translate(x, y); ctx.rotate(tilt || 0);
      rr(ctx, -13, -10, 26, 20, 7); ctx.fillStyle = C.head; ctx.fill(); ctx.strokeStyle = col; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.globalAlpha *= 0.55; ctx.fillStyle = col;
      for (var v = 0; v < 3; v++) ctx.fillRect(-5, -1 + v * 3, 10, 1);
      ctx.globalAlpha /= 0.55;
      ctx.strokeStyle = "#2c3a5a"; ctx.lineWidth = 3; ctx.beginPath(); ctx.arc(0, -1, 14.5, Math.PI + 0.25, TAU - 0.25); ctx.stroke();
      if (focus) { ctx.strokeStyle = col; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(0, -1, 14.5, Math.PI + 0.35, TAU - 0.35); ctx.stroke(); }
      ctx.fillStyle = "#2c3a5a"; rr(ctx, -17, -5, 5, 11, 2); ctx.fill(); rr(ctx, 12, -5, 5, 11, 2); ctx.fill();
      if (focus) { ctx.fillStyle = col; ctx.fillRect(-16, -1, 3, 3); ctx.fillRect(13, -1, 3, 3); }
      ctx.strokeStyle = col; ctx.fillStyle = col; ctx.lineWidth = 1.5; ctx.beginPath(); ctx.moveTo(0, -10); ctx.lineTo(0, -16); ctx.stroke();
      if (focus && !still) { var ga = ctx.globalAlpha; ctx.globalAlpha = ga * 0.35; ctx.beginPath(); ctx.arc(0, -18, 5 + Math.sin(st.t * 10) * 1.2, 0, TAU); ctx.fill(); ctx.globalAlpha = ga; }
      ctx.beginPath(); ctx.arc(0, -18, 2.3, 0, TAU); ctx.fill();
      ctx.restore();
    }
    // Was ein Analyst nebenbei tut, wenn sein Team nicht dran ist: Kaffee, strecken, umschauen, mitwippen
    function behave(b, dt, focus) {
      if (b.flick > 0) b.flick = Math.max(0, b.flick - dt);
      if (still || st.paused || b.cheer > 0) return;
      if (!focus && st.t - b.chillAt > b.chillNext) {          // anderes Video, anderer Tab
        var next = CHILL[(CHILL.indexOf(b.chill) + 1 + Math.floor(Math.random() * 4)) % CHILL.length];
        b.chill = next; b.chillAt = st.t; b.chillNext = 14 + Math.random() * 20; b.flick = 0.18;
      }
      if (b.act) { b.actT += dt; if (b.actT > (b.act === "sip" ? 1.6 : b.act === "stretch" ? 1.3 : 1.4)) { b.act = null; b.next = (focus ? 10 : 3) + Math.random() * 9; } return; }
      b.next -= dt;
      if (b.next <= 0) {
        var r = Math.random();
        b.act = focus ? (r < 0.5 && b.mug ? "sip" : "look") : r < 0.35 && b.mug ? "sip" : r < 0.55 ? "stretch" : r < 0.8 ? "look" : "lean";
        b.actT = 0; b.dir = Math.random() < 0.5 ? -1 : 1;
      }
    }
    // Arbeitsplatz von hinten: Bildschirm mit Inhalt, Tisch, Analyst mit dem Rücken zu uns, Stuhllehne davor
    function drawStation(b, dt) {
      var team = b.team, focus = working(b), lead = leading(b), dim = ROWS[b.row].a, fin = st.fin;
      var hovered = st.hover === b, away = b.mode !== "sit";
      if (b.bounce > 0) b.bounce = Math.max(0, b.bounce - dt * 3.2);
      if (b.cheer > 0) b.cheer = Math.max(0, b.cheer - dt);
      if (b.bump > 0) b.bump = Math.max(0, b.bump - dt * 2.2);
      behave(b, dt, focus);
      // Finale: dreht sich auf dem Stuhl zu uns um, Reihe für Reihe von der Mitte nach aussen
      if (fin && fin.grade && !away && !still) {
        var start = 1.05 + Math.abs(b.sx - st.w / 2) / st.w * 0.9 + (2 - b.row) * 0.12;
        b.turn = clamp((fin.t - start) / 0.42, 0, 1);
      } else if (still && fin && fin.grade && !away) b.turn = 1; else b.turn = 0;
      ctx.save(); ctx.translate(b.sx, b.sy); ctx.scale(b.s, b.s); ctx.globalAlpha = dim;
      if (b.bump > 0) ctx.rotate(Math.sin(b.bump * 18) * 0.08 * b.bump);
      // Bildschirmlicht
      if (focus && !still) { ctx.fillStyle = team.color; ctx.globalAlpha = dim * ((lead ? 0.1 : 0.05) + 0.03 * Math.sin(st.t * 7 + b.seed * 20)); ctx.beginPath(); ctx.ellipse(0, -86, 46, 30, 0, 0, TAU); ctx.fill(); ctx.globalAlpha = dim; }
      // Bildschirm auf Fuss, so hoch, dass der Kopf nur den unteren Rand verdeckt
      ctx.fillStyle = "#26365a"; ctx.fillRect(-3, -66, 6, 19); ctx.fillRect(-11, -48, 22, 2);
      rr(ctx, -31, -107, 62, 41, 3); ctx.fillStyle = "#0a1120"; ctx.fill(); ctx.strokeStyle = lead ? team.color : hovered ? "#4b6496" : focus ? "#3a5a8c" : "#2b3d63"; ctx.lineWidth = 1.2; ctx.stroke();
      drawScreen(b, -28.5, -104.5, 57, 36);
      // Tisch, Tastatur, Tasse, Pflanze
      ctx.fillStyle = C.desk; ctx.beginPath(); ctx.moveTo(-40, -46); ctx.lineTo(40, -46); ctx.lineTo(44, -40); ctx.lineTo(-44, -40); ctx.closePath(); ctx.fill();
      ctx.fillStyle = C.deskEdge; ctx.fillRect(-44, -40, 88, 4);
      ctx.fillStyle = "#31466f"; ctx.fillRect(-12, -45, 24, 2);
      if (b.mug && b.act !== "sip") {
        ctx.fillStyle = "#c9d6ee"; ctx.fillRect(29, -52, 6, 6); ctx.fillRect(35, -50, 1.5, 3);
        if (!still && !st.paused) { ctx.strokeStyle = "rgba(201,214,238,.45)"; ctx.lineWidth = 1; var sm = (st.t * 0.7 + b.seed) % 1; ctx.globalAlpha = dim * (1 - sm); ctx.beginPath(); ctx.moveTo(32, -54 - sm * 8); ctx.quadraticCurveTo(34 + Math.sin(sm * 6) * 2, -57 - sm * 8, 32, -60 - sm * 8); ctx.stroke(); ctx.globalAlpha = dim; }
      }
      if (b.plant) { ctx.fillStyle = "#31466f"; ctx.fillRect(-38, -52, 6, 6); ctx.strokeStyle = C.ok; ctx.lineWidth = 1.4; ctx.beginPath(); ctx.moveTo(-35, -52); ctx.lineTo(-38, -59); ctx.moveTo(-35, -52); ctx.lineTo(-35, -61); ctx.moveTo(-35, -52); ctx.lineTo(-32, -58); ctx.stroke(); }
      if (!away) {
        if (b.turn > 0.5) drawFacing(b, dim);
        else drawBack(b, focus, dim, lead);
      }
      // Stuhllehne vor dem Rücken
      if (!(b.turn > 0.5)) {
        var sq = b.turn > 0 ? Math.abs(Math.cos(b.turn * Math.PI)) : 1;
        ctx.save(); ctx.scale(sq, 1);
        rr(ctx, -15, -30, 30, 22, 5); ctx.fillStyle = C.chair; ctx.fill(); ctx.strokeStyle = C.chairLine; ctx.lineWidth = 1; ctx.stroke();
        ctx.restore();
      }
      ctx.fillStyle = C.chairLine; ctx.fillRect(-1.5, -8, 3, 6); ctx.fillRect(-12, -2, 24, 1.6);
      ctx.fillStyle = "#3a4f7a"; ctx.fillRect(-13, -1, 3, 2); ctx.fillRect(10, -1, 3, 2);
      ctx.restore();
      var hd = seatHead(b);
      b.box = away ? null : [b.sx - 18 * b.s, hd.y - 22 * b.s, 36 * b.s, 76 * b.s];
    }
    function drawBack(b, focus, dim, lead) {
      var team = b.team, sq = b.turn > 0 ? Math.max(0.05, Math.abs(Math.cos(b.turn * Math.PI))) : 1;
      var lean = focus ? -3 : st.paused ? 6 : 2, hx = 0, tilt = 0, up = 0, bob = 0;
      if (b.cheer > 0) { up = Math.min(1, b.cheer * 3); lean = -4 - Math.abs(Math.sin(b.cheer * 12)) * 3; }
      else if (st.paused) { tilt = 0.12; }
      else if (st.lift && st.lift !== b && st.lift.mode !== "sit") { hx = st.lift.pos.x > b.sx ? 3 : -3; tilt = hx * 0.03; }
      else if (b.act === "look") { hx = b.dir * 3.5; tilt = b.dir * 0.12; }
      else if (b.act === "lean") { lean = 5; tilt = b.dir * 0.08; }
      else if (b.act === "stretch") up = Math.sin(clamp(b.actT / 1.3, 0, 1) * Math.PI);
      else if (!focus && b.chill === "video" && !still) bob = Math.abs(Math.sin(st.t * 4.2 + b.seed * 9)) * 1.4;
      var y0 = -54 + lean - Math.sin(b.bounce * Math.PI) * 6 - bob;
      var speed = (st.turbo ? 2.3 : 1) * (lead ? 2.4 : focus ? 1.6 : 0.4), type = still || st.paused || !focus ? 0 : st.t * 11 * speed + b.seed * 20;
      ctx.save(); ctx.scale(sq, 1);
      ctx.strokeStyle = team.color; ctx.lineWidth = 3.2; ctx.lineCap = "round"; ctx.beginPath();
      // Arme: tippen (Hände am Tisch), jubeln (hoch), strecken, Kaffee, entspannt
      if (up > 0) {
        var sw = Math.sin(st.t * 16 + b.seed * 6) * 2 * (b.cheer > 0 ? 1 : 0);
        ctx.moveTo(-10, -36); ctx.lineTo(-17 - sw, -36 - 30 * up); ctx.moveTo(10, -36); ctx.lineTo(17 + sw, -36 - 30 * up);
      } else if (b.act === "sip") {
        var l = Math.sin(clamp(b.actT / 1.6, 0, 1) * Math.PI);
        ctx.moveTo(-10, -36); ctx.lineTo(-16, -44); ctx.moveTo(10, -36); ctx.lineTo(17 - l * 5, -44 - l * 12);
      } else if (focus) {
        ctx.moveTo(-10, -36); ctx.lineTo(-17, -38); ctx.lineTo(-13, -45 + (Math.sin(type) > 0 ? -1.6 : 0));
        ctx.moveTo(10, -36); ctx.lineTo(17, -38); ctx.lineTo(13, -45 + (Math.sin(type + 2) > 0 ? -1.6 : 0));
      } else { ctx.moveTo(-10, -36); ctx.lineTo(-15, -31); ctx.moveTo(10, -36); ctx.lineTo(17, -39); ctx.lineTo(19, -45 + (b.chill === "cards" || b.chill === "search" ? Math.sin(st.t * 5 + b.seed * 9) * 0.8 : 0)); }
      ctx.stroke(); ctx.lineCap = "butt";
      if (b.act === "sip") { var l2 = Math.sin(clamp(b.actT / 1.6, 0, 1) * Math.PI); ctx.fillStyle = "#c9d6ee"; ctx.fillRect(15 - l2 * 5, -50 - l2 * 12, 6, 6); }
      // Rücken mit Teamlicht
      rr(ctx, -12, -40 + lean * 0.4, 24, 24, 6); ctx.fillStyle = C.shell; ctx.fill(); ctx.strokeStyle = team.color; ctx.lineWidth = st.hover === b ? 2.2 : 1.5; ctx.stroke();
      ctx.fillStyle = team.color; ctx.globalAlpha = dim * (focus && !still ? 0.55 + 0.45 * Math.sin(st.t * 9 + b.seed * 9) : 0.5); ctx.fillRect(-1.2, -36 + lean * 0.4, 2.4, 7); ctx.globalAlpha = dim;
      backHead(hx, y0, team.color, lead, tilt);
      ctx.restore();
      if (st.paused && !still) {
        ctx.font = "600 10px " + FONT; ctx.textBaseline = "alphabetic"; ctx.fillStyle = team.color;
        var zt = (st.t * 0.6 + b.seed * 3) % 1; ctx.globalAlpha = dim * (1 - zt); ctx.fillText("z", 12 + zt * 6, y0 - 14 - zt * 14); ctx.globalAlpha = dim;
      }
    }
    // Umgedreht: zeigt die Note auf einem Schild. Gute Noten freuen, schlechte erschrecken.
    function drawFacing(b, dim) {
      var team = b.team, sq = Math.max(0.05, Math.abs(Math.cos(b.turn * Math.PI))), fin = st.fin, good = fin && fin.good;
      var lift = still ? 1 : easeOut((b.turn - 0.5) * 2), wave = good && !still ? Math.max(0, Math.sin(fin.t * 5 - b.sx * 0.02 - b.row * 0.7)) : 0;
      var shake = !good && !still ? Math.sin(st.t * 30 + b.seed * 9) * 1.2 : 0;
      ctx.save(); ctx.scale(sq, 1);
      rr(ctx, -15, -32, 30, 24, 5); ctx.fillStyle = C.chair; ctx.fill(); ctx.strokeStyle = C.chairLine; ctx.lineWidth = 1; ctx.stroke();
      var y0 = -56 - wave * 5, signY = y0 - 30 - 6 * lift - wave * 4, palm = !good && b.seed < 0.3;
      ctx.strokeStyle = team.color; ctx.lineWidth = 3; ctx.lineCap = "round"; ctx.beginPath();
      if (palm) { ctx.moveTo(-10, -36); ctx.lineTo(-16, -44); ctx.lineTo(-7, y0 - 2); ctx.moveTo(10, -36); ctx.lineTo(15, -30); }      // Hand vors Gesicht
      else { ctx.moveTo(-10, -36); ctx.lineTo(-12 + shake, signY + 16); ctx.moveTo(10, -36); ctx.lineTo(12 + shake, signY + 16); }
      ctx.stroke(); ctx.lineCap = "butt";
      rr(ctx, -12, -40, 24, 24, 6); ctx.fillStyle = C.shell; ctx.fill(); ctx.strokeStyle = team.color; ctx.lineWidth = 1.5; ctx.stroke();
      ctx.fillStyle = team.color; ctx.fillRect(-2, -34, 4, 4);
      head(0, y0, team.color, good ? "happy" : palm ? "shut" : "big", 0, 0, false);
      if (palm) { ctx.fillStyle = team.color; rr(ctx, -11, y0 - 5, 13, 8, 3); ctx.fill(); ctx.restore(); return; }
      // Schild mit der Note
      ctx.save(); ctx.translate(shake, signY); ctx.rotate(good ? Math.sin(st.t * 3 + b.seed * 6) * 0.06 : (b.seed - 0.5) * 0.25);
      rr(ctx, -13, -9, 26, 18, 2); ctx.fillStyle = "#e9eef8"; ctx.fill();
      ctx.font = "700 14px " + DISPLAY; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = GRADE[fin.grade] || "#111";
      ctx.fillText(fin.grade, 0, 1); ctx.textAlign = "left";
      ctx.restore();
      ctx.restore();
    }
    // Figur ausserhalb des Stuhls: festgehalten, schwebend, im Flug, benommen, auf dem Rückweg
    function moveFree(b, dt) {
      var sh = seatHead(b), fl = floorY(), k;
      if (b.mode === "held") { b.ang += (clamp(-b.pvx * 0.0022, -1.1, 1.1) - b.ang) * Math.min(1, dt * 9); b.pvx *= 1 - Math.min(1, dt * 6); b.fs += (st.fs - b.fs) * Math.min(1, dt * 10); }
      else if (b.mode === "hover") { var e = still ? 1 : Math.min(1, dt * 9); b.pos.x += (b.tgt.x - b.pos.x) * e; b.pos.y += (b.tgt.y - b.pos.y) * e; b.ang *= 1 - Math.min(1, dt * 5); b.fs += (st.fs - b.fs) * e; }
      else if (b.mode === "fly") {
        b.vel.y += 1500 * dt; b.pos.x += b.vel.x * dt; b.pos.y += b.vel.y * dt; b.ang += b.spin * dt;
        // Wände sind die Fensterränder, nicht die Bühne. Wer neben der Bühne herunterfällt, landet am unteren Fensterrand.
        var bd = bounds();
        if (b.pos.x < bd.l + 18) { b.pos.x = bd.l + 18; b.vel.x = Math.abs(b.vel.x) * 0.6; b.spin = -b.spin * 0.6; wall(b); }
        if (b.pos.x > bd.r - 18) { b.pos.x = bd.r - 18; b.vel.x = -Math.abs(b.vel.x) * 0.6; b.spin = -b.spin * 0.6; wall(b); }
        if (b.pos.y < bd.t + 34) { b.pos.y = bd.t + 34; b.vel.y = Math.abs(b.vel.y) * 0.5; wall(b); }
        fl = Math.min(b.pos.x > 0 && b.pos.x < st.w ? fl : Infinity, bd.b - 40);
        // Zusammenstoss mit sitzenden Kollegen: die schimpfen, der Flieger prallt ab
        // Höchstens drei Zusammenstösse pro Flug, damit niemand auf den Köpfen der anderen liegen bleibt.
        if ((b.hits || 0) < 3) bots.forEach(function (o) {
          if (o === b || o.mode !== "sit" || o.bump > 0.4 || (b.hits || 0) >= 3) return;
          var h = seatHead(o), dx = b.pos.x - h.x, dy = b.pos.y - h.y;
          if (dx * dx + dy * dy < Math.pow(20 * o.s + 12, 2) && (b.vel.y > 0 || Math.abs(b.vel.x) > 300)) {
            o.bump = 1; o.say = BUMPS[(o.i + Math.floor(st.t * 5)) % BUMPS.length]; o.sayT = 1.2; b.hits = (b.hits || 0) + 1;
            b.vel.x = b.vel.x * 0.6 + (dx >= 0 ? 160 : -160); b.vel.y = -Math.abs(b.vel.y) * 0.3; b.spin = -b.spin * 0.7;
          }
        });
        if (b.pos.y > fl) {
          b.pos.y = fl;
          if (Math.abs(b.vel.y) < 160) { b.mode = "dazed"; b.timer = 1; b.ang = 0; b.say = "Uff."; b.sayT = 1; dust(b.pos.x, fl + 38, 8, "#5b6b8c"); }
          else { b.vel.y = -Math.abs(b.vel.y) * 0.42; b.vel.x *= 0.72; b.spin *= 0.5; dust(b.pos.x, fl + 38, 5, "#5b6b8c"); }
        }
      } else if (b.mode === "dazed") { b.timer -= dt; if (b.timer <= 0 || still) b.mode = "walk"; }
      else if (b.mode === "walk") {
        var dx = sh.x - b.pos.x, sp = (st.turbo ? 320 : 190) * dt;
        b.dir = dx > 0 ? 1 : -1; b.step = (b.step || 0) + dt * 16;
        if (Math.abs(dx) <= sp || still) { b.mode = "drop"; b.dropT = 0; b.from = { x: sh.x, y: b.pos.y, s: b.fs }; b.arc = 40; }
        else b.pos.x += b.dir * sp;
      } else if (b.mode === "drop") {
        b.dropT += still ? 1 : dt / 0.42; k = Math.min(1, b.dropT);
        b.pos.x = b.from.x + (sh.x - b.from.x) * k; b.pos.y = b.from.y + (sh.y - b.from.y) * k * k - Math.sin(k * Math.PI) * (b.arc || 0);
        b.fs = b.from.s + (b.s - b.from.s) * k;
        b.ang *= 1 - Math.min(1, dt * 10);
        if (b.dropT >= 1) { b.mode = "sit"; b.bounce = 1; b.ang = 0; b.arc = 0; b.fs = st.fs; }
      }
    }
    function wall(b) { if (Math.abs(b.vel.x) + Math.abs(b.vel.y) > 500) { st.shake = Math.max(st.shake, 0.12); dust(b.pos.x, b.pos.y, 5, "#8494b4"); } }
    function drawFree(b, dt) {
      moveFree(b, dt);
      if (b.mode === "sit") return;
      var d = b.team, held = b.mode === "held", fly = b.mode === "fly", dazed = b.mode === "dazed", walk = b.mode === "walk";
      var wig = still ? 0 : held ? 0.75 + Math.min(0.6, Math.abs(b.pvx) / 900) : fly ? 1 : dazed || walk ? 0 : b.mode === "drop" ? 0.3 : 0.5;
      var t = st.t * (held || fly ? 18 : 11) + b.seed * 9;
      ctx.save(); ctx.translate(b.pos.x, b.pos.y); ctx.scale(b.fs, b.fs); ctx.rotate(b.ang + (held || b.mode === "hover" ? Math.sin(t * 0.5) * 0.12 * wig : 0));
      ctx.strokeStyle = d.color; ctx.lineCap = "round"; ctx.lineWidth = 4;
      ctx.beginPath();
      if (dazed) { ctx.moveTo(-4, 24); ctx.lineTo(-12, 28); ctx.moveTo(4, 24); ctx.lineTo(12, 28); }
      else if (walk) { var s1 = Math.sin(b.step), s2 = Math.sin(b.step + Math.PI); ctx.moveTo(-4, 24); ctx.lineTo(-4 + s1 * 6, 32 - Math.max(0, s1) * 3); ctx.moveTo(4, 24); ctx.lineTo(4 + s2 * 6, 32 - Math.max(0, s2) * 3); }
      else { ctx.moveTo(-4, 24); ctx.lineTo(-4 + Math.sin(t) * 7 * wig, 33 - Math.abs(Math.cos(t)) * 4 * wig); ctx.moveTo(4, 24); ctx.lineTo(4 + Math.sin(t + 3.1) * 7 * wig, 33 - Math.abs(Math.cos(t + 3.1)) * 4 * wig); }
      ctx.stroke(); ctx.lineWidth = 1.5;
      rr(ctx, -9, 10, 18, 15, 5); ctx.fillStyle = C.shell; ctx.fill(); ctx.stroke();
      ctx.fillStyle = d.color; ctx.fillRect(-2, 15, 4, 4);
      ctx.beginPath();
      if (walk) { var a1 = Math.sin(b.step + Math.PI) * 5; ctx.moveTo(-9, 14); ctx.lineTo(-13 + a1, 22); ctx.moveTo(9, 14); ctx.lineTo(13 - a1, 22); }
      else if (dazed) { ctx.moveTo(-9, 14); ctx.lineTo(-15, 23); ctx.moveTo(9, 14); ctx.lineTo(15, 23); }
      else { ctx.moveTo(-9, 14); ctx.lineTo(-17, 13 - 8 * wig + Math.sin(t * 1.3) * 7 * wig); ctx.moveTo(9, 14); ctx.lineTo(17, 13 - 8 * wig + Math.sin(t * 1.3 + 2.4) * 7 * wig); }
      ctx.stroke(); ctx.lineCap = "butt";
      head(0, 0, d.color, dazed ? "dizzy" : walk ? "open" : "big", walk ? b.dir * 1.6 : 0, 0, !still && !dazed);
      ctx.restore();
      if (dazed && !still) {             // Sternchen kreisen um den Kopf
        ctx.fillStyle = C.medium;
        for (var s = 0; s < 3; s++) { var a = st.t * 5 + s * 2.094; ctx.fillRect(b.pos.x + Math.cos(a) * 17 - 1.5, b.pos.y - 26 + Math.sin(a) * 5 - 1.5, 3, 3); }
      }
      b.box = [b.pos.x - 22 * b.fs / 1.2, b.pos.y - 24 * b.fs / 1.2, 44 * b.fs / 1.2, 66 * b.fs / 1.2];
    }
    function drawSpeech(b) {
      if (!(b.sayT > 0) || !b.say) return;
      var p = b.mode === "sit" ? seatHead(b) : b.pos;
      ctx.font = "600 11px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "alphabetic";
      var bd = b.mode === "sit" ? { l: 0, r: st.w, t: 0 } : bounds();
      var tw = ctx.measureText(b.say).width, bx = clamp(p.x, bd.l + tw / 2 + 8, bd.r - tw / 2 - 8), by = Math.max(bd.t + 40, p.y - (b.mode === "sit" ? 30 * b.s + 46 : 34));
      ctx.globalAlpha = clamp(b.sayT * 3, 0, 1);
      ctx.fillStyle = "rgba(7,13,24,.92)"; rr(ctx, bx - tw / 2 - 6, by - 13, tw + 12, 18, 4); ctx.fill(); ctx.strokeStyle = b.team.color; ctx.lineWidth = 1; ctx.stroke();
      ctx.fillStyle = b.team.color; ctx.fillText(b.say, bx, by); ctx.globalAlpha = 1; ctx.textAlign = "left";
    }

    // ------------------------------------------------------------- Finale: Auswertung, Note als Stempel, Büro dreht sich um
    function drawFinale(dt) {
      var f = st.fin; f.t += dt;
      var cx = st.mx + st.mw / 2, cy = st.mh / 2 + 2, col = GRADE[f.grade] || C.muted, R = Math.min(st.wide ? 92 : 60, st.mh * 0.28);
      ctx.save(); ctx.beginPath(); ctx.rect(0, 0, st.w, st.mh); ctx.clip();
      var dimK = clamp((f.t - 0.35) / 0.4, 0, 1);
      ctx.fillStyle = "rgba(6,10,18," + (0.86 * dimK) + ")"; ctx.fillRect(st.mx, st.wide ? 0 : 26, st.w - st.mx, st.mh);
      if (f.t < 0.75) {                                              // Auswertung: Balken mit Zählern
        ctx.globalAlpha = 1 - clamp((f.t - 0.5) / 0.25, 0, 1);
        ctx.font = "600 12px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = C.accent;
        ctx.fillText("Bewerte " + Math.round((f.findings || 0) * clamp(f.t / 0.55, 0, 1)) + " Befunde ...", cx, cy);
        ctx.globalAlpha = 1;
      }
      var sweep = clamp((f.t - 0.5) / 0.9, 0, 1), eased = easeOut(sweep), frac = f.grade ? (f.score || 0) / 100 : 0;
      if (f.t > 0.45) {
        ctx.globalAlpha = dimK;
        ctx.lineWidth = 8; ctx.strokeStyle = "#1c2943"; ctx.beginPath(); ctx.arc(cx, cy, R, 0, TAU); ctx.stroke();
        if (frac * eased > 0.002) { ctx.strokeStyle = col; ctx.shadowColor = col; ctx.shadowBlur = 14; ctx.beginPath(); ctx.arc(cx, cy, R, -Math.PI / 2, -Math.PI / 2 + TAU * frac * eased); ctx.stroke(); ctx.shadowBlur = 0; }
        ctx.strokeStyle = "#31466f"; ctx.lineWidth = 3; ctx.setLineDash([1, 6.3]); ctx.beginPath(); ctx.arc(cx, cy, R + 9, 0, TAU); ctx.stroke(); ctx.setLineDash([]);
        ctx.globalAlpha = 1;
      }
      // Note als Stempel: fällt gross und schräg herein, schlägt auf, Staub und eine Welle
      var hit = 0.95;
      if (f.t > 0.62) {
        var k = clamp((f.t - 0.62) / (hit - 0.62), 0, 1), sc = 1 + (1 - easeOut(k)) * 1.6, rot = -0.32 + easeOut(k) * 0.24;
        if (f.t >= hit && !f.stamped) { f.stamped = true; st.shake = 0.2; dust(cx, cy, 14, col); }
        var glitch = !f.good && f.t > hit && f.t < hit + 0.5 && !still ? Math.floor(f.t * 30) % 3 : 0;
        ctx.save(); ctx.translate(cx + (glitch === 1 ? 3 : glitch === 2 ? -2 : 0), cy - 4); ctx.rotate(rot); ctx.scale(sc, sc);
        ctx.globalAlpha = clamp(k * 1.4, 0, 1);
        ctx.font = "700 " + Math.round(R * 0.95) + "px " + DISPLAY; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.fillStyle = col; ctx.shadowColor = col; ctx.shadowBlur = 18; ctx.fillText(f.grade || "?", 0, 0); ctx.shadowBlur = 0;
        ctx.restore(); ctx.globalAlpha = 1;
        var wt = (f.t - hit) / 0.8;
        if (wt > 0 && wt < 1) { ctx.strokeStyle = col; ctx.globalAlpha = (1 - wt) * 0.7; ctx.lineWidth = 2; ctx.beginPath(); ctx.arc(cx, cy, R + wt * st.w * 0.45, 0, TAU); ctx.stroke(); ctx.globalAlpha = 1; }
      }
      if (f.t > hit) {
        ctx.font = "500 12px " + FONT; ctx.textAlign = "center"; ctx.textBaseline = "middle"; ctx.fillStyle = C.muted;
        ctx.fillText(f.grade ? Math.round((f.score || 0) * eased) + " / 100" : "keine Note", cx, cy + R * 0.55);
      }
      var tk = clamp((f.t - 1.15) / 0.4, 0, 1);
      if (tk > 0 && st.mh >= 200) {
        ctx.globalAlpha = tk; ctx.textAlign = "center"; ctx.textBaseline = "middle";
        ctx.font = "700 17px " + DISPLAY; ctx.fillStyle = C.ink; ctx.fillText(f.domain || "", cx, cy - R - 24 + (1 - tk) * 8);
        ctx.font = "500 11px " + FONT; ctx.fillStyle = f.good ? C.muted : col; ctx.fillText(f.text || "", cx, cy + R + 20 - (1 - tk) * 8);
        ctx.globalAlpha = 1;
      }
      // Schlechte Note: roter Rand, der langsam atmet
      if (!f.good && f.grade && f.t > hit) {
        var v = ctx.createRadialGradient(cx, cy, st.mh * (st.wide ? 0.2 : 0.4), cx, cy, st.wide ? st.mw * 0.6 : st.w * 0.7), glow = "rgba(255,77,106," + (0.12 + 0.06 * Math.sin(f.t * 4)) + ")";
        v.addColorStop(0, "rgba(255,77,106,0)"); v.addColorStop(st.wide ? 0.45 : 1, glow);
        if (st.wide) v.addColorStop(1, "rgba(255,77,106,0)");             // neben der Eingabe läuft das Rot aus
        ctx.fillStyle = v; ctx.fillRect(0, st.wide ? 0 : 26, st.w, st.mh);
      }
      ctx.restore(); ctx.textAlign = "left";
    }

    function draw(dt) {
      dt = dt || 0;
      ctx.setTransform(st.dpr, 0, 0, st.dpr, 0, 0);
      ctx.clearRect(0, 0, st.w, st.mh + st.fh);
      if (st.shake > 0 && !still) { ctx.translate((Math.random() - 0.5) * 6 * st.shake / 0.2, (Math.random() - 0.5) * 6 * st.shake / 0.2); st.shake = Math.max(0, st.shake - dt); }
      var ease = still ? 1 : Math.min(1, dt * 2.4);
      st.cam.lon += (st.target.lon - st.cam.lon) * ease; st.cam.lat += (st.target.lat - st.cam.lat) * ease; st.cam.z += (st.target.z - st.cam.z) * ease;
      drawMap(dt);
      if (st.fin) drawFinale(dt);
      drawHud(dt);
      // Boden mit Fluchtlinien
      ctx.fillStyle = "#081020"; ctx.fillRect(0, st.mh, st.w, st.fh);
      ctx.strokeStyle = C.line; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(0, st.mh + 0.5); ctx.lineTo(st.w, st.mh + 0.5); ctx.stroke();
      ctx.strokeStyle = "rgba(28,41,67,.45)";
      for (var gx = -6; gx <= 6; gx++) { ctx.beginPath(); ctx.moveTo(st.w / 2 + gx * st.w * 0.09, st.mh); ctx.lineTo(st.w / 2 + gx * st.w * 0.3, st.mh + st.fh); ctx.stroke(); }
      ROWS.forEach(function (row, r) {
        bots.forEach(function (b) { if (b.row === r) drawStation(b, dt); });
      });
      // Alles, was fliegt, auf die Ebene über dem Fenster
      var free = bots.some(function (b) { return b.mode !== "sit"; }) || st.fx.length || bots.some(function (b) { return b.sayT > 0; });
      if (free || skyDirty) {
        var bd = bounds(), dpr = Math.min(2, root.devicePixelRatio || 1);
        if (sky.width !== Math.round(bd.vw * dpr) || sky.height !== Math.round(bd.vh * dpr)) { sky.width = Math.round(bd.vw * dpr); sky.height = Math.round(bd.vh * dpr); }
        ctx = skyCtx;
        ctx.setTransform(dpr, 0, 0, dpr, 0, 0); ctx.clearRect(0, 0, bd.vw, bd.vh); ctx.translate(bd.x, bd.y);
        bots.forEach(function (b) { if (b.mode !== "sit") drawFree(b, dt); });
        drawFx(dt);
        bots.forEach(function (b) { if (b.sayT > 0) { b.sayT -= dt; drawSpeech(b); } });
        ctx = main; skyDirty = !!free;
      }
      if (st.open) placeBubble();
    }
    function clearSky() { if (skyDirty) { skyCtx.setTransform(1, 0, 0, 1, 0, 0); skyCtx.clearRect(0, 0, sky.width, sky.height); skyDirty = false; } }
    // Ohne Prüfung büxt ab und zu einer aus: springt aus der Bühne, dreht eine Runde über die Seite und kommt zurück
    function escapee(dt) {
      if (still || st.active || st.fin || st.held || st.lift || st.paused || bots.some(function (b) { return b.mode !== "sit"; })) return;
      st.escape -= dt;
      if (st.escape > 0) return;
      st.escape = 25 + Math.random() * 25;
      var front = bots.filter(function (b) { return b.row === 2; }), b = front[Math.floor(Math.random() * front.length)];
      if (!b) return;
      var h = seatHead(b), out = b.sx < st.w / 2 ? -1 : 1;
      b.pos = { x: h.x, y: h.y }; b.fs = b.s; b.mode = "fly"; b.hits = 0; b.spin = out * 7;
      b.vel = { x: out * (260 + Math.random() * 220), y: -(1050 + Math.random() * 250) };
      b.say = ["Frische Luft!", "Bin kurz weg!", "Juhuu, Pause!", "Ich muss hier raus!"][Math.floor(Math.random() * 4)]; b.sayT = 1.3;
      changed(state());
    }
    var last = 0;
    function frame(ts) {
      var dt = Math.min(0.05, (ts - last) / 1000 || 0); last = ts;
      if (canvas.offsetParent !== null && !root.document.hidden) { st.t += dt; escapee(dt); draw(dt); } else clearSky();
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
      if (b.mode === "sit") { var h = seatHead(b); b.pos = { x: h.x, y: h.y }; b.fs = b.s; }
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
      for (var i = st.samples.length - 1; i >= 0; i--) { if (now - st.samples[i].t <= 140) old = st.samples[i]; }
      if (old && lastS && lastS !== old && lastS.t > old.t && now - lastS.t < 110) { var dts = (lastS.t - old.t) / 1000; vx = (lastS.x - old.x) / dts; vy = (lastS.y - old.y) / dts; }
      var speed = Math.sqrt(vx * vx + vy * vy);
      if (speed > 260 && !still) {
        var cap = Math.min(1.25, 1700 / speed);
        b.mode = "fly"; b.vel = { x: vx * cap, y: vy * cap }; b.spin = clamp(vx * 0.012, -14, 14); b.hits = 0; st.lift = null;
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
      b.mode = "drop"; b.dropT = 0; b.from = { x: b.pos.x, y: b.pos.y, s: b.fs }; b.arc = 0;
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
    function explain(b) {
      if (leading(b)) return b.team.work;
      var lead = activeTeam();
      if (working(b)) return lead ? "Team " + lead.job + " ist dran, ich lese mit und prüfe gegen. Auf meinem Bildschirm siehst du, was sie finden. " + b.team.idle :
        "Wir fahren gerade hoch. Gleich kommen die ersten Antworten. " + b.team.idle;
      if (st.active && b.lazy && !st.paused) return { video: "Psst. Alle anderen arbeiten, ich schaue noch kurz dieses Video fertig.", search: "Ich recherchiere. Für die Arbeit. Ungefähr.",
        repo: "Ich lese fremden Code. Das ist praktisch Weiterbildung.", series: "Nur noch diese eine Folge, dann helfe ich mit. Versprochen.",
        chat: "Jemand muss ja das Mittagessen organisieren, während die anderen arbeiten.", cards: "Die anderen schaffen das schon. Ich lege nur noch diese Runde fertig." }[b.chill] + " " + b.team.idle;
      var chill = { video: "Ich schaue ein Video, bis mein Team dran ist.", search: "Ich suche nur kurz was. Privat.", repo: "Ich stöbere in Code von anderen Leuten.",
                    series: "Nur noch diese Folge.", chat: "Ich kläre gerade das Mittagessen.", cards: "Ich lege Karten. Ehrlich gesagt verliere ich." }[b.chill] || "";
      return (st.active ? "Mein Team ist gleich dran. " + chill + " " : "") + b.team.idle;
    }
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
    // Figuren ausserhalb der Bühne lassen sich auch packen. Sonst gehen Klicks ungestört an die Seite.
    doc.addEventListener("pointerdown", function (e) {
      if (e.target === canvas || canvas.offsetParent === null) return;
      var pt = point(e), b = null;
      bots.forEach(function (o) { var bx = o.box; if (o.mode !== "sit" && bx && pt.x >= bx[0] && pt.x <= bx[0] + bx[2] && pt.y >= bx[1] && pt.y <= bx[1] + bx[3]) b = o; });
      if (!b) return;
      e.preventDefault(); e.stopPropagation(); st.missed = false;
      pick(b, pt.x, pt.y);
      try { canvas.setPointerCapture(e.pointerId); } catch (err) { /* ohne Capture geht es auch */ }
      if (still) draw();
    }, true);
    canvas.addEventListener("pointermove", function (e) {
      var pt = point(e), b = st.held;
      if (b) {
        var now = root.performance.now(), prev = st.samples[st.samples.length - 1];
        if (prev && now > prev.t) b.pvx = b.pvx * 0.6 + ((pt.x - prev.x) / ((now - prev.t) / 1000)) * 0.4;
        st.samples.push({ t: now, x: pt.x, y: pt.y }); if (st.samples.length > 14) st.samples.shift();
        if (Math.abs(pt.x - b.start.x) + Math.abs(pt.y - b.start.y) > 5) b.moved = true;
        var bd = bounds();
        b.pos.x = clamp(pt.x + b.grab.x, bd.l + 18, bd.r - 18); b.pos.y = clamp(pt.y + b.grab.y, bd.t + 30, bd.b - 40);     // überall hin, auch aus der Bühne hinaus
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
      var soft = st.rules && !rec.manual && root.ECEngine && root.ECEngine.hostingPanel(rec.ports, st.rules) ? st.rules.hosting.ports : {};     // Shared Hosting: milder
      (rec.ports || []).forEach(function (p) { var pr = ports[String(p)], v = pr ? SEV.indexOf(soft[String(p)] || pr.severity) : -1; if (v > s) { s = v; port = p; } });
      if ((rec.vulns || []).length) s = Math.max(s, 2);
      return { sev: SEV[Math.max(0, s)], port: s >= 3 ? port : null };
    }
    function setStep(phase) {
      var prev = st.phase, seen = false;
      if (prev && st.steps[prev] && st.steps[prev].state === "run") { st.steps[prev] = { state: "done", at: st.t }; teamDone(teamOf(prev), prev); }
      st.phase = phase;
      if (!phase) return;
      STEPS.forEach(function (sp) {                        // übersprungene Schritte (per Option abgeschaltet) als solche zeigen
        if (sp[0] === phase) seen = true;
        else if (!seen && !st.steps[sp[0]]) st.steps[sp[0]] = { state: "skip", at: st.t };
      });
      st.steps[phase] = { state: "run", at: st.t };
      var team = teamOf(phase);
      if (team && !still) bots.forEach(function (b) { if (b.team === team && b.mode === "sit") { b.flick = 0.18; b.act = null; } });   // zurück an die Arbeit
    }
    function begin(domain, rules) {
      st.active = true; st.phase = null; st.domain = domain; st.rules = rules || null; st.hosts = 0; st.pings = []; st.byIp = {}; st.hostOf = {}; st.perCc = {};
      st.steps = {}; st.stats = {}; st.feeds = {}; st.teamDone = {}; st.toasts = []; st.fin = null; st.fx = [];
      bots.forEach(function (b) { b.turn = 0; });
      setStep("dns"); retarget(); changed(state()); if (still) draw();
    }
    function on(type, data) {
      if (type === "phase") setStep(data);
      else if (type === "feed" && data) {
        var team = teamOf(data.phase);
        if (team) {
          var f = st.feeds[team.id] = (st.feeds[team.id] || []).concat((data.lines || []).map(function (l) { return String(l).slice(0, 60); }));
          if (f.length > 60) st.feeds[team.id] = f.slice(-60);
        }
      } else if (type === "stat" && data) st.stats[data.phase] = String(data.text || "").slice(0, 30);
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
    // Abschluss. summary: { grade, score, text, domain, quick, findings }. Das Versprechen löst sich nach dem Finale oder beim ersten Klick.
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
        var done = false, timer = root.setTimeout(finish, summary.quick ? 1700 : 3400);
        function finish() { if (done) return; done = true; root.clearTimeout(timer); if (st.fin) st.fin.skip = null; res(); }
        st.fin = { t: 0, grade: summary.grade || null, score: summary.score || 0, text: summary.text || "", domain: summary.domain || st.domain, good: good,
                   findings: summary.findings || 0, stamped: false, skip: finish };
      });
    }
    function gate() { return st.paused && st.active ? new Promise(function (res) { waiters.push(res); }) : Promise.resolve(); }
    function state() {
      return { active: st.active, paused: st.paused, turbo: st.turbo, phase: st.phase, hosts: st.hosts, pings: st.pings.length, zoom: st.target.z,
               countries: Object.keys(st.pings.reduce(function (a, p) { a[p.cc] = 1; return a; }, {})).length,
               steps: STEPS.map(function (sp) { return (st.steps[sp[0]] || {}).state || "open"; }), finale: st.fin ? { grade: st.fin.grade, good: st.fin.good } : null,
               feeds: Object.keys(st.feeds).reduce(function (a, k) { a[k] = st.feeds[k].length; return a; }, {}), stats: st.stats,
               lifted: st.lift ? st.lift.i : null, held: st.held ? st.held.i : null,
               bots: bots.map(function (b) { var h = b.mode === "sit" ? seatHead(b) : b.pos;
                 return { i: b.i, name: b.name, team: b.team.id, row: b.row, mode: b.mode, lazy: !!b.lazy, x: h.x, y: h.y, screen: screenMode(b), turned: b.turn > 0.5 }; }) };
    }

    size();
    if (root.ResizeObserver) {
      var lastW = st.w, lastH = root.innerHeight;
      var check = function () {
        var w = canvas.clientWidth, h = root.innerHeight;
        if (w && (Math.abs(w - lastW) > 1 || st.wide && Math.abs(h - lastH) > 1)) { lastW = w; lastH = h; size(); }
      };
      new root.ResizeObserver(check).observe(canvas.parentNode); root.addEventListener("resize", check);
    } else root.addEventListener("resize", size);
    if (still) draw(); else root.requestAnimationFrame(frame);
    return { begin: begin, on: on, end: end, gate: gate, turbo: function () { return st.turbo; }, state: state, close: close };
  }

  root.ECStage = { create: create };
})(typeof self !== "undefined" ? self : this);
