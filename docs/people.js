/* Die Analysten der Bühne: kleine Menschen mit Haut, Haaren, Kleidung und Gelenken. Jede Nummer sieht immer gleich aus.
   Reine Zeichenfunktionen ohne eigenen Zustand, stage.js sagt, wo jemand sitzt und was er tut.
   Masse in Figur-Einheiten: Kopf 14 breit und 18 hoch, ganze Person rund fünf Köpfe gross.
   Farben werden vorab zum Hintergrund hin abgedunkelt (dim) statt durchsichtig gezeichnet, sonst schienen Arme durch den Rücken. */
(function (root) {
  "use strict";
  var TAU = 6.2832, BACKDROP = "#081020";
  var FOOT = 79;                                      // Abstand Kopfmitte zu Sohle bei einer stehenden Person
  var SKIN = ["#f3cdb0", "#e6b48f", "#d29b72", "#b27a50", "#8a5a3a", "#63402b"];
  var HAIR = ["#1b1715", "#33241b", "#54371f", "#7c4a26", "#a5532b", "#c99a55", "#8f9099"];
  var CLOTH = { "#3ee6d2": ["#23958a", "#1b6f70"], "#a78bfa": ["#7a62c4", "#574691"], "#ff8a3d": ["#c4642c", "#934a26"], "#6aa8ff": ["#3f74bd", "#2f5590"] };
  var PLAIN = ["#cfd6e2", "#6f7b90", "#3f4c66", "#8b7d6b"], PANTS = ["#33496e", "#2a3142", "#6d6150", "#43474f"], SHOES = ["#dfe4ec", "#3b2f28", "#8d97a8"];
  var STYLES = ["crop", "part", "curly", "bun", "tail", "long", "bob", "buzz", "beanie", "crop", "long", "part"];

  function hash(s) { var h = 2166136261; for (var i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); } h ^= h >>> 15; h = Math.imul(h, 2246822519); h ^= h >>> 13; return (h >>> 0) / 4294967296; }
  function mix(a, b, k) {
    var x = parseInt(a.slice(1), 16), y = parseInt(b.slice(1), 16), out = 0;
    [16, 8, 0].forEach(function (n) { var p = x >> n & 255, q = y >> n & 255; out = out * 256 + Math.round(p + (q - p) * k); });
    return "#" + ("00000" + out.toString(16)).slice(-6);
  }
  // Aussehen einer Person. dim: 1 volle Farbe, kleiner blasser (hintere Reihen)
  function look(i, team, dim) {
    function pick(list, key) { return list[Math.floor(hash(key + i) * list.length)]; }
    function c(col) { return mix(BACKDROP, col, dim); }
    var skin = pick(SKIN, "skin"), dark = SKIN.indexOf(skin) >= 3, hair = dark ? HAIR[Math.floor(hash("hair" + i) * 3)] : pick(HAIR, "hair");
    var style = STYLES[Math.floor((i * 5 + hash("style" + i) * 3) % STYLES.length)], colored = hash("cloth" + i) < 0.62;
    var top = colored ? pick(CLOTH[team], "shade") : pick(PLAIN, "plain"), short = /crop|part|curly|buzz|beanie/.test(style);
    var pants = pick(PANTS, "pants"), shoe = pick(SHOES, "shoe");
    return { style: style, wear: pick(["hoodie", "shirt", "sweater", "tee", "hoodie"], "wear"), beard: short && hash("beard" + i) < 0.4, glasses: hash("glass" + i) < 0.3,
             headset: hash("head" + i) < 0.4 && style !== "bun" && style !== "beanie", build: 0.92 + hash("build" + i) * 0.16, badge: !colored,
             team: c(team), skin: c(skin), skinLo: c(mix(skin, "#3a1420", 0.28)), lip: c(mix(skin, "#8c2f3a", 0.5)), hair: c(hair), hairHi: c(mix(hair, "#ffffff", 0.2)), hairLo: c(mix(hair, "#000000", 0.35)),
             stubble: c(mix(skin, hair, 0.45)), top: c(top), topLo: c(mix(top, "#050a16", 0.38)), topHi: c(mix(top, "#ffffff", 0.16)), pants: c(pants), pantsLo: c(mix(pants, "#050a16", 0.4)),
             shoe: c(shoe), sole: c("#aeb7c6"), gear: c("#2b3650"), gearHi: c("#4a5a80"), white: c("#f4f6fa"), eye: c("#1c1512"), mug: c("#c9d6ee"), cap: c(CLOTH[team][0]), capLo: c(CLOTH[team][1]) };
  }

  // Ellbogen oder Knie: Gelenk zwischen zwei Punkten bei festen Längen. side bestimmt, auf welche Seite es ausweicht.
  function joint(x1, y1, x2, y2, l, side) {
    var dx = x2 - x1, dy = y2 - y1, d = Math.sqrt(dx * dx + dy * dy) || 0.01, h = Math.sqrt(Math.max(0, l * l - d * d / 4));
    return [(x1 + x2) / 2 - dy / d * h * side, (y1 + y2) / 2 + dx / d * h * side];
  }
  function line(ctx, pts, w, col) {
    ctx.strokeStyle = col; ctx.lineWidth = w; ctx.beginPath(); ctx.moveTo(pts[0], pts[1]);
    for (var i = 2; i < pts.length; i += 2) ctx.lineTo(pts[i], pts[i + 1]);
    ctx.stroke();
  }
  function oval(ctx, x, y, rx, ry, col, rot) { ctx.fillStyle = col; ctx.beginPath(); ctx.ellipse(x, y, rx, ry, rot || 0, 0, TAU); ctx.fill(); }
  // Arm von der Schulter über den Ellbogen zur Hand: a = [Schulter x, y, Ellbogen x, y, Hand x, y]
  // flat: die Hand liegt auf dem Tisch, der Unterarm zeigt von uns weg und wird darum schmaler
  function arm(ctx, L, a, far, flat) {
    var dx = a[4] - a[2], dy = a[5] - a[3], d = Math.sqrt(dx * dx + dy * dy) || 1, wx = a[4] - dx / d * 2.4, wy = a[5] - dy / d * 2.4, base = far ? L.topLo : L.top;
    ctx.lineCap = "round"; ctx.lineJoin = "round";
    if (flat) {
      var lo = L.wear === "tee" ? L.skinLo : L.topLo, hi = L.wear === "tee" ? L.skin : L.top;
      oval(ctx, a[4], a[5] - 0.6, 2.7, 1.7, L.skin); oval(ctx, a[4] - (a[4] > 0 ? 2 : -2), a[5], 1.3, 0.8, L.skinLo);
      ctx.fillStyle = lo; ctx.beginPath(); ctx.moveTo(a[2] - 3.2, a[3]); ctx.lineTo(a[4] - 2.3, a[5] + 0.6); ctx.lineTo(a[4] + 2.3, a[5] + 0.6); ctx.lineTo(a[2] + 3.2, a[3]); ctx.fill();
      ctx.fillStyle = mix(lo, hi, 0.55); ctx.beginPath(); ctx.moveTo(a[2] - 2.5, a[3]); ctx.lineTo(a[4] - 1.7, a[5] + 1.6); ctx.lineTo(a[4] + 1.7, a[5] + 1.6); ctx.lineTo(a[2] + 2.5, a[3]); ctx.fill();
      line(ctx, [a[0], a[1], a[2], a[3]], 6.4, L.topLo); line(ctx, [a[0], a[1], a[2], a[3]], 5.2, L.top);
      ctx.lineCap = "butt"; ctx.lineJoin = "miter"; return;
    }
    oval(ctx, a[4], a[5], 2.5, 3, far ? L.skinLo : L.skin, Math.atan2(dy, dx) + 1.57);
    if (L.wear === "tee") {
      line(ctx, [a[0], a[1], a[2], a[3], wx, wy], 4.4, L.skinLo); line(ctx, [a[0], a[1], a[2], a[3], wx, wy], 3.4, far ? L.skinLo : L.skin);
      var sx = a[0] + (a[2] - a[0]) * 0.6, sy = a[1] + (a[3] - a[1]) * 0.6;
      line(ctx, [a[0], a[1], sx, sy], 7, L.topLo); line(ctx, [a[0], a[1], sx, sy], 5.8, base);
    } else {
      line(ctx, [a[0], a[1], a[2], a[3], wx, wy], 6.4, L.topLo); line(ctx, [a[0], a[1], a[2], a[3], wx, wy], 5.2, base);
      ctx.lineCap = "butt"; line(ctx, [wx + dx / d * 1.2, wy + dy / d * 1.2, wx + dx / d * 2.4, wy + dy / d * 2.4], 4.8, L.topLo);      // Bündchen
    }
    ctx.lineCap = "butt"; ctx.lineJoin = "miter";
  }
  // Bein: Hüfte, Knie, Knöchel. toe: Richtung der Schuhspitze, 0 von vorne gesehen
  function leg(ctx, L, a, toe, far) {
    ctx.lineCap = "round"; ctx.lineJoin = "round";
    var x = a[4], y = a[5];
    ctx.fillStyle = L.sole; ctx.beginPath(); ctx.ellipse(x + toe * 2.6, y + 2.2, toe ? 5.2 : 3.6, 1.6, 0, 0, TAU); ctx.fill();
    ctx.fillStyle = L.shoe; ctx.beginPath(); ctx.ellipse(x + toe * 2.4, y + 0.8, toe ? 4.8 : 3.3, 2.3, 0, 0, TAU); ctx.fill();
    line(ctx, a, 7.4, L.pantsLo); line(ctx, a, 6.2, far ? L.pantsLo : L.pants);
    ctx.lineCap = "butt"; ctx.lineJoin = "miter";
  }
  function trunk(ctx, top, bottom, sh, waist) {
    ctx.beginPath(); ctx.moveTo(-3.8, top - 3);
    ctx.quadraticCurveTo(-4.4, top - 0.4, -sh + 3, top + 1); ctx.quadraticCurveTo(-sh - 0.6, top + 2, -sh, top + 7);
    ctx.quadraticCurveTo(-waist + 0.4, top + 14, -waist, bottom - 3); ctx.quadraticCurveTo(-waist, bottom, -waist + 2, bottom);
    ctx.lineTo(waist - 2, bottom); ctx.quadraticCurveTo(waist, bottom, waist, bottom - 3); ctx.quadraticCurveTo(waist - 0.4, top + 14, sh, top + 7);
    ctx.quadraticCurveTo(sh + 0.6, top + 2, sh - 3, top + 1); ctx.quadraticCurveTo(4.4, top - 0.4, 3.8, top - 3); ctx.closePath();
  }
  // Lichtkante vom Bildschirm auf den Schultern
  function shoulderLight(ctx, L, top, sh, glow, k) {
    ctx.globalAlpha = k; ctx.strokeStyle = glow; ctx.lineWidth = 1; ctx.beginPath();
    ctx.moveTo(-sh - 0.2, top + 5); ctx.quadraticCurveTo(-sh, top + 1.6, -sh + 3, top + 1); ctx.quadraticCurveTo(-5.4, top, -4.4, top - 1.6);
    ctx.moveTo(sh + 0.2, top + 5); ctx.quadraticCurveTo(sh, top + 1.6, sh - 3, top + 1); ctx.quadraticCurveTo(5.4, top, 4.4, top - 1.6);
    ctx.stroke(); ctx.globalAlpha = 1;
  }

  // ------------------------------------------------------------- Haare
  // Haarkappe um den Schädel: up Höhe, wide Breite, low wie weit hinunter
  function cap(ctx, up, wide, low, col, nape) {
    ctx.fillStyle = col; ctx.beginPath(); ctx.moveTo(-wide, 0); ctx.bezierCurveTo(-wide, -up * 0.75, -wide * 0.6, -up, 0, -up); ctx.bezierCurveTo(wide * 0.6, -up, wide, -up * 0.75, wide, 0);
    ctx.quadraticCurveTo(wide, low * 0.8, nape, low); ctx.lineTo(-nape, low); ctx.quadraticCurveTo(-wide, low * 0.8, -wide, 0); ctx.closePath(); ctx.fill();
  }
  function strands(ctx, col, list) {
    ctx.strokeStyle = col; ctx.lineWidth = 0.7; ctx.beginPath();
    list.forEach(function (s) { ctx.moveTo(s[0], s[1]); ctx.quadraticCurveTo(s[2], s[3], s[4], s[5]); }); ctx.stroke();
  }
  function curls(ctx, L, front) {
    for (var n = 0; n < 11; n++) { var a = Math.PI * (0.92 + n * 0.116), r = n % 2 ? 8 : 7.2; oval(ctx, Math.cos(a) * r, Math.sin(a) * r - 0.6, 3.1, 3.1, n % 3 ? L.hair : L.hairLo); }
    if (front) return;
    cap(ctx, 9, 8, 6, L.hair, 5);
    [[-4, -5], [1, -7], [5, -3], [-1, -2], [-5, 1], [3, 2], [-1, 4]].forEach(function (p) { ctx.strokeStyle = L.hairHi; ctx.lineWidth = 0.7; ctx.beginPath(); ctx.arc(p[0], p[1], 1.7, 3.4, 6); ctx.stroke(); });
  }
  function beanie(ctx, L, brim) {
    cap(ctx, 11, 8, brim, L.cap, 7.8);
    strands(ctx, L.capLo, [[-4, -8, -5, -4, -5, brim - 2], [0, -10, 0, -5, 0, brim - 2], [4, -8, 5, -4, 5, brim - 2]]);
    ctx.fillStyle = L.capLo; ctx.beginPath(); ctx.ellipse(0, brim - 0.6, 8.3, 2.2, 0, 0, TAU); ctx.fill();
  }
  // Hinterkopf. turn -1 bis 1: dreht den Kopf zur Seite, dann blitzt ein Stück Gesicht hervor. sway bewegt lange Haare.
  function backHead(ctx, L, p) {
    var t = p.turn || 0, sway = p.sway || 0;
    ctx.save(); ctx.translate(p.hx || 0, p.y); ctx.rotate(p.tilt || 0);
    oval(ctx, -7.2 + t * 2, 1, 1.7, 2.5, t > 0.2 ? L.skinLo : L.skin); oval(ctx, 7.2 + t * 2, 1, 1.7, 2.5, t < -0.2 ? L.skinLo : L.skin);
    oval(ctx, 0, 0, 7.2, 8.8, L.skinLo);
    if (Math.abs(t) > 0.2) {
      var d = t > 0 ? 1 : -1;
      oval(ctx, d * 2.4 * Math.abs(t), 1, 7, 7.8, L.skin);
      ctx.fillStyle = L.skin; ctx.beginPath(); ctx.moveTo(d * 8.4, -1); ctx.lineTo(d * 10.6 * Math.abs(t), 2); ctx.lineTo(d * 8.2, 3); ctx.fill();
      if (L.glasses) line(ctx, [d * 4, -1, d * 9.4, -1], 0.9, L.gear);
    }
    ctx.translate(-t * 1.6, 0);
    var s = L.style;
    if (s === "crop") { cap(ctx, 9.8, 7.6, 5.4, L.hair, 4.4); strands(ctx, L.hairHi, [[0, -7, -3.5, -5, -4.5, 0], [0.5, -7, 3.5, -5, 4.6, 0], [0, -6, 0.5, -3, 0, 1]]); }
    else if (s === "part") { cap(ctx, 10.8, 8.1, 6.2, L.hair, 5); strands(ctx, L.hairHi, [[3, -9.6, -3, -9, -6, -3], [3, -9.4, -1, -6, -3, 2], [3, -9.4, 5, -6, 5.6, 1]]); }
    else if (s === "curly") curls(ctx, L);
    else if (s === "bun") {
      cap(ctx, 9.6, 7.6, 5, L.hair, 3.4); strands(ctx, L.hairHi, [[-5.6, 2, -4, -5, -1, -8], [0, 4, 0, -2, 0, -7], [5.6, 2, 4, -5, 1, -8]]);
      oval(ctx, 0, -10.2, 4.3, 3.7, L.hairLo); oval(ctx, 0, -10.6, 3.7, 3.1, L.hair); strands(ctx, L.hairHi, [[-2.6, -10.8, 0, -13.2, 2.4, -11]]);
    } else if (s === "tail") {
      cap(ctx, 9.8, 7.7, 5, L.hair, 3.6); strands(ctx, L.hairHi, [[-5.8, 1, -4, -4, -1, -4.4], [5.8, 1, 4, -4, 1, -4.4]]);
      ctx.fillStyle = L.hairLo; ctx.beginPath(); ctx.moveTo(-2.2, -4); ctx.quadraticCurveTo(-4.8 + sway * 0.4, 6, -1.6 + sway, 17); ctx.quadraticCurveTo(0.6 + sway, 19, 2 + sway, 16); ctx.quadraticCurveTo(4.8 + sway * 0.4, 6, 2.2, -4); ctx.closePath(); ctx.fill();
      ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(-1.6, -4); ctx.quadraticCurveTo(-3.8 + sway * 0.4, 6, -1 + sway, 15.6); ctx.quadraticCurveTo(3 + sway * 0.4, 7, 1.6, -4); ctx.closePath(); ctx.fill();
      oval(ctx, 0, -4, 2.3, 1.3, L.team);
    } else if (s === "long") {
      ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(-8, 0); ctx.bezierCurveTo(-8, -7.6, -4.8, -10.2, 0, -10.2); ctx.bezierCurveTo(4.8, -10.2, 8, -7.6, 8, 0);
      ctx.quadraticCurveTo(8.2, 9, 9 + sway * 0.6, 17.4); ctx.quadraticCurveTo(4 + sway, 20.4, sway, 19); ctx.quadraticCurveTo(-4 + sway, 20.4, -9 + sway * 0.6, 17.4); ctx.quadraticCurveTo(-8.2, 9, -8, 0); ctx.fill();
      strands(ctx, L.hairHi, [[-1, -9, -6, -4, -6 + sway * 0.6, 15], [1, -9, 5.6, -4, 5.6 + sway * 0.6, 14], [0, -9, -2, 2, -2 + sway, 17]]); strands(ctx, L.hairLo, [[1, -7, 2.4, 3, 2 + sway, 18]]);
    } else if (s === "bob") {
      ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(-8.4, 1); ctx.bezierCurveTo(-8.6, -7.6, -5, -10.4, 0, -10.4); ctx.bezierCurveTo(5, -10.4, 8.6, -7.6, 8.4, 1);
      ctx.quadraticCurveTo(9, 6, 8, 8.2); ctx.quadraticCurveTo(0, 10.4, -8, 8.2); ctx.quadraticCurveTo(-9, 6, -8.4, 1); ctx.fill();
      strands(ctx, L.hairHi, [[-1, -9, -6, -4, -6, 7], [1, -9, 6, -4, 6, 7], [0, -9, -0.6, 0, -1, 8]]);
    } else if (s === "buzz") { oval(ctx, 0, -0.4, 7.2, 8.6, L.skin); cap(ctx, 9.2, 7.3, 3.6, L.stubble, 4.6); }
    else { cap(ctx, 9.4, 7.5, 5.6, L.hair, 4.4); beanie(ctx, L, 0.6); }
    // Bildschirmlicht streift die Haare
    ctx.globalAlpha = p.light; ctx.strokeStyle = p.glow; ctx.lineWidth = 0.9; ctx.beginPath(); ctx.ellipse(0, 0, 7.4, s === "bun" ? 9 : 9.6, 0, Math.PI * 1.08, Math.PI * 1.92); ctx.stroke(); ctx.globalAlpha = 1;
    if (L.headset) {
      ctx.strokeStyle = L.gear; ctx.lineWidth = 2.2; ctx.beginPath(); ctx.ellipse(0, 0, 9, 10.6, 0, Math.PI + 0.1, TAU - 0.1); ctx.stroke();
      ctx.strokeStyle = L.gearHi; ctx.lineWidth = 0.6; ctx.beginPath(); ctx.ellipse(0, 0, 9.6, 11.2, 0, Math.PI + 0.3, TAU - 0.3); ctx.stroke();
      oval(ctx, -8.8, 1, 2.2, 3.8, L.gear); oval(ctx, 8.8, 1, 2.2, 3.8, L.gear); oval(ctx, -9.4, 1, 0.9, 1.9, L.team); oval(ctx, 9.4, 1, 0.9, 1.9, L.team);
    }
    ctx.restore();
  }
  // Lange Haare fallen hinter die Schultern, darum kommen sie vor dem Oberkörper dran
  function hairBehind(ctx, L, x, y) {
    if (L.style !== "long" && L.style !== "bob") return;
    var low = L.style === "long" ? 19 : 8.6;
    ctx.save(); ctx.translate(x, y); ctx.fillStyle = L.hairLo; ctx.beginPath(); ctx.moveTo(-8.4, 0); ctx.bezierCurveTo(-8.6, -8, -5, -10.4, 0, -10.4); ctx.bezierCurveTo(5, -10.4, 8.6, -8, 8.4, 0);
    ctx.quadraticCurveTo(8.4, 8, 9.4, low); ctx.lineTo(-9.4, low); ctx.quadraticCurveTo(-8.4, 8, -8.4, 0); ctx.fill(); ctx.restore();
  }
  // Gesicht. eyes: open, shut, big, happy, dizzy. lookX verschiebt die Züge zur Seite (Dreiviertelansicht)
  function face(ctx, L, x, y, eyes, lookX, tilt) {
    var s = L.style, o = lookX || 0;
    ctx.save(); ctx.translate(x, y); ctx.rotate(tilt || 0);
    if (s === "curly") curls(ctx, L, true);
    else if (s === "bun") { oval(ctx, 0, -10.6, 4, 3.4, L.hair); strands(ctx, L.hairHi, [[-2.4, -11, 0, -13.2, 2.4, -11]]); }
    else if (s === "tail" && o) { ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(-o * 3, -5); ctx.quadraticCurveTo(-o * 8, -1, -o * 6.6, 11); ctx.quadraticCurveTo(-o * 3, 6, -o * 3, 0); ctx.fill(); }
    if (o <= 0.8) oval(ctx, 7.1 - o * 0.6, 0.8, 1.7, 2.4, L.skinLo);
    if (o >= -0.8) oval(ctx, -7.1 - o * 0.6, 0.8, 1.7, 2.4, L.skinLo);
    ctx.fillStyle = L.skin; ctx.beginPath(); ctx.moveTo(-7, -2); ctx.bezierCurveTo(-7.2, 4, -4.6, 8.9, 0, 8.9); ctx.bezierCurveTo(4.6, 8.9, 7.2, 4, 7, -2); ctx.bezierCurveTo(7, -11, -7, -11, -7, -2); ctx.fill();
    if (L.beard) {
      ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(-7, 0.6); ctx.bezierCurveTo(-7, 5, -4.6, 9.8, 0, 9.8); ctx.bezierCurveTo(4.6, 9.8, 7, 5, 7, 0.6); ctx.quadraticCurveTo(5.8 + o * 0.4, 3.6, 3.4 + o, 3.5); ctx.lineTo(-3.4 + o, 3.5); ctx.quadraticCurveTo(-5.8 + o * 0.4, 3.6, -7, 0.6); ctx.fill();
    }
    // Augen, Brauen, Nase, Mund
    var ex = 2.9, up = eyes === "big" ? 1 : 0;
    ctx.lineCap = "round";
    if (eyes === "shut" || eyes === "happy") {
      ctx.strokeStyle = L.eye; ctx.lineWidth = 0.9; ctx.beginPath();
      [-ex, ex].forEach(function (e) { if (eyes === "happy") { ctx.moveTo(e + o - 1.5, 0.4); ctx.quadraticCurveTo(e + o, -1.4, e + o + 1.5, 0.4); } else { ctx.moveTo(e + o - 1.5, -0.2); ctx.quadraticCurveTo(e + o, 0.9, e + o + 1.5, -0.2); } });
      ctx.stroke();
    } else if (eyes === "dizzy") {
      [-ex, ex].forEach(function (e, n) { oval(ctx, e + o, 0, 1.7, 1.3, L.white); oval(ctx, e + o + (n ? -0.6 : 0.6), n ? 0.4 : -0.3, 0.8, 0.8, L.eye); line(ctx, [e + o - 1.7, -0.9, e + o + 1.7, -0.9], 0.9, L.skinLo); });
    } else [-ex, ex].forEach(function (e) {
      oval(ctx, e + o, 0, 1.7, up ? 1.8 : 1.25, L.white); oval(ctx, e + o * 1.25, 0.1, up ? 0.8 : 0.95, up ? 0.8 : 1.05, L.eye);
      ctx.strokeStyle = L.eye; ctx.lineWidth = 0.6; ctx.beginPath(); ctx.ellipse(e + o, 0, 1.8, up ? 1.9 : 1.4, 0, Math.PI * 1.1, Math.PI * 1.9); ctx.stroke();
    });
    ctx.strokeStyle = L.hairLo; ctx.lineWidth = 0.9; ctx.beginPath();
    var by = -2.9 - up * 1.1, inner = eyes === "big" || eyes === "dizzy" ? -0.7 : 0.1;
    ctx.moveTo(-ex + o - 1.7, by); ctx.quadraticCurveTo(-ex + o, by - 0.7, -ex + o + 1.5, by + inner); ctx.moveTo(ex + o + 1.7, by); ctx.quadraticCurveTo(ex + o, by - 0.7, ex + o - 1.5, by + inner); ctx.stroke();
    ctx.strokeStyle = L.skinLo; ctx.lineWidth = 0.9; ctx.beginPath(); ctx.moveTo(o * 1.3, 0.8); ctx.quadraticCurveTo(o * 1.5 + (o < 0 ? -1.2 : 1.2), 2.6, o * 1.3 - 0.2, 2.8); ctx.stroke();
    if (eyes === "big") { oval(ctx, o, 5.7, 1.7, 1.9, L.eye); oval(ctx, o, 6.7, 1.1, 0.7, L.lip); }
    else if (eyes === "happy") { ctx.fillStyle = L.white; ctx.beginPath(); ctx.moveTo(o - 2.7, 4.5); ctx.quadraticCurveTo(o, 8, o + 2.7, 4.5); ctx.closePath(); ctx.fill(); ctx.strokeStyle = L.lip; ctx.lineWidth = 0.7; ctx.stroke(); }
    else { ctx.strokeStyle = L.lip; ctx.lineWidth = 1; ctx.beginPath(); ctx.moveTo(o - 1.9, 5.4); if (eyes === "dizzy") { ctx.lineTo(o - 0.6, 6.1); ctx.lineTo(o + 0.6, 5.2); ctx.lineTo(o + 1.9, 5.9); } else ctx.quadraticCurveTo(o, 6.3, o + 1.9, 5.3); ctx.stroke(); }
    ctx.lineCap = "butt";
    if (L.glasses) {
      ctx.strokeStyle = L.gear; ctx.lineWidth = 0.8; ctx.beginPath(); ctx.ellipse(-ex + o, 0.1, 2.4, 2.1, 0, 0, TAU); ctx.moveTo(ex + o + 2.4, 0.1); ctx.ellipse(ex + o, 0.1, 2.4, 2.1, 0, 0, TAU);
      ctx.moveTo(-0.5 + o, 0); ctx.lineTo(0.5 + o, 0); ctx.moveTo(-ex + o - 2.4, 0); ctx.lineTo(-7, -0.4); ctx.moveTo(ex + o + 2.4, 0); ctx.lineTo(7, -0.4); ctx.stroke();
    }
    // Haaransatz über der Stirn
    ctx.fillStyle = s === "buzz" ? L.stubble : L.hair;
    function fringe(pts) { ctx.beginPath(); ctx.moveTo(-7.5, 0.4); ctx.bezierCurveTo(-8.2, -8, -5, -10.2, 0, -10.2); ctx.bezierCurveTo(5, -10.2, 8.2, -8, 7.5, 0.4); pts.forEach(function (q) { ctx.quadraticCurveTo(q[0] + o * 0.5, q[1], q[2] + o * 0.5, q[3]); }); ctx.closePath(); ctx.fill(); }
    if (s === "crop") fringe([[6.8, -3, 5.6, -4.6], [0, -6.4, -5.6, -4.6], [-6.8, -3, -7.5, 0.4]]);
    else if (s === "part") { fringe([[6.8, -4, 4.4, -6.4], [0, -3.2, -6, -3.6], [-7, -2, -7.5, 0.4]]); oval(ctx, -1.6, -8.8, 5.6, 2.6, L.hair, -0.15); strands(ctx, L.hairHi, [[3.6, -8, -1, -8.6, -5, -5]]); }
    else if (s === "curly") { [-5.6, -2.8, 0, 2.8, 5.6].forEach(function (cx, n) { oval(ctx, cx, -7 + Math.abs(cx) * 0.35, 2.7, 2.5, n % 2 ? L.hairLo : L.hair); }); }
    else if (s === "bun" || s === "tail") { fringe([[6.6, -4, 4.6, -5.6], [0, -7.6, -4.6, -5.6], [-6.6, -4, -7.5, 0.4]]); strands(ctx, L.hairHi, [[-4.4, -6.4, -2, -9, 0, -9.4], [4.4, -6.4, 2, -9, 0, -9.4]]); }
    else if (s === "long") { fringe([[6.6, -4, 0.6, -7.6], [-6.6, -4, -7.5, 0.4]]); strands(ctx, L.hairHi, [[0.4, -8.6, 5, -7, 6.8, -1], [0.2, -8.6, -5, -7, -6.8, -1]]);
      [-1, 1].forEach(function (d) { ctx.fillStyle = L.hair; ctx.beginPath(); ctx.moveTo(d * 6.8, -4); ctx.quadraticCurveTo(d * 9.2, 3, d * 9, 11); ctx.quadraticCurveTo(d * 8.8, 16, d * 7.2, 18); ctx.quadraticCurveTo(d * 5.6, 13, d * 6.4, 7); ctx.quadraticCurveTo(d * 7, 2, d * 6.8, -4); ctx.fill(); }); }
    else if (s === "bob") { fringe([[6.8, -2, 5.6, -3], [0, -3.8, -5.6, -3], [-6.8, -2, -7.5, 0.4]]); strands(ctx, L.hairHi, [[-1, -9, -2.6, -6, -2.6, -4], [1.4, -9, 3, -6, 3, -4]]); }
    else if (s === "buzz") fringe([[6.8, -3, 5, -5.4], [0, -6.8, -5, -5.4], [-6.8, -3, -7.5, 0.4]]);
    else beanie(ctx, L, -3.6);
    if (L.headset) {
      ctx.strokeStyle = L.gear; ctx.lineWidth = 2; ctx.beginPath(); ctx.ellipse(0, 0, 8.6, 10.6, 0, Math.PI + 0.1, TAU - 0.1); ctx.stroke();
      if (o <= 0.8) oval(ctx, 8.3, 1, 1.9, 3.6, L.gear); if (o >= -0.8) oval(ctx, -8.3, 1, 1.9, 3.6, L.gear);
      if (o <= 0.8) oval(ctx, 8.8, 1, 0.8, 1.7, L.team); if (o >= -0.8) oval(ctx, -8.8, 1, 0.8, 1.7, L.team);
    }
    ctx.restore();
  }

  // ------------------------------------------------------------- Ganze Personen
  // Von hinten, sitzend. p: y Kopfmitte, top Schulterhöhe, hx, turn, tilt, sway, arms, flat (welche Hand auf dem Tisch liegt), glow, light, mug
  function back(ctx, L, p) {
    var sh = 12.6 * L.build, top = p.top;
    p.arms.forEach(function (a, n) { var d = n ? 1 : -1; arm(ctx, L, [d * (sh - 2.4), top + 3.6].concat(a), false, p.flat && p.flat[n]); });
    if (p.mug) { var m = p.arms[1]; ctx.fillStyle = L.mug; ctx.fillRect(m[2] - 2.6, m[3] - 5.4, 5.2, 6); ctx.strokeStyle = L.mug; ctx.lineWidth = 1; ctx.beginPath(); ctx.arc(m[2] + 3, m[3] - 2.4, 1.7, -1.4, 1.4); ctx.stroke(); }
    trunk(ctx, top, -9, sh, 10.4 * L.build); ctx.fillStyle = L.top; ctx.fill(); ctx.strokeStyle = p.hover ? L.white : L.topLo; ctx.lineWidth = p.hover ? 1.2 : 0.7; ctx.stroke();
    // Falten: Schulterblätter und Rückgrat
    strands(ctx, L.topLo, [[-sh + 3.4, top + 5, -sh + 4.6, top + 9, -sh + 3.6, top + 14], [sh - 3.4, top + 5, sh - 4.6, top + 9, sh - 3.6, top + 14], [0, top + 5, 0.6, top + 10, 0, top + 18]]);
    shoulderLight(ctx, L, top, sh, p.glow, p.light);
    // Hals mit Kragen
    ctx.fillStyle = L.skinLo; ctx.beginPath(); ctx.moveTo(-3.4 + (p.hx || 0) * 0.6, p.y + 5); ctx.lineTo(3.4 + (p.hx || 0) * 0.6, p.y + 5); ctx.lineTo(4, top + 0.6); ctx.quadraticCurveTo(0, top + 2, -4, top + 0.6); ctx.fill();
    if (L.wear === "hoodie") { oval(ctx, 0, top + 3, 8, 4.4, L.topLo); oval(ctx, 0, top + 2.3, 7, 3.4, L.top); ctx.strokeStyle = L.topHi; ctx.lineWidth = 0.7; ctx.beginPath(); ctx.arc(0, top - 2.4, 7.6, 0.7, 2.44); ctx.stroke(); }
    else if (L.wear === "shirt") { ctx.fillStyle = L.topHi; ctx.beginPath(); ctx.moveTo(-4.6, top - 2.6); ctx.quadraticCurveTo(0, top - 1, 4.6, top - 2.6); ctx.lineTo(5.4, top + 1); ctx.quadraticCurveTo(0, top + 3, -5.4, top + 1); ctx.closePath(); ctx.fill(); strands(ctx, L.topLo, [[-sh + 2, top + 6, 0, top + 7.4, sh - 2, top + 6]]); }
    else { ctx.strokeStyle = L.wear === "tee" ? L.topLo : L.topHi; ctx.lineWidth = L.wear === "tee" ? 0.9 : 1.7; ctx.beginPath(); ctx.moveTo(-4.3, top - 0.6); ctx.quadraticCurveTo(0, top + 2, 4.3, top - 0.6); ctx.stroke(); }
    if (L.badge) { ctx.strokeStyle = L.team; ctx.lineWidth = 1.1; ctx.beginPath(); ctx.moveTo(-5, top + 0.2); ctx.quadraticCurveTo(0, top + 2.4, 5, top + 0.2); ctx.stroke(); }
    backHead(ctx, L, p);
  }
  // Oberkörper von vorne. o: Dreiviertelansicht beim Gehen
  function chest(ctx, L, top, bottom, o, hover) {
    var sh = 12.6 * L.build * (o ? 0.8 : 1), wa = 9.6 * L.build * (o ? 0.86 : 1), mid = o * 1.6;
    trunk(ctx, top, bottom, sh, wa); ctx.fillStyle = L.top; ctx.fill(); ctx.strokeStyle = hover ? L.white : L.topLo; ctx.lineWidth = 0.7; ctx.stroke();
    ctx.fillStyle = L.skinLo; ctx.beginPath(); ctx.moveTo(-3.3, top - 6); ctx.lineTo(3.3, top - 6); ctx.lineTo(4 + mid * 0.3, top); ctx.quadraticCurveTo(mid, top + (L.wear === "tee" ? 4.6 : 3.4), -4 + mid * 0.3, top); ctx.fill();
    if (L.wear === "hoodie") {
      ctx.strokeStyle = L.topLo; ctx.lineWidth = 2.4; ctx.beginPath(); ctx.moveTo(-5.4, top - 1); ctx.quadraticCurveTo(mid, top + 7, 5.4, top - 1); ctx.stroke();
      line(ctx, [mid - 1.8, top + 4, mid - 2, top + 10], 0.8, L.white); line(ctx, [mid + 1.8, top + 4, mid + 2, top + 9], 0.8, L.white);
      ctx.strokeStyle = L.topLo; ctx.lineWidth = 0.8; ctx.beginPath(); ctx.moveTo(mid - 6, bottom - 3); ctx.lineTo(mid - 4.4, bottom - 9); ctx.lineTo(mid + 4.4, bottom - 9); ctx.lineTo(mid + 6, bottom - 3); ctx.stroke();
    } else if (L.wear === "shirt") {
      line(ctx, [mid, top + 3, mid, bottom - 1], 0.8, L.topLo);
      ctx.fillStyle = L.topHi; ctx.beginPath(); ctx.moveTo(-4.4, top - 2.4); ctx.lineTo(mid, top + 3.4); ctx.lineTo(-4.4 + mid, top + 5); ctx.lineTo(-6, top); ctx.closePath(); ctx.fill(); ctx.beginPath(); ctx.moveTo(4.4, top - 2.4); ctx.lineTo(mid, top + 3.4); ctx.lineTo(4.4 + mid, top + 5); ctx.lineTo(6, top); ctx.closePath(); ctx.fill();
      for (var n = 0; n < 4; n++) oval(ctx, mid, top + 7 + n * 5, 0.6, 0.6, L.topLo);
    } else { ctx.strokeStyle = L.wear === "tee" ? L.topLo : L.topHi; ctx.lineWidth = L.wear === "tee" ? 0.8 : 1.6; ctx.beginPath(); ctx.moveTo(-4.4, top - 0.6); ctx.quadraticCurveTo(mid, top + (L.wear === "tee" ? 5 : 4), 4.4, top - 0.6); ctx.stroke(); }
    if (L.badge) { line(ctx, [-4.6, top + 0.4, mid, top + 13], 0.9, L.team); line(ctx, [4.6, top + 0.4, mid, top + 13], 0.9, L.team); ctx.fillStyle = L.white; ctx.fillRect(mid - 2.2, top + 12.6, 4.4, 5.4); ctx.fillStyle = L.team; ctx.fillRect(mid - 2.2, top + 12.6, 4.4, 1.6); }
  }
  // Von vorne auf dem Stuhl. p: y, eyes, hands [[x, y], [x, y]], palm: linke Hand liegt auf dem Gesicht
  function facing(ctx, L, p) {
    var sh = 12.6 * L.build - 2.4, top = -40;
    [-1, 1].forEach(function (d) { leg(ctx, L, [d * 4.4, -13, d * 6.6, -9, d * 6.2, 1], 0); });
    [-1, 1].forEach(function (d) { ctx.lineCap = "round"; line(ctx, [d * 4.6, -13.4, d * 6.4, -9.6], 7.4, L.pants); ctx.lineCap = "butt"; });
    var arms = p.hands.map(function (h, n) { var d = n ? 1 : -1, j = joint(d * sh, top + 4, h[0], h[1], 15.4, d); return [d * sh, top + 4, j[0], j[1], h[0], h[1]]; });
    if (p.palm) arm(ctx, L, arms[1]);
    hairBehind(ctx, L, 0, p.y);
    chest(ctx, L, top, -12, 0);
    if (!p.palm) arms.forEach(function (a) { arm(ctx, L, a); });
    face(ctx, L, 0, p.y, p.eyes, 0, p.tilt);
    if (p.palm) arm(ctx, L, arms[0]);
  }
  // Frei im Raum, Kopfmitte im Ursprung. p: mode (air, walk, dazed), t Bewegungszeit, wig wie stark er zappelt, dir, step, crouch 0 bis 1
  function free(ctx, L, p) {
    var sh = 12.6 * L.build - 2.4, down = p.mode === "dazed" ? 34 * p.crouch : 0, hip = 39 + down, top = 13 + down, o = p.mode === "walk" ? p.dir : 0;
    if (p.mode === "walk") {
      // Gehen: Standbein gestreckt, Spielbein mit gebeugtem Knie, Arme schwingen entgegengesetzt
      var step = function (ph) { var s = Math.sin(ph), up = Math.max(0, Math.cos(ph)) * 5, x = s * 11 * o, y = FOOT - 3 - up, k = joint(o * 0.5, hip, x, y, 19, -o); return [o * 0.5, hip, k[0], k[1], x, y]; };
      var swing = function (ph, d) { var x = Math.sin(ph) * 10 * o, e = joint(d, top + 4, x + o * 2, top + 25 - Math.abs(Math.sin(ph)) * 2, 13, o); return [d, top + 4, e[0], e[1], x + o * 2, top + 25 - Math.abs(Math.sin(ph)) * 2]; };
      ctx.translate(0, -Math.abs(Math.cos(p.step)) * 1.2);
      arm(ctx, L, swing(p.step, o * 4), true); leg(ctx, L, step(p.step + Math.PI), o, true); leg(ctx, L, step(p.step), o);
      hairBehind(ctx, L, o * 0.6, 0); chest(ctx, L, top, hip + 3, o, p.hover); arm(ctx, L, swing(p.step + Math.PI, -o * 4)); face(ctx, L, o * 0.6, 0, "open", o * 1.7, o * 0.03);
      return;
    }
    var legs, hands, w = p.wig, t = p.t;
    var c = p.mode === "dazed" ? p.crouch : 0, sides = [-1, 1];
    if (p.mode === "dazed") {                          // sitzt auf dem Boden, Knie angezogen, Hände aufgestützt
      legs = sides.map(function (d) { return [d * 4.2, hip - 1, d * (4.6 + 4.4 * c), hip + 18 * (1 - c) - 11 * c, d * (4.4 + 5 * c), FOOT - 3]; });
      hands = sides.map(function (d) { return [d * (14 + 5 * c), Math.min(FOOT - 2, top + 26)]; });
    } else {
      // Von vorne gesehen verkürzt sich ein gebeugtes Bein, das Knie weicht nur wenig zur Seite
      legs = sides.map(function (d, n) { var a = t + n * 3.1, x = d * 4.8 + Math.sin(a) * 5 * w, y = hip + 37 - (1 + Math.cos(a)) * 7 * w; return [d * 4.2, hip, (d * 4.2 + x) / 2 + d * (0.8 + 3.4 * w), (hip + y) / 2 - 1, x, y]; });
      hands = sides.map(function (d, n) { var a = t * 0.8 + n * 2.4; return w < 0.6 ? [d * (19 + Math.cos(a) * 1.5), top + 25 + Math.sin(a) * 2] : [d * (15 + 6 * w + Math.cos(a) * 2 * w), top + 27 - 34 * w + Math.sin(a) * 7 * w]; });
    }
    var drawLegs = function () { legs.forEach(function (l) { leg(ctx, L, l, 0); }); };
    if (c < 0.5) drawLegs();
    hairBehind(ctx, L, 0, down); chest(ctx, L, top, hip + 3, 0, p.hover);
    hands.forEach(function (h, n) { var d = n ? 1 : -1, e = joint(d * sh, top + 4, h[0], h[1], w < 0.6 ? 12.6 : 14, w < 0.6 ? -d : d); arm(ctx, L, [d * sh, top + 4, e[0], e[1], h[0], h[1]]); });
    if (c >= 0.5) drawLegs();
    face(ctx, L, 0, down, p.eyes, 0, p.mode === "dazed" ? Math.sin(t * 0.3) * 0.12 : 0);
  }

  root.ECPeople = { look: look, back: back, facing: facing, free: free, mix: mix, FOOT: FOOT, BACKDROP: BACKDROP };
})(typeof self !== "undefined" ? self : this);
