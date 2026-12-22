/* Website-Icons der geprüften Domains. render.js setzt nur leere Platzhalter <span class="fav" data-fav="domain">,
 * gefüllt werden sie hier und nur auf der Seite selbst: gespeicherte Reports laden nichts nach.
 * Das Icon kommt vom Favicon-Dienst von Google, nie von der geprüften Website. So bleibt die Prüfung passiv,
 * und kein neuer Dienst erfährt Namen, denn dns.google kennt sie bereits.
 */
(function (root) {
  "use strict";
  var SRC = "https://t1.gstatic.com/faviconV2?client=SOCIAL&type=FAVICON&fallback_opts=TYPE,SIZE,URL&size=64&url=https://";
  var known = {};      // Domain -> true (Icon da) oder false (keines), damit beim Neuzeichnen nichts flackert

  function fill(box, on) {
    box.querySelectorAll("[data-fav]:empty").forEach(function (n) {
      var d = n.getAttribute("data-fav");
      if (!root.ECCollect.HOST_RE.test(d)) return;
      n.innerHTML = root.ECRender.icon("dns");        // Weltkugel, bis das Icon da ist oder wenn es keines gibt
      if (!on() || known[d] === false) return;
      var img = new Image();
      img.alt = ""; img.decoding = "async"; img.loading = "lazy"; img.referrerPolicy = "no-referrer";      // lazy: Icons in geschlossenen Reitern laden erst beim Öffnen
      img.onload = function () {
        known[d] = img.naturalWidth > 16;             // unbekannte Domains: der Dienst liefert eine 16 Pixel kleine Standard-Weltkugel
        if (known[d]) n.classList.add("on"); else img.remove();
      };
      img.onerror = function () { known[d] = false; img.remove(); };
      if (known[d]) n.classList.add("on");
      img.src = SRC + encodeURIComponent(d);
      n.appendChild(img);
    });
  }
  // Beobachtet einen Bereich und füllt jeden neuen Platzhalter, egal wer ihn zeichnet
  function watch(box, on) {
    new MutationObserver(function () { fill(box, on); }).observe(box, { childList: true, subtree: true });
    fill(box, on);
  }
  // Nach dem Umschalten der Option: alles leeren, die Beobachter füllen neu
  function refresh() {
    document.querySelectorAll("[data-fav]").forEach(function (n) { n.classList.remove("on"); n.textContent = ""; });
  }
  root.ECFavicon = { watch: watch, refresh: refresh };
})(window);
