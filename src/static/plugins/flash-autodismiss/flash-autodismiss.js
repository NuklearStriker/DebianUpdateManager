/*
 * Fermeture automatique des messages flash (DUM)
 *
 * Chaque message portant la classe "flash-message" se ferme tout seul (avec le fondu de Bootstrap) :
 *   - après `data-delay` millisecondes (6000 par défaut) ;
 *   - ou plus tard si le message est long : 60 ms par caractère, pour laisser le temps de le lire ;
 *   - le minuteur est suspendu tant que la souris est sur le message, et repart quand elle le quitte.
 * Le bouton de fermeture manuel continue de fonctionner.
 *
 * Usage : balise script avec src=".../flash-autodismiss.js" et data-delay="6000", placée après bootstrap.bundle.min.js
 */
(function () {
	var script = document.currentScript;
	var baseDelay = parseInt(script && script.dataset.delay, 10) || 6000;

	function close(el) {
		if (!el.isConnected) { return; }
		if (window.bootstrap && window.bootstrap.Alert) {
			window.bootstrap.Alert.getOrCreateInstance(el).close();   // fondu, puis retrait du DOM
		} else {
			el.remove();
		}
	}

	function watch(el) {
		var delay = Math.max(baseDelay, (el.textContent || "").trim().length * 60);
		var timer = null;
		function start() { timer = setTimeout(function () { close(el); }, delay); }
		function stop() { clearTimeout(timer); }
		el.addEventListener("mouseenter", stop);
		el.addEventListener("mouseleave", function () { stop(); start(); });
		start();
	}

	function init() {
		Array.prototype.forEach.call(document.querySelectorAll(".flash-message"), watch);
	}

	if (document.readyState === "loading") {
		document.addEventListener("DOMContentLoaded", init);
	} else {
		init();
	}
})();
