/*
 * Déconnexion automatique (DUM)
 *
 * Le serveur ferme la session après N secondes sans requête ; chaque page chargée repousse cette
 * échéance. Ce minuteur démarre donc au chargement de la page : à l'échéance, on recharge la page
 * et le serveur redirige vers /login avec le message d'expiration.
 *
 * Usage : <script src=".../session-timeout.js" data-timeout="{{ session_timeout_seconds }}"></script>
 */
(function () {
	var script = document.currentScript;
	var seconds = parseInt(script && script.dataset.timeout, 10);
	if (!seconds || seconds < 1) { return; }   // pas de durée fournie : on ne fait rien

	setTimeout(function () {
		window.location.assign(window.location.pathname);
	}, (seconds + 1) * 1000);
})();
