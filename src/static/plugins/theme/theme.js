/*
 * Thèmes DUM
 *   <html data-theme-mode="light|dark|auto" data-accent="blue|violet|…" data-theme-user="1|0">
 *   Boutons : [data-theme-mode="…"] et [data-theme-accent="…"] ; data-theme-url = adresse d'enregistrement.
 * Le serveur fournit le thème de l'utilisateur ; hors connexion (page de login) le choix est gardé dans le navigateur.
 */
(function () {
	var root = document.documentElement, KEY = 'dum-theme';
	var media = window.matchMedia ? window.matchMedia('(prefers-color-scheme: dark)') : null;

	function resolve(mode) { return mode === 'auto' ? (media && media.matches ? 'dark' : 'light') : mode; }
	function apply(mode, accent) {
		root.setAttribute('data-theme-mode', mode);
		root.setAttribute('data-bs-theme', resolve(mode));
		root.setAttribute('data-accent', accent);
		var i, btns = document.querySelectorAll('[data-theme-mode]');
		for (i = 0; i < btns.length; i++) if (btns[i] !== root) btns[i].classList.toggle('active', btns[i].getAttribute('data-theme-mode') === mode);
		btns = document.querySelectorAll('[data-theme-accent]');
		for (i = 0; i < btns.length; i++) btns[i].classList.toggle('active', btns[i].getAttribute('data-theme-accent') === accent);
		window.dispatchEvent(new Event('dum-theme'));
	}
	function state() { return { mode: root.getAttribute('data-theme-mode') || 'light', accent: root.getAttribute('data-accent') || 'blue' }; }

	// Visiteur non connecté : on reprend le choix mémorisé dans le navigateur
	if (root.getAttribute('data-theme-user') !== '1') {
		try { var saved = JSON.parse(localStorage.getItem(KEY) || 'null'); if (saved && saved.mode && saved.accent) apply(saved.mode, saved.accent); } catch (e) {}
	}
	if (media && media.addEventListener) media.addEventListener('change', function () { var s = state(); if (s.mode === 'auto') apply(s.mode, s.accent); });

	function save(mode, accent) {
		try { localStorage.setItem(KEY, JSON.stringify({ mode: mode, accent: accent })); } catch (e) {}
		var url = root.getAttribute('data-theme-url');
		if (root.getAttribute('data-theme-user') === '1' && url) {
			var body = new URLSearchParams({ mode: mode, accent: accent });
			fetch(url, { method: 'POST', body: body, credentials: 'same-origin' }).catch(function () {});
		}
	}
	document.addEventListener('click', function (ev) {
		var el = ev.target.closest ? ev.target.closest('[data-theme-mode],[data-theme-accent]') : null;
		if (!el || el === root) return;
		var s = state();
		if (el.hasAttribute('data-theme-mode')) s.mode = el.getAttribute('data-theme-mode');
		if (el.hasAttribute('data-theme-accent')) s.accent = el.getAttribute('data-theme-accent');
		apply(s.mode, s.accent); save(s.mode, s.accent);
	});
	document.addEventListener('DOMContentLoaded', function () { var s = state(); apply(s.mode, s.accent); });
})();
