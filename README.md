# DUM – Debian Update Manager

Application web pour suivre et mettre à jour les paquets d'un parc de serveurs Debian/Ubuntu, **sans agent** :
DUM se connecte en SSH (paramiko) à chaque serveur et exécute `apt` via un compte dédié (`dum_agent`) aux droits `sudo` strictement limités.

Stack : Flask, SQLAlchemy/SQLite, Flask-Login, gunicorn, AdminLTE 4 / Bootstrap 5.3, Docker.

## Fonctionnalités

- **Tableau de bord** : état du parc, mises à jour disponibles (dont sécurité), redémarrages requis, dernières opérations.
- **Systèmes** : ajout d'un serveur (enregistrement automatique du compte `dum_agent` et de sa clé SSH), détails (OS, uptime, noyau…), paquets installés, paquets inutilisés, sources APT.
- **Paquets** : vue globale et groupée par paquet sur tout le parc, recherche, filtre « mettables à jour ».
- **Mises à jour** : par système, par paquet ou en masse, avec confirmation, suivi en direct et journal.
- **Gestion de paquets** : installation / suppression sur plusieurs systèmes.
- **Autoremove** : détection des paquets inutilisés et exécution de `apt autoremove`.
- **Mise à niveau complète** : `apt dist-upgrade` sur une sélection de systèmes, avec aperçu par simulation (paquets mis à jour, nouveaux, supprimés, retenus) ; les systèmes dont des paquets seraient supprimés doivent être cochés explicitement.
- **Services** (onglet d'un système) : liste des services systemd avec leur état, recherche et filtre (actifs / inactifs / en échec), `status`, démarrer, arrêter, redémarrer, recharger (`reload`).
- **Redémarrage** des serveurs depuis l'interface.
- **Sources APT** : édition des fichiers de `/etc/apt/sources.list.d/` et modèles de sources déployables sur plusieurs systèmes.
- **Administration** : utilisateurs (admin / lecture), page **Configuration** (tous les réglages sans toucher au Docker).
- **Thèmes** clair / sombre / auto et couleurs d'accent, **multilingue** (fr, en, extensible).

> ⚠️ **Avant le premier démarrage**, créez les deux clés sur l'hôte (voir « Les clés ») : sans elles, DUM refuse de démarrer.

## Les clés (obligatoires)

DUM a besoin de deux clés, **lues uniquement dans des fichiers hors du volume `data/`**. Il n'y a ni génération automatique, ni
variable d'environnement : si un fichier manque ou est illisible, DUM refuse de démarrer avec un message explicite.

| Fichier sur l'hôte | Rôle |
|---|---|
| `/etc/dum/dum_secret_key` | `SECRET_KEY` : signature des sessions et des jetons CSRF |
| `/etc/dum/dum_fernet_key` | `DUM_FERNET_KEY` : chiffrement des clés SSH et du mot de passe NVD stockés en base |

```bash
# Sur l'hôte, une seule fois, AVANT « docker compose up »
sudo install -d -m 750 -g 10001 /etc/dum
python3 -c "import os,base64; print(base64.urlsafe_b64encode(os.urandom(32)).decode(), end='')" | sudo tee /etc/dum/dum_fernet_key >/dev/null
python3 -c "import secrets; print(secrets.token_urlsafe(48), end='')"                            | sudo tee /etc/dum/dum_secret_key >/dev/null
sudo chgrp 10001 /etc/dum/dum_*_key && sudo chmod 640 /etc/dum/dum_*_key
```
`docker-compose.yml` les monte comme secrets (`/run/secrets/…`) dans le site **et** le worker. Les fichiers doivent être lisibles par
l'utilisateur du conteneur (groupe 10001, d'où `chgrp 10001` + `640`) : en `600 root`, DUM s'arrête avec « accès refusé ».
Sans Docker, DUM lit directement `/etc/dum/`.

> ⚠️ Perdre `dum_fernet_key` rend les clés SSH enregistrées définitivement illisibles : sauvegardez ces deux fichiers, séparément de `data/`.

**Migration d'une installation existante** : reprendre les valeurs actuelles de `data/secrets.json` (ou des variables du compose) pour
remplir les deux fichiers ci-dessus (sinon les clés SSH enregistrées deviennent illisibles), redémarrer, vérifier que tout
fonctionne, puis **supprimer `data/secrets.json`** (DUM ne le lit plus).

**Restreindre la clé SSH de dum_agent** (Configuration > Connexions SSH > « Restreindre la clé SSH de dum_agent à ») :
- Les options `no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty` sont toujours posées devant la clé.
- Valeur `auto` (recommandé) : la clé n'est acceptée que depuis l'adresse IP de DUM telle que le serveur la voit
  (`from="IP"`). Avec Docker, c'est l'IP de l'hôte. Une liste explicite est possible (`10.0.0.5,192.168.1.0/24`).
- S'applique aux nouveaux serveurs, et aux serveurs existants à la prochaine autorisation (boutons « Autoriser… »,
  mot de passe admin du serveur demandé une fois). DUM vérifie ensuite que la clé fonctionne encore et le signale sinon.
- Si l'IP de DUM change, les serveurs refusent la clé : changer le réglage puis refaire l'autorisation sur chaque serveur.

## Démarrage rapide (Docker)

```bash
git clone https://github.com/NuklearStriker/DebianUpdateManager.git dum && cd dum
docker compose up -d --build
```

Puis ouvrir `http://<hote>:5000`.

Au **premier démarrage**, sont créés automatiquement :
- la base SQLite `data/app.db` ;
- l'utilisateur **`admin`** avec le mot de passe par défaut **`AdminSecure123!`**.

> ⚠️ **Changez ce mot de passe dès la première connexion** (Administration > Utilisateurs).

Le `docker-compose.yml` lance deux services partageant le dossier `./data` :
- `dum` : le site (gunicorn) ;
- `dum-worker` : exécute les vérifications périodiques et les opérations en file d'attente.

## Sauvegarde

Deux choses à sauvegarder, **séparément** :

| Quoi | Comment |
|---|---|
| La base (`app.db`) | sauvegarde à chaud, cohérente même pendant que le site écrit : voir ci-dessous |
| Les clés (`/etc/dum/dum_*_key`) | copie séparée de la base, voir « Les clés » |

> ⚠️ Sans `DUM_FERNET_KEY` (`/etc/dum/dum_fernet_key`), les clés SSH et mots de passe stockés en base sont **définitivement illisibles**.
> Ne versionnez jamais les fichiers de clés. Ne copiez pas `app.db` à la main pendant que DUM tourne : sans les fichiers
> `-wal` et `-shm` la copie peut être incohérente.

```bash
docker compose exec -T dum python dum_backup.py            # crée data/backups/app-AAAAMMJJ-HHMMSS.db
docker compose exec -T dum python dum_backup.py --keep 14  # nombre de copies conservées (7 par défaut)
```

La copie est faite avec l'API de sauvegarde en ligne de SQLite puis vérifiée (`integrity_check`). Exemple de tâche cron (hôte), tous les jours à 2 h 30 :

```
30 2 * * *  cd /opt/dum && docker compose exec -T dum python dum_backup.py >> /var/log/dum-backup.log 2>&1
```

Récupérez ensuite `data/backups/` avec votre outil de sauvegarde habituel.

**Restauration** : `docker compose down`, remplacer `data/app.db` par la copie choisie, supprimer `data/app.db-wal` et `data/app.db-shm`,
remettre les clés d'origine, puis `docker compose up -d`.

## Exploitation Docker

- **Utilisateur sans privilège** : l'image démarre en root le temps de préparer `data/` (`entrypoint.sh` : droits sur le volume,
  lecture des secrets `*_FILE`), puis site et worker tournent sous l'utilisateur `dum` (uid 10001). Un volume `data/` créé par une
  version précédente (root) est corrigé automatiquement au premier démarrage.
- **Sondes de santé** : `docker ps` affiche `healthy` / `unhealthy`. Site : `GET /healthz` (sans authentification, ne renvoie que `ok`).
  Worker : fichier `data/worker.heartbeat` touché toutes les 30 s ; défaillant au-delà de 15 min (`WORKER_HEALTH_MAX_AGE`, en secondes).
  Le worker ne démarre qu'une fois le site « healthy ».
- **Limites** : logs Docker en rotation (3 × 10 Mo) et `restart: unless-stopped` — à adapter dans `docker-compose.yml`.
- **Historique** : le worker supprime les opérations terminées depuis plus de 90 jours (réglable dans Configuration → Historique, 0 = jamais).
  Les journaux `data/logs/` ont leur propre rotation. Pour rendre au disque l'espace libéré par une grosse purge, arrêtez DUM puis lancez
  `sqlite3 data/app.db VACUUM`.

## Variables d'environnement (toutes facultatives)

| Variable | Défaut | Description |
|---|---|---|
| `AGENT_KEY_FROM` | vide | Valeur initiale de la restriction `from=` de la clé SSH (`auto`, IP, réseau) |
| `LOG_DIR` | `<dossier de la base>/logs` | Dossier des journaux |
| `DATABASE_PATH` | `app.db` (`/app/data/app.db` en Docker) | Emplacement de la base |
| `ADMIN_DEFAULT_USER` | `admin` | Nom de l'admin créé au premier démarrage |
| `ADMIN_DEFAULT_PASSWORD` | `AdminSecure123!` | Mot de passe initial. Non défini : le mot de passe par défaut est utilisé et **son changement est imposé** à la première connexion |
| `ADMIN_DEFAULT_PASSWORD_FILE` | — | Idem, lu dans un fichier (secret Docker) |
| `DUM_PROXY_HOPS` | `0` | Nombre de reverse proxies devant DUM (1 pour nginx/Traefik) : l'IP réelle du client est alors lue dans `X-Forwarded-For` |
| `ADMIN_DEFAULT_EMAIL` | `admin@localhost` | E-mail initial |
| `SESSION_TIMEOUT_MINUTES` | `30` | Déconnexion après inactivité |
| `SESSION_COOKIE_SECURE` | `0` | `1` si le site est servi en HTTPS |
| `CHECK_TICK_SECONDS` / `JOB_TICK_SECONDS` | `30` / `2` | Cadence interne du worker |

Les autres réglages (fréquence des vérifications, parallélisme, thème et langue par défaut…) se modifient dans
**Administration > Configuration**, sans redémarrage.

## Ajouter un serveur

Depuis **Systèmes > Ajouter**, renseignez l'hôte, le port SSH et un compte disposant de `sudo` (utilisé **une seule fois**, jamais stocké).
DUM crée alors :
- l'utilisateur `dum_agent` avec une clé SSH dédiée (clé privée chiffrée par `DUM_FERNET_KEY`) ;
- `/etc/sudoers.d/dum_agent` n'autorisant que : `apt-get` / `apt`, et `systemctl reboot`, `systemctl start|stop|restart|reload <nom>.service` (nom simple uniquement : ni option, ni chemin, ni plusieurs services) et l'écriture dans `/etc/apt/sources.list.d/*.list|*.sources`.

Les droits sont posés à l'intégration du serveur. Si une version de DUM ajoute de nouveaux droits, un bandeau « Droits incomplets » apparaît sur la page du système ; le menu Actions → « Mettre à jour les droits » les réapplique en une fois (mot de passe admin du serveur demandé, jamais conservé). Supprimer un système retire le compte et le sudoers du serveur.

Prérequis côté serveur : Debian/Ubuntu, `sudo`, `openssh-server`.

## Journalisation

Deux journaux, écrits dans `data/logs/` (donc dans le volume, à côté de la base) :

| Fichier | Contenu |
|---|---|
| `dum.log` | site : connexions (réussies et échouées), déconnexions, création / modification / suppression d'utilisateurs, de systèmes et de templates, modifications de la configuration (ancienne -> nouvelle valeur), toute action POST (utilisateur, IP, page, systèmes concernés), opérations planifiées (une ligne par système), résultats de vérification, erreurs |
| `worker.log` | worker : démarrage / arrêt, vérifications périodiques, début et fin de chaque opération (durée, demandeur, échec), purge de l'historique, erreurs |

Exemple :
```
2026-11-19 12:04:02 INFO    dum.audit : connexion | user=admin ip=172.18.0.1
2026-11-19 12:04:02 INFO    dum.audit : opération planifiée | job=42 kind=upgrade_all system=srv-web01 by=admin
2026-11-19 12:04:31 INFO    dum.worker : Tâche #42 sur srv-web01 terminée en 29 s (upgrade_all)
```

Tout se règle dans **Administration > Configuration > Journalisation**, sans redémarrage (site : immédiat, worker : sous 30 s) :
niveau de chaque journal (DEBUG = + chaque page consultée, INFO, WARNING, ERROR), format texte ou JSON, taille maximale
d'un fichier, nombre de fichiers conservés (rotation `dum.log.1`, `.2`…), écriture sur la sortie standard (`docker logs`),
activation des fichiers. Le dossier peut être changé avec la variable `LOG_DIR`.

Aucun mot de passe, clé ni contenu de formulaire n'est journalisé. Seule la saisie du champ « utilisateur » d'une connexion
échouée apparaît, ce qui permet de repérer les tentatives. Les messages sont toujours en français, quelle que soit la langue de l'interface.

## Services systemd

L'onglet **Services** d'un système liste tous les services (état, démarrage automatique) lus en direct, sans sudo.
Les administrateurs peuvent afficher le statut (`systemctl status`), démarrer, arrêter ou redémarrer un service ; chaque action est journalisée.
Les services critiques (`ssh`, `dbus`, réseau, `systemd-logind`, `systemd-journald`, `systemd-udevd`) ne peuvent pas être arrêtés ;
`ssh` peut être redémarré, et tout service peut être rechargé (`reload` ne coupe rien). Les serveurs déjà enregistrés doivent être autorisés une fois (bouton « Autoriser la gestion des services »).
Avec un sudo antérieur à 1.9.10 (Debian 11), seuls les services existant au moment de l'autorisation sont couverts : refaire l'autorisation après l'installation d'un nouveau service.

## Langues

Les textes sont dans `translations/<code>.json` ; le menu de langue se construit à partir des fichiers présents.

```bash
python src/tools/i18n.py new de "Deutsch"   # nouvelle langue
python src/tools/i18n.py status             # état des traductions
python src/tools/i18n.py update             # ajoute les nouveaux textes du code
python src/tools/i18n.py missing de         # ce qu'il reste à traduire
```

Détails dans [`I18N.md`](I18N.md). Langue de chaque utilisateur : menu utilisateur ; langue par défaut : Configuration.

## Développement local

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
cd src
python app.py            # http://localhost:5000
python worker.py         # dans un second terminal
```

Les clés doivent exister dans `/etc/dum/` (voir « Les clés »). Sans `DATABASE_PATH`, la base est créée dans le dossier du projet (`app.db`).

## Structure

```
app.py            site Flask (routes, modèles)
worker.py         vérifications périodiques et file d'opérations
bootstrap.py      chargement des clés (/etc/dum, secrets Docker)
settings.py       réglages modifiables (page Configuration)
logsetup.py       journalisation (dum.log, worker.log, rotation)
security.py       CSRF, blocage des connexions, en-têtes HTTP
cve_data.py       CVE : Debian Security Tracker, comparaison de versions, NVD
mirror.py         APT-Mirror : réglages, validation du mirror.list, échanges avec le conteneur apt-mirror
apt-mirror/       conteneur du miroir Debian local (Dockerfile, agent.py, nginx.conf)
entrypoint.sh     démarrage du conteneur (préparation du volume, passage en utilisateur dum)
healthcheck.py    sondes de santé Docker (site, worker)
dum_backup.py     sauvegarde à chaud de la base SQLite
i18n.py           moteur de traduction
ssh_*.py          opérations SSH : onboarding, vérification, paquets, mises à jour, sources, reboot, infos
templates/        pages Jinja (AdminLTE)
translations/     fichiers de langue
tools/i18n.py     outil de gestion des traductions
```

## Sécurité

- Pas d'agent ni de port ouvert sur les serveurs : uniquement SSH sortant depuis DUM.
- Droits `sudo` limités à une liste de commandes ; écriture des sources restreinte par expression régulière.
- Secrets SSH chiffrés (Fernet) en base ; clés hors du volume de données (`/etc/dum`) ; conteneurs sous un utilisateur sans privilège.
- Placez DUM derrière un reverse proxy HTTPS et activez `SESSION_COOKIE_SECURE=1`.

## Vulnérabilités (CVE)

DUM indique, pour chaque système, les CVE qui touchent ses paquets installés.

- **Qui dit quoi** : le **Debian Security Tracker** (JSON public) dit quelles CVE touchent quel paquet *source*, pour quelle release, et dans quelle version elles sont corrigées : c'est la seule source qui tient compte des correctifs rétroportés par Debian. L'**API NVD** enrichit ensuite chaque CVE trouvée (score CVSS, gravité, description, date). NVD seul ne convient pas pour des paquets Debian : il raisonne en versions amont, d'où de nombreux faux positifs.
- **Où** : onglet « Vulnérabilités » de chaque système, page globale « CVE → systèmes touchés » (`/cves`), détail d'une CVE (`/cves/CVE-…`).
- **Colonne CVE des pages Paquets** : chaque paquet affiche des pastilles par gravité (CRITICAL, HIGH, MEDIUM, LOW, sans score) et une flèche verte si un correctif est disponible. Les CVE sont celles de son paquet *source* (hors « peu importantes » et « non évaluées », comme les compteurs). Un clic ouvre la liste filtrée (`?src=<paquet source>`). La colonne disparaît si l'analyse CVE est désactivée.
- **États** : *Correctif disponible* (une mise à jour de vos dépôts suffit) · *Corrigée par Debian, pas dans vos dépôts* (le correctif existe mais vos sources ne le proposent pas encore) · *Non corrigée* · *Non évaluée par Debian* (masquée par défaut, comme les CVE d'urgence « unimportant » ou de paquets en fin de vie).
- **Fonctionnement** : le worker télécharge la base 1×/jour (téléchargement conditionnel, filtrée sur les releases de vos systèmes, lue en flux : quelques dizaines de Mo de mémoire), compare les versions installées avec l'algorithme de `dpkg`, puis interroge NVD au rythme autorisé. Le site ne fait que lire.
- **Réglages** : Configuration → Vulnérabilités (activation, fréquence, adresse de la base, enrichissement NVD) et cadre « Clé API NVD » (clé chiffrée en base comme les clés SSH, jamais réaffichée, bouton de test). Sans clé : 5 requêtes / 30 s (la première analyse est lente) ; avec une clé gratuite : 50 requêtes / 30 s. La clé peut aussi venir de `NVD_API_KEY` ou `NVD_API_KEY_FILE`.
- **Accès sortant** : le conteneur `dum-worker` doit joindre `security-tracker.debian.org` et `services.nvd.nist.gov` en HTTPS. Derrière un proxy : `HTTPS_PROXY` / `NO_PROXY` dans l'environnement du worker.
- **Première analyse** : l'inventaire doit contenir les paquets sources, relevés à partir de la prochaine vérification de chaque système (un avertissement le signale tant que c'est incomplet).

## Alertes e-mail

Menu ⚙ > **Alertes e-mail** (administrateurs). Le worker envoie **un seul e-mail récapitulatif par cycle**, regroupé par système.

- **Événements** : nouvelle mise à jour de paquet, nouvelle mise à jour de sécurité, nouvelle CVE (avec gravité minimale NVD).
- **Destinataires** : une adresse commune (boîte partagée, plusieurs adresses possibles) et/ou des utilisateurs cochés (l'adresse est celle de leur fiche).
- **Courrier sortant** : serveur, port, aucun chiffrement / STARTTLS / SSL, identifiant et mot de passe (chiffré en base, jamais réaffiché), expéditeur, langue, bouton de test.
- Chaque élément n'est signalé qu'une fois ; à l'activation d'un type d'alerte, l'existant est mémorisé sans envoi. Si l'envoi échoue, nouvel essai toutes les 10 minutes.

## APT-Mirror (miroir Debian local)

Un troisième conteneur, `apt-mirror`, copie les dépôts Debian choisis (par défaut **Trixie, amd64** : distribution, `-updates` et `-security`)
et les publie en HTTP avec Nginx. Les serveurs téléchargent alors leurs mises à jour sur ce miroir et n'ont plus besoin d'accéder à Internet :
seul le conteneur `apt-mirror` sort.

- **Moteur** : [apt-mirror2](https://gitlab.com/apt-mirror2/apt-mirror2) (réécriture Python d'apt-mirror, même `mirror.list`). Il ne laisse jamais un miroir cassé s'il se termine avec le code 0, vérifie la signature GPG des fichiers `Release` (réglable) et refuse un nettoyage qui effacerait plus de 40 % du miroir.
- **Menu APT-Mirror** (lecture pour tous, écriture avec le droit « Gérer le miroir APT ») :
  - **Dashboard** : état, dernière et prochaine synchronisation, espace disque, nombre et taille des paquets, distributions présentes, historique, progression en direct, journal ; boutons *Synchroniser maintenant* et *Annuler*.
  - **Configuration** (administrateurs) : planification quotidienne, threads, débit maximal, HTTP/2, proxy, vérification des signatures, nettoyage automatique, protection contre l'effacement massif, adresse publiée du miroir.
  - **mirror.list** : éditeur des dépôts avec validation ligne par ligne, versions précédentes, valeurs par défaut, et génération du `debian.sources` (ou lignes `deb`) à placer sur les serveurs. Les directives `set`, `mirror_path` et les scripts sont refusées ici : les réglages généraux sont générés par DUM.
- **Échanges** : uniquement par fichiers, dans `data/mirror/` (monté sur `/ctl` côté miroir) : DUM écrit `mirror.list`, `settings.json` et les demandes (`commands/sync.request`, `cancel.request`) ; l'agent écrit `state.json`, `history.json` et `logs/`. DUM n'a pas besoin du socket Docker.
- **Disque** : les paquets sont dans `./mirror-data` (prévoir de l'ordre de 150 à 250 Go pour Trixie amd64). Premier téléchargement long : lancez-le de préférence en dehors des heures de bureau.
- **Côté serveurs** : copiez le `debian.sources` généré dans `/etc/apt/sources.list.d/` (ou collez-le dans un template « Templates apt » pour le déployer), puis `apt update`. Les URL ont la forme `http://<miroir>:8080/deb.debian.org/debian`.
- **Réseau** : le conteneur a besoin de joindre `deb.debian.org` en HTTP(S) (ou le proxy réglé dans Configuration). Le port 8080 doit être joignable par les serveurs ; il ne sert que du contenu public, en lecture seule.
- **Fuseau horaire** : variable `TZ` du service `apt-mirror` (heure de la synchronisation planifiée).

## Droits des utilisateurs

La consultation (tableau de bord, systèmes, paquets, CVE, historique) est ouverte à tout compte connecté. Les actions qui modifient un système
sont des **droits** que l'administrateur coche sur la fiche de l'utilisateur (Administration → Utilisateurs), valables pour tous les systèmes :

| Droit | Ce qu'il permet |
|---|---|
| Mettre à jour les systèmes | lancer un `apt upgrade` (un système, une sélection ou un paquet) |
| Installer / supprimer des paquets | installer, supprimer, `autoremove`, `dist-upgrade` |
| Modifier les sources apt | éditer le `sources.list` d'un système, restaurer une version précédente, gérer et déployer les templates |
| Redémarrer les systèmes | redémarrage depuis DUM |
| Gérer les services | démarrer, arrêter, redémarrer, recharger un service systemd ; lire son état détaillé |
| Gérer le miroir APT | modifier le `mirror.list` d'APT-Mirror, lancer ou annuler une synchronisation |

Un **administrateur** a tous les droits et reste le seul à gérer les utilisateurs, la configuration, l'ajout/suppression de systèmes,
« Vérifier maintenant », les droits sudo des systèmes (« Mettre à jour les droits »), la clé NVD et la configuration générale d'APT-Mirror. Les droits s'appliquent immédiatement,
sans reconnexion ; les comptes existants lors de la mise à jour n'ont aucun droit d'écriture tant qu'on n'en coche pas.
Chaque modification est journalisée (`utilisateur modifié`, champ `rights`).

## Durcissement

- **Premier mot de passe** : sans `ADMIN_DEFAULT_PASSWORD`, l'administrateur d'usine doit choisir un nouveau mot de passe à sa première connexion. Les installations existantes qui ont encore le mot de passe d'usine sont détectées au démarrage. Un compte créé ou réinitialisé par un administrateur doit aussi choisir son mot de passe à la connexion.
- **CSRF** : chaque formulaire POST et chaque `fetch()` non-GET porte un jeton de session, ajouté automatiquement aux pages (rien à écrire dans les gabarits). Une requête sans jeton valide est refusée et journalisée (`CSRF refusé`).
- **Blocage des connexions** : après N échecs (Configuration → Sécurité, 5 par défaut) pour un même identifiant depuis une même IP, ou 3 × N depuis une même IP, la connexion est refusée pendant la durée réglée (15 min). Les autres adresses ne sont pas affectées. Derrière un reverse proxy, définir `DUM_PROXY_HOPS`, sinon tous les utilisateurs partagent l'IP du proxy.
- **En-têtes HTTP** : `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `Content-Security-Policy` (désactivable dans la Configuration), `Cache-Control: no-store`, et `Strict-Transport-Security` en HTTPS.

## Crédits et composants tiers

DUM repose sur des logiciels libres, qui restent sous leur propre licence (distincte de l'AGPL-3.0 de DUM). Merci à leurs auteurs.

**Interface (fichiers inclus dans `src/static/`)**

| Composant | Version | Licence | Site |
|---|---|---|---|
| [AdminLTE](https://adminlte.io) (Colorlib) | 4.10.1 | MIT | https://github.com/ColorlibHQ/AdminLTE |
| [Bootstrap](https://getbootstrap.com) | 5.3.8 | MIT | https://github.com/twbs/bootstrap |
| [Font Awesome Free](https://fontawesome.com) (Fonticons, Inc.) | 7.3.1 | Icônes : CC BY 4.0 · Polices : SIL OFL 1.1 · Code : MIT | https://fontawesome.com/license/free |
| [jQuery](https://jquery.com) (OpenJS Foundation) | 4.0.0 | MIT | https://jquery.com/license |

Les textes de licence figurent dans les en-têtes des fichiers concernés et, pour :
 - **Bootstrap** dans `src/static/bootstrap/LICENSE.txt`
 - **AdminLTE** dans `src/static/dist/LICENSE.txt`
 - **Font Awesome** dans `src/static/font-awesome/7.3.1/LICENSE.txt`.

**Bibliothèques Python (installées via `requirements.txt`, non incluses dans le dépôt)**

| Composant | Licence |
|---|---|
| [Flask](https://flask.palletsprojects.com), [Werkzeug](https://werkzeug.palletsprojects.com) (Pallets) | BSD-3-Clause |
| [Flask-SQLAlchemy](https://flask-sqlalchemy.palletsprojects.com) | BSD-3-Clause |
| [Flask-Login](https://github.com/maxcountryman/flask-login) | MIT |
| [SQLAlchemy](https://www.sqlalchemy.org) | MIT |
| [gunicorn](https://gunicorn.org) | MIT |
| [cryptography](https://cryptography.io) | Apache-2.0 ou BSD-3-Clause |
| [paramiko](https://www.paramiko.org) | LGPL-2.1 |
| [ijson](https://github.com/ICRAR/ijson) | BSD-3-Clause |

**Conteneur `apt-mirror`**

| Composant | Licence |
|---|---|
| [apt-mirror2](https://gitlab.com/apt-mirror2/apt-mirror2) | GPL-3.0 ou ultérieure |
| [prometheus_client](https://github.com/prometheus/client_python) | Apache-2.0 |
| [Nginx](https://nginx.org) | BSD-2-Clause |
| Images de base [Python](https://www.python.org) (`python:3.12-slim`) et [Debian](https://www.debian.org) | PSF et licences des paquets Debian |

apt-mirror2 et Nginx s'exécutent comme programmes séparés dans leur propre conteneur : ils ne sont pas intégrés au code de DUM.

Les données de vulnérabilités proviennent du [Debian Security Tracker](https://security-tracker.debian.org) et, en option, de la [National Vulnerability Database](https://nvd.nist.gov) du NIST (clé API personnelle). « Debian » est une marque déposée de Software in the Public Interest, Inc. ; DUM n'est pas un projet officiel de Debian.


## Licence

DUM est un logiciel libre, publié sous licence [GNU AGPL-3.0](LICENSE).
Vous pouvez l'utiliser, l'étudier, le modifier et le redistribuer, à condition de publier vos modifications sous la même licence,
y compris lorsque la version modifiée est proposée comme service en ligne.

Il embarque AdminLTE, Bootstrap, jQuery et Font Awesome Free, qui restent sous leurs propres licences (MIT et Font Awesome Free License).
Les crédits et licences des composants tiers sont détaillés dans la section [Crédits et composants tiers](#crédits-et-composants-tiers).
