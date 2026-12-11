#!/bin/sh
# Démarre en root uniquement le temps de préparer le volume, puis exécute la commande en utilisateur « dum » (uid 10001).
set -e

if [ "$(id -u)" = "0" ]; then
    DATA_DIR="$(dirname "${DATABASE_PATH:-/app/data/app.db}")"
    mkdir -p "$DATA_DIR"

    # Mots de passe / clé API fournis par fichier (secrets Docker) : lus ici, avant l'abandon des privilèges, puis transmis au
    # processus par l'environnement. Les clés de DUM (/run/secrets/dum_*_key) sont lues directement par l'application.
    for v in ADMIN_DEFAULT_PASSWORD NVD_API_KEY; do
        eval "file=\${${v}_FILE:-}"
        eval "cur=\${$v:-}"
        if [ -n "$file" ] && [ -z "$cur" ] && [ -r "$file" ]; then
            export "$v=$(cat "$file")"
            unset "${v}_FILE"
        fi
    done

    # Volume créé par une ancienne version (root) : le rendre utilisable par « dum »
    find "$DATA_DIR" ! -user 10001 -exec chown 10001:10001 {} + 2>/dev/null || true

    exec setpriv --reuid=10001 --regid=10001 --clear-groups "$@"
fi

exec "$@"
