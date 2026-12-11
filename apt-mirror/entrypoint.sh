#!/bin/sh
# Démarre en root uniquement le temps de préparer les volumes, puis exécute la commande en utilisateur « mirror » (uid 10001).
set -e

if [ "$(id -u)" = "0" ]; then
    mkdir -p /data/mirror /ctl/logs /ctl/commands
    # Volumes créés en root (premier démarrage ou ancienne version) : les rendre utilisables.
    # /data peut contenir des centaines de milliers de fichiers : on ne repasse dessus que s'il appartient à quelqu'un d'autre.
    [ "$(stat -c %u /data)" = "10001" ] || chown -R 10001:10001 /data
    find /ctl ! -user 10001 -exec chown 10001:10001 {} + 2>/dev/null || true
    exec setpriv --reuid=10001 --regid=10001 --clear-groups "$@"
fi

exec "$@"
