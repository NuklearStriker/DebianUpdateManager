FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=UTC

# nginx : publication du miroir ; debian-archive-keyring : clés pour vérifier les fichiers Release (gpg_verify) ;
# tzdata : heure de synchronisation planifiée dans le fuseau choisi (variable TZ du docker-compose).
RUN apt-get update \
 && apt-get install -y --no-install-recommends nginx debian-archive-keyring tzdata ca-certificates gpgv \
 && rm -rf /var/lib/apt/lists/*

# apt-mirror2 (paquet PyPI « apt-mirror », commande apt-mirror) et le client Prometheus qu'il utilise pour la progression
COPY requirements.txt /opt/agent/requirements.txt
RUN pip install --no-cache-dir -r /opt/agent/requirements.txt

# Utilisateur sans privilège (même uid que DUM : les deux conteneurs partagent le dossier de contrôle)
RUN groupadd -r -g 10001 mirror && useradd -r -u 10001 -g mirror -d /opt/agent -s /usr/sbin/nologin mirror

COPY agent.py healthcheck.py entrypoint.sh /opt/agent/
COPY nginx.conf /etc/nginx/dum-nginx.conf
RUN sed -i 's/\r$//' /opt/agent/entrypoint.sh && chmod 755 /opt/agent/entrypoint.sh \
 && mkdir -p /data /ctl && chown mirror:mirror /data /ctl

# /data : paquets du miroir (gros volume) ; /ctl : échanges avec DUM (mirror.list, réglages, état, journaux)
VOLUME ["/data", "/ctl"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=30s --retries=3 CMD ["python", "/opt/agent/healthcheck.py"]

ENTRYPOINT ["/opt/agent/entrypoint.sh"]
CMD ["python", "/opt/agent/agent.py"]
