FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Dépendances Python d'abord, pour profiter du cache Docker
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && rm requirements.txt

# Utilisateur sans privilège (uid 10001) : le conteneur démarre en root le temps de préparer le volume
# (entrypoint.sh), puis exécute site et worker sous cet utilisateur.
RUN groupadd -r -g 10001 dum && useradd -r -u 10001 -g dum -d /app -s /usr/sbin/nologin dum

# Puis le code de l'application
COPY src .
RUN sed -i 's/\r$//' entrypoint.sh && chmod 755 entrypoint.sh

# La base SQLite est stockée ici -> à monter en volume pour persister les données
ENV DATABASE_PATH=/app/data/app.db
RUN mkdir -p /app/data && chown dum:dum /app/data

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 CMD ["python", "healthcheck.py", "site"]

ENTRYPOINT ["/app/entrypoint.sh"]
CMD ["gunicorn", "--preload", "--timeout", "180", "--bind", "0.0.0.0:5000", "--workers", "2", "app:app"]
