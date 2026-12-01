# syntax=docker/dockerfile:1
# WOMA — Web OWASP Massive Auditor
# Build multi-étapes : les outils de compilation (gcc, headers -dev) restent
# dans l'étape "builder" et ne finissent JAMAIS dans l'image finale — un
# outil de pentest a lui-même une surface d'attaque à minimiser.

# ---- Étape 1 : construction des dépendances Python ----
FROM python:3.11-slim AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        libffi-dev \
        libssl-dev \
        libpcap-dev \
        libxml2-dev \
        libxslt1-dev \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY requirements.txt .

RUN python -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"
RUN pip install --no-cache-dir --upgrade pip \
    && pip install --no-cache-dir -r requirements.txt

# ---- Étape 2 : image d'exécution ----
FROM python:3.11-slim

# Bibliothèques RUNTIME uniquement (pas les paquets -dev de compilation).
# NB : Tor n'est PAS embarqué ici (voir docker-compose.yml, service "tor"
# séparé) — un binaire Tor présent mais non démarré donnerait une fausse
# impression d'anonymat, contraire au principe fail-closed de WOMA.
RUN apt-get update && apt-get install -y --no-install-recommends \
        libpcap0.8 \
        libxml2 \
        libxslt1.1 \
    && rm -rf /var/lib/apt/lists/*

# Utilisateur non-root — un outil de sécurité qui tourne en root par défaut
# serait lui-même une faille si le conteneur était compromis via une cible
# malveillante (ex. réponse HTTP piégée exploitant une dépendance).
RUN useradd --create-home --shell /bin/bash woma

WORKDIR /app
COPY --from=builder /opt/venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

COPY . .

# Dossiers destinés à être montés en volumes (rapports, config/identité,
# clé de signature Ed25519, historique d'audits, programmations récurrentes)
RUN mkdir -p output/reports output/history config/signing_key \
    && chown -R woma:woma /app

USER woma

ENV PYTHONUNBUFFERED=1 \
    WOMA_HOST=0.0.0.0 \
    WOMA_PORT=5000 \
    WOMA_DEBUG=false

EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python docker/healthcheck.py

CMD ["python", "app.py"]
