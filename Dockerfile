FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    XRAY_PATH=/usr/local/bin/xray

RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates curl unzip \
 && rm -rf /var/lib/apt/lists/*

# Xray-core (x86_64). To pin a version: set Railway variable XRAY_VERSION=v25.x.x at build time
ARG XRAY_VERSION=latest
RUN set -eux; \
    if [ "$XRAY_VERSION" = "latest" ]; then \
      URL="https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip"; \
    else \
      URL="https://github.com/XTLS/Xray-core/releases/download/${XRAY_VERSION}/Xray-linux-64.zip"; \
    fi; \
    curl -fsSL --retry 5 --retry-delay 2 -o /tmp/xray.zip "$URL"; \
    mkdir -p /usr/local/share/xray; \
    unzip -o /tmp/xray.zip xray geoip.dat geosite.dat -d /usr/local/share/xray; \
    install -m 0755 /usr/local/share/xray/xray /usr/local/bin/xray; \
    rm -f /tmp/xray.zip; \
    xray version

ENV XRAY_LOCATION_ASSET=/usr/local/share/xray

WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY vpn_checker.py .

# IMPORTANT: exactly 1 worker (jobs / cooldown / semaphores live in memory). Concurrency comes from threads.
CMD gunicorn vpn_checker:app --bind 0.0.0.0:${PORT:-8080} --workers 1 --threads 16 --timeout 300 --graceful-timeout 20 --access-logfile -
