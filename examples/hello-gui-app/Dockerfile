# Hardened TifaLAB Container: hello-gui-app (OCI / Docker Desktop compatible)
FROM python:3.12-slim-bookworm

# Non-root unprivileged user matching OCI config.json (uid/gid 10001)
RUN groupadd -g 10001 tifalab && useradd -u 10001 -g 10001 -m -s /usr/sbin/nologin tifalab

WORKDIR /app
COPY --chown=10001:10001 rootfs/app.py /app/app.py

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TIFALAB_APP_ID=hello-gui-app \
    TIFALAB_APP_VERSION=1.0.0 \
    TIFALAB_BIND_HOST=0.0.0.0 \
    TIFALAB_PORT=8080 \
    TIFALAB_UI_CONTRACT_VERSION=1.0 \
    TIFALAB_CSP="default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'" \
    TIFALAB_SCRATCH_DIR=/tmp/tifalab-scratch

USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python3", "/app/app.py"]
