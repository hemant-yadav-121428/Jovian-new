# Jovian platform: one image for the API (uvicorn) and the worker (celery).
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --create-home --uid 10001 jovian

# git: repository cloning for scans. Pango/HarfBuzz + DejaVu fonts: PDF reports (WeasyPrint).
# Trivy: SCA engine (pinned, checksum-verified).
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates curl \
       libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0 fonts-dejavu-core \
    && curl -fsSL -o /tmp/trivy.tgz \
       "https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz" \
    && echo "${TRIVY_SHA256}  /tmp/trivy.tgz" | sha256sum -c - \
    && tar -xzf /tmp/trivy.tgz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tgz \
    && apt-get purge -y curl && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p /data/uploads /data/trivy-cache /data/workspaces \
    && chown -R jovian:jovian /data

# SAST: OpenGrep engine + gitleaks (both checksum-verified) and the rules pinned to one commit.
ARG OPENGREP_VERSION=2.1.0
ARG OPENGREP_SHA256=d6a68a84c01a3d8ee933f60847decf1b4d0fd7791a26833b32b95922baf28974
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG OPENGREP_RULES_COMMIT=f1d2b562b414783763fd02a6ed2736eaed622efa
COPY tools/install_sast.py /tmp/install_sast.py
RUN OPENGREP_VERSION=${OPENGREP_VERSION} OPENGREP_SHA256=${OPENGREP_SHA256} \
    GITLEAKS_VERSION=${GITLEAKS_VERSION} GITLEAKS_SHA256=${GITLEAKS_SHA256} \
    OPENGREP_RULES_COMMIT=${OPENGREP_RULES_COMMIT} python /tmp/install_sast.py \
    && rm /tmp/install_sast.py

# DAST: nuclei + HTTP templates (both checksum-verified). ZAP runs as its own container.
ARG NUCLEI_VERSION=3.11.1
ARG NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6
ARG NUCLEI_TEMPLATES_VERSION=10.5.4
ARG NUCLEI_TEMPLATES_SHA256=403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2
COPY tools/install_dast.py /tmp/install_dast.py
RUN NUCLEI_VERSION=${NUCLEI_VERSION} NUCLEI_SHA256=${NUCLEI_SHA256} \
    NUCLEI_TEMPLATES_VERSION=${NUCLEI_TEMPLATES_VERSION} NUCLEI_TEMPLATES_SHA256=${NUCLEI_TEMPLATES_SHA256} \
    python /tmp/install_dast.py \
    && rm /tmp/install_dast.py

WORKDIR /app
COPY requirements.lock .
RUN pip install -r requirements.lock

# --- dev: adds test/lint tools; code is bind-mounted by docker compose ---
FROM base AS dev
COPY requirements-dev.lock .
RUN pip install -r requirements-dev.lock
COPY . .
USER jovian
CMD ["uvicorn", "jovian.api.main:app", "--host", "0.0.0.0", "--port", "8100"]

# --- prod ---
FROM base AS prod
COPY . .
USER jovian
EXPOSE 8100
CMD ["uvicorn", "jovian.api.main:app", "--host", "0.0.0.0", "--port", "8100", "--workers", "4", "--proxy-headers"]
