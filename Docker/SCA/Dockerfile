FROM python:3.11-slim

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    DEP_CHECK_HOME=/opt/dependency-check

# Install system deps and Java runtime
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    openjdk-17-jre-headless && \
    rm -rf /var/lib/apt/lists/*

# Create non-root user early
ARG APP_USER=appuser
ARG APP_UID=1000
RUN useradd --create-home --uid ${APP_UID} ${APP_USER}

WORKDIR /app

# Python deps
COPY requirements.txt .
RUN pip install --upgrade pip && \
    pip install --no-deps -r requirements.txt

# Install OWASP Dependency-Check CLI
ARG DC_VERSION=8.4.0
RUN curl -fsSL "https://github.com/jeremylong/DependencyCheck/releases/download/v${DC_VERSION}/dependency-check-${DC_VERSION}-release.zip" -o /tmp/dc.zip && \
    unzip /tmp/dc.zip -d /opt && \
    rm /tmp/dc.zip

# Make sure CLI script is executable
RUN chmod +x ${DEP_CHECK_HOME}/bin/dependency-check.sh

# Create upload/report dirs as root, then give ownership to appuser
ENV UPLOAD_FOLDER=/data/uploads
ENV REPORT_FOLDER=/data/reports
RUN mkdir -p ${UPLOAD_FOLDER} ${REPORT_FOLDER} && \
    chown -R ${APP_USER}:${APP_USER} ${UPLOAD_FOLDER} ${REPORT_FOLDER}

# Copy application code
COPY . .

# Ensure app and dependency-check are owned by non-root user
RUN chown -R ${APP_USER}:${APP_USER} /app /opt/dependency-check

# Switch to non-root
USER ${APP_USER}

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s \
    CMD curl --fail http://localhost:8000/healthz || exit 1

CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8000"]
