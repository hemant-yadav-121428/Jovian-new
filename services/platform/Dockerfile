# Jovian platform: one image for the API (uvicorn) and the worker (celery).
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
RUN useradd --create-home --uid 10001 jovian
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
