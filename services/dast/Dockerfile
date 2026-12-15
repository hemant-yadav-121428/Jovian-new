FROM debian:bookworm-slim

# Install dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    bash \
    curl \
    wget \
    git \
    jq \
    python3 \
    python3-pip \
    python3-venv \
    pipx \
    openjdk-17-jre-headless \
    unzip \
    ruby-full \
    build-essential \
    zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

# Install ZAP CLI (version 2.16.1)
ENV ZAP_VERSION=2.16.1
RUN mkdir -p /opt/zap && \
    cd /opt/zap && \
    wget -q https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_2_16_1_unix.sh && \
    chmod +x ZAP_2_16_1_unix.sh && \
    ./ZAP_2_16_1_unix.sh -q -dir /opt/zap && \
    rm ZAP_2_16_1_unix.sh

# Install WPScan
RUN gem install wpscan

# Install Golang (version 1.22.3)
ENV GO_VERSION=1.22.3
ENV PATH="/usr/local/go/bin:/root/go/bin:/root/.local/bin:${PATH}"
RUN curl -LO https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz && \
    rm go${GO_VERSION}.linux-amd64.tar.gz

# Install Go-based tools for NucleiFuzzer
RUN go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest && \
    go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest && \
    go install -v github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/tomnomnom/waybackurls@latest && \
    go install github.com/bp0lr/gauplus@latest && \
    go install github.com/hakluke/hakrawler@latest && \
    go clean -modcache

# Clone required repositories for NucleiFuzzer
RUN git clone https://github.com/0xKayala/ParamSpider /root/ParamSpider && \
    git clone https://github.com/projectdiscovery/nuclei-templates /root/nuclei-templates

# Install webanalyze
RUN go install -v github.com/rverton/webanalyze/cmd/webanalyze@latest && \
    go clean -modcache

# Install CMSeeK and dependencies in a virtual environment
RUN git clone https://github.com/Tuhinshubhra/CMSeeK.git /opt/cmseek && \
    python3 -m venv /opt/cmseek/venv && \
    /opt/cmseek/venv/bin/pip install --no-cache-dir -r /opt/cmseek/requirements.txt && \
    /opt/cmseek/venv/bin/pip install --no-cache-dir xmltodict

# Install NucleiFuzzer Python dependencies in a virtual environment
RUN python3 -m venv /opt/nucleifuzzer/venv && \
    /opt/nucleifuzzer/venv/bin/pip install --no-cache-dir requests urllib3 uro

# Install NucleiFuzzer — pinned: upstream later renamed NucleiFuzzer.sh and moved to a Python CLI
ENV NUCLEIFUZZER_REF=a9a2181dc2401db2a6775ec6886230f4705bb9e6
RUN git clone https://github.com/0xKayala/NucleiFuzzer.git /opt/NucleiFuzzer && \
    cd /opt/NucleiFuzzer && \
    git checkout -q ${NUCLEIFUZZER_REF} && \
    chmod +x NucleiFuzzer.sh && \
    sed -i 's|python3|/opt/nucleifuzzer/venv/bin/python|' NucleiFuzzer.sh && \
    ln -sf /opt/NucleiFuzzer/NucleiFuzzer.sh /usr/local/bin/nf

# Download webanalyze technologies.json
RUN mkdir -p /root/.webanalyze && \
    wget -q https://raw.githubusercontent.com/rverton/webanalyze/refs/heads/master/technologies.json -O /root/.webanalyze/technologies.json

# Set up project directory
WORKDIR /app
COPY . .

# Make scripts executable and ensure output directory is writable
RUN chmod +x *.sh tech/*.sh scan/*.sh && \
    mkdir -p /app/output && \
    chmod -R 755 /app/output

# Convert line endings for shell scripts
RUN find . -name "*.sh" -exec sed -i 's/\r$//' {} +

# Load .env file if present (overrides defaults below)
ENV ENV_FILE=/app/.env
RUN if [ -f "$ENV_FILE" ]; then \
    echo "Loading .env file from $ENV_FILE"; \
    set -a; . "$ENV_FILE"; set +a; \
    fi

# Environment variable defaults (overridden by .env if present)
ENV OUTPUT_DIR=/app/output
ENV LOG_FILE=/app/dast_scan.log
ENV ZAP_BINARY=/opt/zap/zap.sh
ENV WEBANALYZE_BINARY=/root/go/bin/webanalyze
ENV WPSCAN_API_TOKEN="***REMOVED***"

# --- FASTAPI SUPPORT BELOW ---

# Create and activate a virtual environment for Python
RUN python3 -m venv /opt/venv
ENV PATH="/opt/venv/bin:$PATH"

# Install FastAPI and Uvicorn in the venv
RUN pip install --no-cache-dir -r requirements.txt

# Expose FastAPI port
EXPOSE 8000

# Default to API mode
ENV MODE=api

# Conditional CMD: API (default) or CLI
CMD ["bash", "-c", "if [ \"$MODE\" = 'cli' ]; then bash dast.sh; else uvicorn app.main:app --host 0.0.0.0 --port 8000; fi"]
