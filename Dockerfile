# Base Image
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
    pipx \
    openjdk-17-jre-headless \
    unzip \
    ruby-full \
    build-essential \
    zlib1g-dev && \
    rm -rf /var/lib/apt/lists/*

# ZAP CLI
ENV ZAP_VERSION=2.16.1
RUN mkdir -p /opt/zap && \
    cd /opt/zap && \
    wget https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_2_16_1_unix.sh && \
    chmod +x ZAP_2_16_1_unix.sh && \
    ./ZAP_2_16_1_unix.sh -q -dir /opt/zap && \
    rm ZAP_2_16_1_unix.sh

# WPScan
RUN gem install wpscan

# Install Golang (official way)
ENV GO_VERSION=1.22.3
ENV PATH="/usr/local/go/bin:/root/go/bin:/root/.local/bin:${PATH}"
RUN curl -LO https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go${GO_VERSION}.linux-amd64.tar.gz && \
    rm go${GO_VERSION}.linux-amd64.tar.gz

# 🛠️ Install Go tools (except Nuclei)
RUN go install github.com/hahwul/dalfox/v2@latest && \
    go install -v github.com/rverton/webanalyze/cmd/webanalyze@latest && \
    go install github.com/jaeles-project/gospider@latest && \
    go install github.com/hakluke/hakrawler@latest && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/ffuf/ffuf/v2@latest && \
    go clean -modcache

# Install NucleiFuzzer (disables sudo + adds link)
RUN git clone https://github.com/0xKayala/NucleiFuzzer.git /opt/NucleiFuzzer && \
    cd /opt/NucleiFuzzer && \
    sed -i 's/sudo //g' install.sh && \
    chmod +x install.sh && \
    ./install.sh && \
    ln -sf /usr/bin/nf /usr/local/bin/nf && \
    echo "NucleiFuzzer installed."

# URO (via pipx)
RUN pipx install uro

# Wappalyzer tech.json
#RUN mkdir -p /root/.webanalyze && \
#    curl -sL https://raw.githubusercontent.com/rverton/webanalyze/refs/heads/master/technologies.json -o /root/.webanalyze/technologies.json

RUN wget https://raw.githubusercontent.com/rverton/webanalyze/refs/heads/master/technologies.json

# CMSeek
RUN git clone https://github.com/Tuhinshubhra/CMSeeK.git /opt/cmseek

# Project Files
WORKDIR /app
COPY . .

# Make scripts executable
RUN chmod +x run.sh utils/*.sh crawl/*.sh scan/*.sh tech/*.sh

# Start point
ENTRYPOINT ["./run.sh"]
