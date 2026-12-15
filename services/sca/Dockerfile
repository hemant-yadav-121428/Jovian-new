FROM python:3.11-slim-bookworm

# System dependencies
RUN apt-get update && apt-get install -y \
    curl \
    unzip \
    openjdk-17-jre-headless \
    dos2unix \
    && rm -rf /var/lib/apt/lists/*

# Copy the entire dependency-check folder directly to /opt
WORKDIR /opt
COPY dependency-check/ ./dependency-check/

# Normalize line endings so shell scripts run inside Linux containers.
RUN find /opt/dependency-check -type f -name "*.sh" -exec dos2unix {} +

# Create symlink for easy access
RUN ln -s /opt/dependency-check/bin/dependency-check.sh /usr/local/bin/dependency-check

# Create dependency-check configuration to disable problematic analyzers
RUN mkdir -p /root/.dependency-check && \
    cat > /root/.dependency-check/dependency-check.properties <<EOF
ossIndex.enabled=false
ossIndex.warnOnlyOnRemoteErrors=true
analyzer.retirejs.enabled=false
analyzer.node.audit.skipDevDependencies=true
cve.check.validforhours=4
EOF

# Create directories
RUN mkdir -p /uploads /reports

# Copy dependencies
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source
COPY . .

EXPOSE 9000
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "9000"]
