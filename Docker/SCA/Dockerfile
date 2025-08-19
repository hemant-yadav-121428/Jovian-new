FROM python:3.11-slim

# Install Java (for OWASP Dependency-Check)
RUN apt-get update && apt-get install -y openjdk-17-jre wget unzip && rm -rf /var/lib/apt/lists/*

# Install OWASP Dependency-Check
RUN wget https://github.com/jeremylong/DependencyCheck/releases/download/v9.0.9/dependency-check-9.0.9-release.zip \
    && unzip dependency-check-9.0.9-release.zip -d /opt \
    && rm dependency-check-9.0.9-release.zip

ENV PATH="/opt/dependency-check/bin:${PATH}"

# Create necessary folders
RUN mkdir -p /app/uploads /app/reports

# Copy code
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY . .

# Expose port
EXPOSE 8500

# Start FastAPI
CMD ["uvicorn", "app:app", "--host", "0.0.0.0", "--port", "8500"]
