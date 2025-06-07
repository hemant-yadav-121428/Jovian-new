# Use Python 3.11 as the base image
FROM python:3.11

# Set the working directory inside the container
WORKDIR /app

# Copy the entire project into the container
COPY . /app

# Install system dependencies
RUN apt-get update && \
    apt-get install -y openjdk-17-jre unixodbc-dev graphviz curl apt-transport-https gnupg && \
    curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add - && \
    curl https://packages.microsoft.com/config/debian/10/prod.list > /etc/apt/sources.list.d/mssql-release.list && \
    apt-get update && \
    ACCEPT_EULA=Y apt-get install -y msodbcsql17 && \
    rm -rf /var/lib/apt/lists/*

# Install Python dependencies
RUN pip install --no-cache-dir -r requirements.txt

# Copy the .env file into the container
COPY .env /app/.env

# Expose the Flask application port
EXPOSE 5000

# Command to run the Flask application
CMD ["python", "app.py", "--host=0.0.0.0"]