# # Use official Python 3.11 image as base
# FROM python:3.11

# # Set working directory inside container
# WORKDIR /app

# # Copy only requirements first to leverage Docker cache
# COPY requirements.txt /app/

# # Install system dependencies and Python dependencies
# RUN apt-get update && \
#     apt-get install -y --no-install-recommends \
#         openjdk-17-jre \
#         unixodbc-dev \
#         graphviz \
#         curl \
#         apt-transport-https \
#         gnupg && \
#     curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add - && \
#     curl https://packages.microsoft.com/config/debian/10/prod.list > /etc/apt/sources.list.d/mssql-release.list && \
#     apt-get update && \
#     ACCEPT_EULA=Y apt-get install -y msodbcsql17 && \
#     rm -rf /var/lib/apt/lists/* && \
#     pip install --no-cache-dir -r requirements.txt

# # Copy the rest of your backend app code
# COPY . /app

# # Expose the port your Flask app runs on
# EXPOSE 5166

# # Run the Flask application
# CMD ["python", "app.py", "--host=0.0.0.0"]


# Use official Python 3.11 image as base
FROM python:3.11

# Set working directory inside container
WORKDIR /app

# Copy only requirements first to leverage Docker cache
COPY requirements.txt .

# Install system dependencies and Python dependencies
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
        openjdk-17-jre \
        unixodbc-dev \
        graphviz \
        curl \
        apt-transport-https \
        gnupg && \
    curl https://packages.microsoft.com/keys/microsoft.asc | apt-key add - && \
    curl https://packages.microsoft.com/config/debian/10/prod.list > /etc/apt/sources.list.d/mssql-release.list && \
    apt-get update && \
    ACCEPT_EULA=Y apt-get install -y msodbcsql17 && \
    rm -rf /var/lib/apt/lists/* && \
    pip install --no-cache-dir -r requirements.txt

# Copy the rest of your backend app code
COPY . .

# Expose the port your Flask app runs on
EXPOSE 5166

ENV FLASK_APP=app.py
ENV FLASK_ENV=development

# Run the Flask application
CMD ["python", "app.py", "--host=0.0.0.0"]
