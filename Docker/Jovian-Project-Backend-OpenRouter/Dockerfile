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
#     pip install --no-cache-dir -r requirements.txt && \
#     pip install flask

# # Copy the rest of your backend app code
# COPY . /app

# # Expose the port Flask will run on
# EXPOSE 5166

# # Set Flask environment variables
# ENV FLASK_APP=app.py
# ENV FLASK_RUN_HOST=0.0.0.0
# ENV FLASK_ENV=development

# # Use Flask's built-in dev server for live reload
# CMD ["flask", "run"]


FROM python:3.11

WORKDIR /app

COPY requirements.txt /app/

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
    pip install --no-cache-dir -r requirements.txt && \
    pip install flask

COPY . /app

EXPOSE 5166

ENV FLASK_APP=app.py
ENV FLASK_RUN_HOST=0.0.0.0
ENV FLASK_ENV=development
ENV FLASK_DEBUG=1

CMD ["flask", "run", "--host=0.0.0.0", "--port=5166"]
