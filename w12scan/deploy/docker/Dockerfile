FROM python:3.11-slim

LABEL maintainer="W12Scan Team"
LABEL description="W12Scan Cyberspace Search Engine"

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libffi-dev \
    libssl-dev \
    nmap \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Create app user
RUN useradd -m -s /bin/bash w12scan

# Set working directory
WORKDIR /app

# Copy requirements first for caching
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY w12scan/ ./w12scan/
COPY config/ ./config/

# Set ownership
RUN chown -R w12scan:w12scan /app

# Switch to non-root user
USER w12scan

# Environment variables
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD curl -f http://localhost:8000/health || exit 1

# Default command
CMD ["python", "-m", "w12scan.api.gateway"]
