FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app

# Install system build dependencies (needed only if a dependency builds from sdist)
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

RUN useradd --create-home --shell /bin/sh appuser \
    && mkdir -p /app/app/uploads /app/app/cache /tmp/movbee_cache \
    && chown -R appuser:appuser /app /tmp/movbee_cache

USER appuser

# Expose default Cloud Run / local port
EXPOSE 8080

# exec ensures uvicorn runs as PID 1 and handles Cloud Run SIGTERM gracefully
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-8080} --proxy-headers --forwarded-allow-ips=* --timeout-graceful-shutdown 9 --ws-ping-interval 25 --ws-ping-timeout 20"]
