FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/prutl/src:/app/shared

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY sandbox/requirements.txt /app/sandbox_requirements.txt
RUN pip install --no-cache-dir -r /app/sandbox_requirements.txt

COPY shared /app/shared
COPY prutl /app/prutl
COPY sandbox /app/sandbox

CMD ["python", "-m", "sandbox.scenarios.runner"]
