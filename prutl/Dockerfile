FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/prutl/src:/app/shared

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY prutl/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY prutl /app/prutl

EXPOSE 8000

HEALTHCHECK --interval=5s --timeout=5s --retries=5 CMD curl -f http://localhost:8000/health || exit 1

CMD ["uvicorn", "prutl.src.gateway.app:app", "--host", "0.0.0.0", "--port", "8000"]
