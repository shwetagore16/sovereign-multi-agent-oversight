FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/policyiq/src:/app/shared

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY policyiq/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY policyiq /app/policyiq

EXPOSE 8002

HEALTHCHECK --interval=5s --timeout=5s --retries=5 CMD curl -f http://localhost:8002/rules || exit 1

CMD ["uvicorn", "policyiq.src.main:app", "--host", "0.0.0.0", "--port", "8002"]
