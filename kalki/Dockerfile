FROM python:3.12-slim

WORKDIR /app

# Prevent python from writing pyc files and buffer stdout/stderr
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app:/app/kalki:/app/kalki/src:/app/shared

# Install system dependencies if required
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy dependency specifications and install
COPY kalki/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

# Copy shared library and kalki source
COPY shared /app/shared
COPY kalki /app/kalki

EXPOSE 8001

HEALTHCHECK --interval=5s --timeout=5s --retries=5 CMD curl -f http://localhost:8001/health || exit 1

CMD ["uvicorn", "kalki.src.service:app", "--host", "0.0.0.0", "--port", "8001"]
