# Stage 1: Build React + TypeScript Frontend
FROM --platform=$BUILDPLATFORM node:20-alpine AS frontend-builder

WORKDIR /frontend
COPY frontend/package*.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# Stage 2: FastAPI Runtime Image
FROM python:3.11-slim

WORKDIR /app

# Install runtime dependencies
COPY backend/requirements.txt ./requirements.txt
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy backend application & compiled frontend static bundle
COPY backend/app ./app
RUN test -s app/data/sku_product_mapping.json
COPY --from=frontend-builder /frontend/dist ./static

ENV PORT=5000 \
    DATA_DIR=/data \
    TZ=Asia/Shanghai \
    PYTHONUNBUFFERED=1

RUN mkdir -p /data/tasks

VOLUME ["/data"]
EXPOSE 5000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.environ.get(\"PORT\", \"5000\")}/api/health', timeout=4)" || exit 1

# Single-worker uvicorn keeps in-process TaskEngine & token cache consistent
CMD ["sh", "-c", "exec uvicorn app.main:app --host 0.0.0.0 --port ${PORT:-5000} --proxy-headers --forwarded-allow-ips=\"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]
