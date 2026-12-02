FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

# All databases and backups live on a mounted volume, NOT inside the image.
# Without this every redeploy replaced the image and destroyed the ledger.
ENV DATANURA_DATA_DIR=/data

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chmod +x /app/start.sh \
 && mkdir -p /data \
 && useradd --create-home --uid 10001 datanura \
 && chown -R datanura:datanura /app /data

VOLUME ["/data"]
USER datanura

CMD ["/app/start.sh"]
