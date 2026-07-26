FROM python:3.11-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY mailroom_app.py .

RUN mkdir -p /app/data

ENV PORT=8000
EXPOSE 8000

# Single worker: request volume for this task is low (a propose + commit
# per evaluation, not a high-throughput probe battery), and it keeps the
# SQLite-backed durable state simple and avoids any cross-process races.
# Long timeout to comfortably cover a full batched AI call plus retries.
CMD ["sh", "-c", "gunicorn -w 1 --timeout 90 -b 0.0.0.0:${PORT} mailroom_app:app"]
