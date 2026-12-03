FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

# Run as an unprivileged user
RUN useradd --create-home siem && mkdir /data && chown siem /data
USER siem

EXPOSE 5000
VOLUME ["/data"]
CMD ["sh", "-c", "minisiem demo --db /data/siem.db --out-dir /data/sample_logs && minisiem serve --db /data/siem.db --host 0.0.0.0 --port 5000"]
