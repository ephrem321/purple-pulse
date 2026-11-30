# Isolated lab image for purple-pulse. Runs as an unprivileged user; no network is needed.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

RUN groupadd --system --gid 10001 purple \
 && useradd --system --uid 10001 --gid purple --home-dir /app --shell /usr/sbin/nologin purple

WORKDIR /app

COPY requirements.txt .
RUN pip install -r requirements.txt

COPY --chown=purple:purple . .
RUN mkdir -p /app/output && chown purple:purple /app/output

USER purple

# Default: scope-checked, lab-acknowledged simulation against loopback.
ENTRYPOINT ["python", "main.py"]
CMD ["--lab-mode", "--target", "127.0.0.1", "--scenario", "full_chain", "--output-dir", "/app/output"]
