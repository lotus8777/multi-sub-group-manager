FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY *.py ./
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/docker-entrypoint.sh \
    && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin app \
    && chown -R app:app /app

ENV PANEL_BIND=0.0.0.0 \
    PANEL_PORT=8088

EXPOSE 8088
VOLUME ["/data"]

ENTRYPOINT ["docker-entrypoint.sh"]
