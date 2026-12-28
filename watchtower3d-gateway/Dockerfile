FROM python:3.13-alpine
RUN apk add --no-cache tzdata && adduser -D -u 1000 gateway && mkdir /data && chown gateway /data
COPY gateway.py /app/gateway.py
USER gateway
ENV PYTHONUNBUFFERED=1
VOLUME /data
EXPOSE 7913
HEALTHCHECK --interval=60s --timeout=6s CMD wget -qO /dev/null http://127.0.0.1:7913/api/v1/health
CMD ["python", "/app/gateway.py"]
