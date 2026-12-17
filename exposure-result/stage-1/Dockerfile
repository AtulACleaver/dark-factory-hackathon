FROM python:3.12-slim
WORKDIR /app
COPY server.py /app/server.py
RUN python -c "import secrets; print(secrets.token_hex(32))" > /app/.exposure-signing-key \
    && mkdir -p /data
ENV PYTHONUNBUFFERED=1 DATA_DIR=/data
EXPOSE 8000
CMD ["python", "/app/server.py"]
