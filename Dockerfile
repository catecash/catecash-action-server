FROM python:3.12-slim-bookworm
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY server.py /app/server.py
ENTRYPOINT ["python3", "/app/server.py"]
