FROM python:3.12-slim

LABEL io.modelcontextprotocol.server.name="io.github.R7lab/geo-radar" \
      org.opencontainers.image.title="GEO-Radar MCP Server" \
      org.opencontainers.image.description="AI Search Readiness (GEO/AEO), /llms.txt, 10-bot AI crawler & Post-Quantum TLS 1.3 auditor MCP server" \
      org.opencontainers.image.url="https://r7ai.xyz/geo" \
      org.opencontainers.image.source="https://github.com/R7lab/geo-radar" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

COPY requirements.txt /app/
RUN pip install --no-cache-dir -r requirements.txt

COPY LICENSE auditor.py geo_radar.py /app/
COPY data/ /app/data/

RUN useradd --system --no-create-home --uid 10001 appuser && \
    chown -R 10001:10001 /app

USER 10001:10001

ENTRYPOINT ["python3", "geo_radar.py", "--stdio"]
CMD []
