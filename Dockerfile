FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir . && useradd --system --uid 10001 mcp
USER mcp
# HTTP inside the container must listen on 0.0.0.0, which requires UNIFI_MCP_HTTP_TOKEN.
ENV UNIFI_MCP_HTTP_HOST=0.0.0.0 UNIFI_MCP_HTTP_PORT=8000
EXPOSE 8000
ENTRYPOINT ["unifi-network-mcp"]
CMD ["--transport", "streamable-http"]
