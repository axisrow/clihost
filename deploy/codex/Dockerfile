FROM node:22-bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates git && \
    rm -rf /var/lib/apt/lists/*

# The Linux package includes the Codex sandbox helper. Pin the CLI and
# exercise the same sandbox subcommand used by the launcher on upgrades.
RUN npm install --global --ignore-scripts --no-audit --no-fund @openai/codex@0.177.3 && \
    codex --version && npm cache clean --force

WORKDIR /etc/codex
COPY --chmod=0644 requirements.toml ./
WORKDIR /app
COPY --chmod=0644 app.json ./
COPY --chmod=0755 entrypoint.sh /usr/local/bin/codex-reader

USER node
ENTRYPOINT ["/usr/local/bin/codex-reader"]
CMD ["check"]
