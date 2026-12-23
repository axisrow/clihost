# Universal external worker sandbox image (issue #135).
#
# Minimal, hard-pinned worker base for disposable non-root agent containers
# created by the trusted host scheduler (bin/clihost-sandbox.sh). This image is
# NOT the clihost terminal image: no sshd, no ttyd, no secrets.
#
# Harness layers are gated build-time additions on the same runtime: the only
# one so far is Codex (the #135 App Server pilot). INSTALL_CODEX=false keeps
# the plain debian base; INSTALL_CODEX=true swaps the base to the matching
# node image and installs @openai/codex. The isolation contract below is
# byte-identical for both (one design, no per-harness sandbox fork): the
# scheduler's docker argv (read-only rootfs, tmpfs HOME/workspace/scratch,
# --network none, cap-drop ALL, no-new-privileges, uid 10000) is unchanged.
ARG INSTALL_CODEX=false

FROM debian:bookworm-slim AS runtime-false
FROM node:22-bookworm-slim AS runtime-true
FROM runtime-${INSTALL_CODEX} AS runtime

LABEL org.opencontainers.image.title="clihost-sbx-worker" \
      org.opencontainers.image.description="Non-root external worker sandbox (issue #135)" \
      org.opencontainers.image.source="https://github.com/axisrow/clihost"

# The worker user must keep uid/gid 10000: the scheduler runs containers with
# an explicit --user 10000:10000 and the tmpfs mounts are uid-owned to 10000.
# The /etc/passwd entry is what makes Docker resolve HOME=/home/worker for the
# numeric --user. No sudo, no docker, no ssh — nothing that could reach host.
RUN groupadd -g 10000 worker \
    && useradd -m -u 10000 -g 10000 -d /home/worker -s /bin/bash worker

RUN for i in 1 2 3 4 5; do \
      apt-get update \
      && apt-get install -y --no-install-recommends \
           procps git ca-certificates tini \
      && break || sleep 10; \
    done && command -v git >/dev/null && rm -rf /var/lib/apt/lists/*

# Codex layer (issue #135 pilot). Strict true|false gate, fail-closed like
# every INSTALL_<KEY> in this repo. ponytail: no npm-manifest cache-bust stage
# yet — the pilot image is rebuilt per-run in CI; add the manifest pattern
# from the main Dockerfile when this image gets a real build pipeline.
ARG INSTALL_CODEX=false
RUN case "${INSTALL_CODEX}" in \
      true) \
        for i in 1 2 3 4 5; do npm install -g @openai/codex@latest && break || sleep 10; done \
        && command -v codex >/dev/null \
        && codex --version ;; \
      false) echo "Skipping Codex (INSTALL_CODEX=false)" ;; \
      *) echo "ERROR: INSTALL_CODEX='${INSTALL_CODEX}' is invalid; must be 'true' or 'false'" >&2; exit 1 ;; \
    esac

COPY selfcheck.sh /usr/local/bin/sbx-selfcheck
COPY codex-probe.sh /usr/local/bin/sbx-codex-probe
RUN chmod 0755 /usr/local/bin/sbx-selfcheck /usr/local/bin/sbx-codex-probe

USER 10000:10000
WORKDIR /workspace

# tini is PID 1 (same convention as the main clihost image): without a
# reaper, short-lived child processes become zombies parented to PID 1 and
# zombies keep occupying the cgroup pids budget — after a fork-heavy task
# (e.g. the selfcheck pids probe) every later `docker exec` into the worker
# would fail on the pids limit.
ENTRYPOINT ["/usr/bin/tini", "-g", "--"]

# Idle keepalive for detached workers; real work is driven through
# `docker exec` by the trusted controller (bin/clihost-sandbox.sh exec).
CMD ["/usr/bin/sleep", "infinity"]
