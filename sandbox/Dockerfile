# Universal external worker sandbox image (issue #135).
#
# Minimal, hard-pinned worker base for disposable non-root agent containers
# created by the trusted host scheduler (bin/clihost-sandbox.sh). This image is
# NOT the clihost terminal image: no sshd, no ttyd, no secrets, no AI CLI keys.
# Harness runtimes (Codex/Claude Code/OpenCode) are installed as additional
# gated layers on top of this base in the follow-up pilot — the isolation
# contract below stays byte-identical for every harness (one design, no
# per-harness sandbox fork).
#
# Runtime posture (enforced by the scheduler's docker argv, this file only
# provides the non-root user and the selfcheck probe):
#   --read-only rootfs, fresh tmpfs /home/worker + /workspace + /scratch,
#   --network none, --cap-drop ALL, no-new-privileges, uid 10000.
FROM debian:bookworm-slim

LABEL org.opencontainers.image.title="clihost-sbx-worker" \
      org.opencontainers.image.description="Non-root external worker sandbox base (issue #135)" \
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
    done && command -v git >/dev/null && rm -rf /var/lib/apt/lists/*/*

COPY selfcheck.sh /usr/local/bin/sbx-selfcheck
RUN chmod 0755 /usr/local/bin/sbx-selfcheck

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
