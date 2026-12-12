#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() {
    echo "codex-reader: $*" >&2
    exit 1
}

usage="usage: check | login | start | resume [session-uuid]"
case "${1:-}" in
    check|login|start) [[ $# == 1 ]] || fail "$usage" ;;
    resume)
        if [[ $# == 2 ]]; then
            [[ $2 =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]] || fail "$usage"
        elif [[ $# != 1 ]]; then
            fail "$usage"
        fi
        ;;
    *) fail "$usage" ;;
esac

readonly project=/project state=/home/node/.codex
[[ $EUID == 1000 ]] || fail "expected the image's unprivileged user"
[[ -r /etc/codex/requirements.toml ]] || fail "missing system policy"

# Allow Docker's system mounts and exactly two application mounts. This
# also rejects nested volumes that could expose data inside the checkout.
mounts=$(findmnt -rn -o TARGET,FSTYPE) || fail "cannot inspect container mounts"
while read -r target filesystem; do
    case "$target" in
        /|/proc|/proc/*|/sys|/sys/*) ;;
        /dev|/dev/pts|/dev/mqueue|/dev/shm|/dev/null|/dev/random|/dev/full|/dev/tty|/dev/zero|/dev/urandom) ;;
        /tmp) [[ $filesystem == tmpfs ]] || fail "expected temporary storage at /tmp" ;;
        /etc/hostname|/etc/hosts|/etc/resolv.conf|"$project") ;;
        "$state") [[ $filesystem != tmpfs ]] || fail "Codex home must persist across runs" ;;
        *) fail "unexpected container mount" ;;
    esac
done <<< "$mounts"

project_options=$(findmnt -rn -M "$project" -o VFS-OPTIONS) || fail "missing checkout mount"
[[ ,$project_options, == *,ro,* ]] || fail "checkout must be mounted read-only"
[[ ! $project -ef $state ]] || fail "checkout and state must be separate"
mountpoint -q "$state" && [[ -d $state && -O $state && -w $state && $(stat -c %a "$state") == 700 ]] ||
    fail "mount a private, writable Codex home (uid 1000, mode 0700)"
cd "$project"

# Never forward Dokku's environment or arbitrary CLI arguments to Codex.
codex=(env -i HOME=/home/node CODEX_HOME="$state" PATH=/usr/local/bin:/usr/bin:/bin
       LANG=C.UTF-8 TERM=xterm-256color /usr/local/bin/codex)
probe=(timeout 30 "${codex[@]}" sandbox --permission-profile :read-only --include-managed-config -- /bin/ls -1)
if [[ $1 == check ]]; then
    exec "${probe[@]}"
fi
"${probe[@]}" >/dev/null || fail "read-only sandbox check failed, refusing to start"

if [[ $1 == login ]]; then
    exec "${codex[@]}" login --device-auth
fi

policy=(--no-daemon --sandbox read-only --ask-for-approval never --cd "$project")
if [[ $1 == resume ]]; then
    exec "${codex[@]}" resume "${policy[@]}" "${2:---last}"
fi
exec "${codex[@]}" "${policy[@]}"
