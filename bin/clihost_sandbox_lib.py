"""Pure logic for the host-side worker sandbox scheduler (issue #135).

The trusted host scheduler (bin/clihost-sandbox.sh) owns every docker call;
this module owns the arg construction, validation and verification verdicts so
they are unit tested without Docker, root or containers. Stdlib only.

Threat model (issue #135): agent processes are non-root disposable containers
created by the trusted controller. They never get the Docker socket, host
admin access, host paths (except explicit read-only binds), or a network by
default. Every container is created with the full isolation argv from
build_run_args(); verify_inspect() re-checks the LIVE container against the
spec so a drifted/edited run cannot pass quietly.
"""
import json
import re
import sys

CONTAINER_PREFIX = "clihost-sbx-"
WORKER_UID = 10000
WORKER_GID = 10000
HOME_DIR = "/home/worker"
WORKSPACE_DIR = "/workspace"
SCRATCH_DIR = "/scratch"
TMPFS_DIRS = (HOME_DIR, WORKSPACE_DIR, SCRATCH_DIR, "/tmp")

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
# A docker network may be selected explicitly, but the escape-hatch defaults
# (host/bridge/default) are refused: the default contract is offline.
NETWORK_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
FORBIDDEN_NETWORKS = ("host", "bridge", "default")
# Bind path charset: no ':' (volume separator), no ',' (mount-opt separator),
# never a leading '-' (option injection), always absolute.
PATH_RE = re.compile(r"^/[A-Za-z0-9_][A-Za-z0-9_./-]*$")
# Docker image reference charset (name[:tag][@digest]); no whitespace, quotes
# or shell metacharacters — fail closed before the value ever reaches docker.
IMAGE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_./:@-]{0,127}$")


class SpecError(ValueError):
    """A worker spec field is invalid; the scheduler must fail closed."""


def validate_name(name):
    if not isinstance(name, str) or not NAME_RE.match(name):
        raise SpecError(f"invalid worker name {name!r}; expected ^[a-z0-9][a-z0-9_.-]{{0,62}}$")
    return name


def validate_network(network):
    if not isinstance(network, str) or not NETWORK_RE.match(network):
        raise SpecError(f"invalid network {network!r}")
    if network in FORBIDDEN_NETWORKS:
        raise SpecError(
            f"network {network!r} is forbidden; workers default-deny offline "
            "(use 'none' or an explicit restricted docker network)"
        )
    return network


def validate_ro_bind(bind):
    """'HOST:CONTAINER[:CONTAINER]' read-only bind (default container path /fixture)."""
    parts = bind.split(":")
    if len(parts) == 2:
        host, container = parts
    elif len(parts) == 3 and parts[2] == "ro":
        host, container = parts[0], parts[1]
    else:
        raise SpecError(f"invalid read-only bind {bind!r}; expected HOST:CONTAINER")
    for path in (host, container):
        if not isinstance(path, str) or not PATH_RE.match(path):
            raise SpecError(
                f"invalid bind path {path!r} in {bind!r}; expected an absolute "
                "path without ':', ',' or a leading '-'"
            )
    return (host, container)


def _spec_number(spec, key, integer=False):
    value = spec.get(key)
    if isinstance(value, bool) or value is None:
        raise SpecError(f"{key} must be a positive number")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise SpecError(f"{key} must be a positive number") from None
    if integer:
        if number != int(number) or number <= 0:
            raise SpecError(f"{key} must be a positive integer")
        return int(number)
    if number <= 0:
        raise SpecError(f"{key} must be a positive number")
    return number


def _validate_spec(spec):
    validate_name(spec.get("name", ""))
    validate_network(spec.get("network", ""))
    if not isinstance(spec.get("image"), str) or not spec.get("image"):
        raise SpecError("image must be a non-empty string")
    if not IMAGE_RE.match(spec["image"]):
        raise SpecError(
            f"invalid image reference {spec['image']!r}; expected a docker "
            "image name (optionally :tag or @digest) without whitespace, "
            "quotes or shell metacharacters"
        )
    if spec["image"].startswith("-"):
        raise SpecError("image must not start with '-'")
    cpus = _spec_number(spec, "cpus")
    memory_mb = _spec_number(spec, "memory_mb", integer=True)
    pids = _spec_number(spec, "pids", integer=True)
    for bind in spec.get("ro_binds", ()):
        validate_ro_bind(bind)
    cmd = spec.get("cmd", [])
    if not isinstance(cmd, list) or any(not isinstance(a, str) for a in cmd):
        raise SpecError("cmd must be a list of strings")
    return cpus, memory_mb, pids


def build_run_args(spec):
    """Full `docker run -d` argv implementing the issue #135 isolation contract.

    Contract per worker container:
      - explicit non-root --user (uid/gid 10000), fresh disposable tmpfs HOME,
        workspace and scratch (uid-owned, 0700);
      - --read-only system image, only the explicit mounts are writable;
      - --network none (or an explicitly supplied restricted network);
      - --cap-drop ALL + no-new-privileges (default-deny Linux capabilities);
      - CPU / memory (no swap) / pids limits;
      - NO port publishing of any kind;
      - optional HOST:CONTAINER read-only binds only.
    """
    cpus, memory_mb, pids = _validate_spec(spec)
    name = f"{CONTAINER_PREFIX}{spec['name']}"
    mem_bytes = memory_mb * 1024 * 1024
    args = [
        "run",
        "-d",
        "--name", name,
        "--hostname", name,
        "--user", f"{WORKER_UID}:{WORKER_GID}",
        "--cpus", f"{cpus:g}",
        "--memory", str(mem_bytes),
        "--memory-swap", str(mem_bytes),
        "--pids-limit", str(pids),
        "--network", spec["network"],
        "--read-only",
        "--tmpfs", f"{HOME_DIR}:uid={WORKER_UID},gid={WORKER_GID},mode=0700",
        "--tmpfs", f"{WORKSPACE_DIR}:uid={WORKER_UID},gid={WORKER_GID},mode=0700",
        "--tmpfs", f"{SCRATCH_DIR}:uid={WORKER_UID},gid={WORKER_GID},mode=0700",
        "--tmpfs", "/tmp:uid=" f"{WORKER_UID},gid={WORKER_GID},mode=1777",
        "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges",
    ]
    for bind in spec.get("ro_binds", ()):
        host, container = validate_ro_bind(bind)
        args += ["-v", f"{host}:{container}:ro"]
    args.append(spec["image"])
    args.extend(spec.get("cmd", []))
    return args


def _tmpfs_destinations(inspect_obj):
    destinations = set()
    host_config = inspect_obj.get("HostConfig") or {}
    legacy = host_config.get("Tmpfs") or {}
    destinations.update(legacy.keys())
    for mount in inspect_obj.get("Mounts") or []:
        if mount.get("Type") == "tmpfs" and mount.get("Destination"):
            destinations.add(mount["Destination"])
    return destinations


def _bind_mounts(inspect_obj):
    binds = []
    for mount in inspect_obj.get("Mounts") or []:
        if mount.get("Type") == "bind":
            binds.append(mount)
    return binds


def verify_inspect(spec, inspect_obj):
    """Return the list of live-container violations against the spec (empty=ok)."""
    violations = []

    def want(cond, message):
        if not cond:
            violations.append(message)

    cpus, memory_mb, pids = _validate_spec(spec)
    mem_bytes = memory_mb * 1024 * 1024
    host_config = inspect_obj.get("HostConfig") or {}
    config = inspect_obj.get("Config") or {}
    network_settings = inspect_obj.get("NetworkSettings") or {}

    want(host_config.get("NanoCpus") == int(round(cpus * 1e9)),
         f"cpus: NanoCpus={host_config.get('NanoCpus')} expected={int(round(cpus * 1e9))}")
    want(host_config.get("Memory") == mem_bytes,
         f"memory: {host_config.get('Memory')} expected={mem_bytes}")
    want(host_config.get("MemorySwap") == mem_bytes,
         f"memory-swap: {host_config.get('MemorySwap')} expected={mem_bytes} (no swap)")
    want(host_config.get("PidsLimit") == pids,
         f"pids-limit: {host_config.get('PidsLimit')} expected={pids}")
    want(host_config.get("NetworkMode") == spec["network"],
         f"network: {host_config.get('NetworkMode')} expected={spec['network']}")
    want(host_config.get("ReadonlyRootfs") is True, "rootfs is writable")
    want("ALL" in (host_config.get("CapDrop") or []), "capabilities are not dropped (CapDrop ALL missing)")
    want("no-new-privileges" in (host_config.get("SecurityOpt") or []),
         "no-new-privileges missing")
    want(config.get("User") == f"{WORKER_UID}:{WORKER_GID}",
         f"user: {config.get('User')!r} expected {WORKER_UID}:{WORKER_GID}")
    want(not (host_config.get("PortBindings") or {}),
         f"ports published: {host_config.get('PortBindings')}")
    want(not (network_settings.get("Ports") or {}) or
         all(not v for v in (network_settings.get("Ports") or {}).values()),
         f"ports exposed: {network_settings.get('Ports')}")
    want((host_config.get("RestartPolicy") or {}).get("Name") in ("no", ""),
         f"restart policy: {(host_config.get('RestartPolicy') or {}).get('Name')} expected 'no'")

    tmpfs = _tmpfs_destinations(inspect_obj)
    for expected in TMPFS_DIRS:
        want(expected in tmpfs, f"tmpfs mount missing: {expected}")
    extra_tmpfs = tmpfs - set(TMPFS_DIRS)
    want(not extra_tmpfs, f"unexpected tmpfs mounts: {sorted(extra_tmpfs)}")

    expected_binds = {}
    for bind in spec.get("ro_binds", ()):
        host, container = validate_ro_bind(bind)
        expected_binds[container] = host
    for mount in _bind_mounts(inspect_obj):
        destination = mount.get("Destination")
        if mount.get("RW"):
            violations.append(f"writable host bind mount: {destination}")
        elif destination not in expected_binds:
            violations.append(f"unexpected host bind mount: {destination}")
    want(len(_bind_mounts(inspect_obj)) == len(expected_binds),
         "bind mount list does not match the spec")

    return violations


def render_receipt(meta, rows):
    """Render the smoke receipt JSON: meta dict + rows of [check, pass, detail]."""
    checks = []
    for name, passed, detail in rows:
        checks.append({
            "check": str(name),
            "pass": bool(passed),
            "detail": str(detail).replace("\t", " ").replace("\n", " ") or "",
        })
    verdict = "pass" if all(c["pass"] for c in checks) and checks else "fail"
    return json.dumps({"verdict": verdict, "meta": meta, "checks": checks},
                      indent=2, sort_keys=True)


def _ttl_number(spec):
    value = spec.get("ttl_sec", 0)
    if isinstance(value, bool) or value is None:
        raise SpecError("ttl_sec must be a non-negative integer")
    try:
        number = float(value)
    except (TypeError, ValueError):
        raise SpecError("ttl_sec must be a non-negative integer") from None
    if number != int(number) or number < 0:
        raise SpecError("ttl_sec must be a non-negative integer")
    return int(number)


def make_spec(fields):
    """Build and validate a worker spec from raw dispatcher fields.

    Every value arrives as its own argv element (never as a JSON string the
    shell assembled), so quoting cannot corrupt the document: this function
    owns both validation and json.dumps escaping.
    """
    spec = {
        "name": fields.get("name", ""),
        "image": fields.get("image", ""),
        "cpus": fields.get("cpus", ""),
        "memory_mb": fields.get("memory_mb", ""),
        "pids": fields.get("pids", ""),
        "ttl_sec": _ttl_number({"ttl_sec": fields.get("ttl_sec", 0)}),
        "network": fields.get("network", ""),
        "ro_binds": list(fields.get("ro_binds", [])),
        "cmd": list(fields.get("cmd", [])),
    }
    _validate_spec(spec)
    # normalize the numeric fields so the recorded spec holds real numbers
    spec["cpus"] = _spec_number(spec, "cpus")
    spec["memory_mb"] = _spec_number(spec, "memory_mb", integer=True)
    spec["pids"] = _spec_number(spec, "pids", integer=True)
    return spec


def specs_independent(spec_a, spec_b):
    """True when two worker specs have their own limits and their own mounts."""
    _validate_spec(spec_a)
    _validate_spec(spec_b)
    differing = [
        key for key in ("cpus", "memory_mb", "pids")
        if _spec_number(spec_a, key) != _spec_number(spec_b, key)
    ]
    return bool(differing) and spec_a.get("ro_binds", []) != spec_b.get("ro_binds", [])


def main(argv):
    """Tiny CLI used by bin/clihost-sandbox.sh:
      run-args '<spec-json>'            print the docker run argv, one per line
      make-spec [--field VALUE]...      validate raw fields, print spec JSON
                                        [--ro-dir HOST:CONT]... [-- ARG...] = cmd
      verify '<spec-json>'              read docker inspect JSON on stdin, print
                                        violations; exit 1 when non-empty
      receipt '<meta-json>'             read '<name>\\t<0|1>\\t<detail>' rows on
                                        stdin, print the receipt JSON; exit 1 on fail
      specs-independent '<a>' '<b>'     exit 0 when the two worker specs have
                                        independent limits and mounts
    """
    command = argv[0] if argv else ""
    if command == "make-spec":
        # make-spec --name N --image I --cpus F --memory-mb N --pids N
        #         --ttl-sec N --network NET [--ro-dir HOST:CONTAINER]...
        #         [-- ARG...] -> validated, json.dumps-escaped spec JSON
        fields = {"ro_binds": [], "cmd": []}
        target = None
        in_cmd = False
        for arg in argv[1:]:
            if in_cmd:
                fields["cmd"].append(arg)
            elif arg == "--":
                in_cmd = True
            elif target is not None:
                if target == "ro-dir":
                    fields["ro_binds"].append(arg)
                else:
                    fields[target] = arg
                target = None
            elif arg in ("--name", "--image", "--cpus", "--memory-mb",
                         "--pids", "--ttl-sec", "--network", "--ro-dir"):
                target = arg[2:].replace("-", "_")
            elif arg.startswith("-"):
                print(f"ERROR: make-spec: unknown flag {arg!r}", file=sys.stderr)
                return 2
            else:
                # positional read-only bind (the dispatcher's --ro-dir list)
                fields["ro_binds"].append(arg)
        if target is not None:
            print(f"ERROR: make-spec: flag {target} needs a value",
                  file=sys.stderr)
            return 2
        try:
            print(json.dumps(make_spec(fields)))
        except (SpecError, ValueError) as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 1
        return 0
    if command == "specs-independent" and len(argv) == 3:
        try:
            independent = specs_independent(json.loads(argv[1]), json.loads(argv[2]))
        except (SpecError, json.JSONDecodeError) as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 1
        if not independent:
            print("ERROR: worker specs are not independent "
                  "(limits and/or mounts coincide)", file=sys.stderr)
            return 1
        return 0
    if len(argv) != 2 or command not in ("run-args", "verify", "receipt"):
        print("usage: clihost_sandbox_lib.py {run-args|verify|receipt} '<json>' "
              "| specs-independent '<a>' '<b>'", file=sys.stderr)
        return 2
    payload = argv[1]
    if command == "run-args":
        try:
            for arg in build_run_args(json.loads(payload)):
                print(arg)
        except SpecError as error:
            print(f"ERROR: {error}", file=sys.stderr)
            return 1
        return 0
    if command == "verify":
        inspected = json.load(sys.stdin)
        # docker inspect prints an array; verify every listed container.
        if isinstance(inspected, dict):
            inspected = [inspected]
        violations = []
        for obj in inspected:
            violations.extend(verify_inspect(json.loads(payload), obj))
        for violation in violations:
            print(violation)
        return 1 if violations else 0
    rows = []
    for line in sys.stdin.read().splitlines():
        if not line:
            continue
        parts = line.split("\t", 2)
        if len(parts) != 3:
            print(f"ERROR: bad receipt row: {line!r}", file=sys.stderr)
            return 2
        rows.append((parts[0], parts[1] == "1", parts[2]))
    output = render_receipt(json.loads(payload), rows)
    print(output)
    return 0 if json.loads(output)["verdict"] == "pass" else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
