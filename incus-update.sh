#!/usr/bin/env bash

die() { echo "ERROR: $*" >&2; exit 1; }
warn() { echo "WARN:  $*" >&2; }
info() { echo "INFO:  $*"; }

usage() {
    cat <<EOF
Usage: $(basename "$0") [--force] <container> [container ...]
       $(basename "$0") [--force] -a|--all
       $(basename "$0") --check
       $(basename "$0") --list-dated

Rebuild OCI containers from their recorded source images.

  --set-source <container> <image-ref>
                   Record (or overwrite) the source image for a container
                   without rebuilding.  Useful to pre-register a source so
                   future rebuilds work without --from.
  -a, --all        Rebuild every OCI container with recorded source metadata.
  --from <ref>     Override the source image for the next rebuild(s).
                   <ref> is a full Incus image reference such as
                   docker:diegosouzapw/omniroute:latest or
                   docker:ghcr.io/myorg/myapp:v2.
                   The ref is persisted as the new recorded source on success.
  --check          Check OCI containers against remote registries and print
                   a quick status table (requires skopeo).
                   Versioned tags older than 6 months are flagged as
                   MANUAL CHECK on every run.
  --list-dated     List containers whose recorded OCI image tag contains digits.
  --force          Permit rebuilding a container with a digit-containing tag.

When no recorded source exists the script attempts to recover one from
container image metadata (image.description / image.id) before giving up.

Digit-containing tags (for example, 1.2.3 or 20260802) are treated as
deliberately pinned/versioned and are not rebuilt unless --force is supplied.
EOF
}

build_remote_map() {
    incus remote list --format json | python3 -c '
import json
import re
import sys

remotes = json.load(sys.stdin)
for name, value in remotes.items():
    # Incus currently reports OCI endpoints in Addrs (older versions used Addr).
    addrs = value.get("Addrs") or ([value.get("Addr")] if value.get("Addr") else [])
    for addr in addrs:
        host = re.sub(r"https?://[^@]*@", "https://", addr)
        host = re.sub(r"https?://", "", host).rstrip("/")
        if host and host != "unix://":
            print(f"{name}\t{host}")
'
}

desc_to_host() {
    local description="$1"
    description=${description% (OCI)}
    printf '%s\n' "${description%%/*}"
}

find_remote() {
    local host="$1"
    local remote remote_host
    while IFS=$'\t' read -r remote remote_host; do
        if [ "$host" = "$remote_host" ] ||
            { [ "$host" = 'docker.io' ] && [ "$remote_host" = 'registry-1.docker.io' ]; } ||
            { [ "$host" = 'registry-1.docker.io' ] && [ "$remote_host" = 'docker.io' ]; }; then
            printf '%s\n' "$remote"
            return 0
        fi
    done <<< "$REMOTE_MAP"
}

container_source() {
    incus config get "$1" user.incus-update.source
}

validate_source() {
    case "$1" in
        *:*:*|*/*:*) return 0 ;;
        *) die "invalid image reference '$1' — expected format like docker:library/nginx:1.27" ;;
    esac
}

set_container_source() {
    local container="$1"
    local source="$2"

    validate_source "$source"

    incus config set "$container" "user.incus-update.source=$source" ||
        die "failed to record source for $container"
    info "$container: recorded source $source"
}

is_versioned_tag() {
    printf '%s' "$1" | grep -qE '[0-9]'
}

source_from_metadata() {
    # Try to recover a source image reference from container config metadata.
    local container="$1"
    local img_id img_desc host remote source

    img_id=$(incus config get "$container" image.id 2>/dev/null) || img_id=''
    [ -z "$img_id" ] && return 1

    # image.id looks like "diegosouzapw/omniroute:latest" (no registry prefix)
    # image.description looks like "docker.io/diegosouzapw/omniroute (OCI)"
    img_desc=$(incus config get "$container" image.description 2>/dev/null) || img_desc=''
    if [ -n "$img_desc" ]; then
        host="${img_desc% (OCI)}"
        host="${host%%/*}"
    fi
    [ -n "$host" ] || host='docker.io'

    # Resolve the Incus remote name for this registry
    [ -z "$REMOTE_MAP" ] && REMOTE_MAP=$(build_remote_map)
    remote=$(find_remote "$host")
    [ -n "$remote" ] || remote="$host"

    source="$remote:$img_id"
    printf '%s' "$source"
    return 0
}

inspect_container() {
    local container="$1"
    local source tag

    source=$(container_source "$container") || source=''
    if [ -z "$source" ]; then
        source=$(source_from_metadata "$container") || source=''
    fi
    if [ -z "$source" ]; then
        warn "$container: no recorded source and no image metadata to recover from; use --from <image-ref> to specify one"
        return 1
    fi

    tag="${source##*:}"
    printf '%s\t%s\n' "$source" "$tag"
}

remote_image_fingerprint() {
    local source="$1"
    incus image info "$source" 2>/dev/null | awk '/^Fingerprint:/ {print $2; exit}'
}

find_stale_images() {
    local source="$1"
    local remote_fp="$2"

    python3 - "$source" "$remote_fp" <<'PY'
import json
import subprocess
import sys
import urllib.parse

source = sys.argv[1]
remote_fp = sys.argv[2]

def run_json(cmd):
    return json.loads(subprocess.check_output(cmd, text=True))

def normalize_host(addr):
    if not addr or addr == "unix://":
        return None
    parsed = urllib.parse.urlparse(addr)
    host = (parsed.hostname or "").lower()
    if not host:
        return None
    if parsed.port:
        host = f"{host}:{parsed.port}"
    if host == "registry-1.docker.io":
        host = "docker.io"
    return host

def normalize_aliases(host, ref):
    last_slash = ref.rfind("/")
    last_colon = ref.rfind(":")
    if last_colon > last_slash:
        repo, tag = ref[:last_colon], ref[last_colon + 1:]
    else:
        repo, tag = ref, "latest"
    repos = {repo}
    if host == "docker.io":
        if "/" not in repo:
            repos.add(f"library/{repo}")
        elif repo.startswith("library/"):
            repos.add(repo.removeprefix("library/"))
    aliases = set()
    for r in repos:
        aliases.add(f"{r}:{tag}")
        if tag == "latest":
            aliases.add(r)
    return aliases

if ":" not in source:
    sys.exit(0)

remote_name, ref = source.split(":", 1)
remotes = run_json(["incus", "remote", "list", "--format", "json"])
target_host = None
if remote_name in remotes:
    r = remotes[remote_name]
    addrs = r.get("Addrs") or ([r.get("Addr")] if r.get("Addr") else [])
    for a in addrs:
        target_host = normalize_host(a)
        if target_host:
            break
else:
    target_host = remote_name.lower()
    if target_host == "registry-1.docker.io":
        target_host = "docker.io"

if not target_host:
    sys.exit(0)

want_aliases = normalize_aliases(target_host, ref)

for img in run_json(["incus", "image", "list", "--format", "json"]):
    fp = img.get("fingerprint", "")
    if not fp or fp == remote_fp:
        continue
    us = img.get("update_source") or {}
    if us.get("protocol") != "oci":
        continue
    img_host = normalize_host(us.get("server", ""))
    img_alias = (us.get("alias") or "").strip()
    if img_host == target_host and img_alias in want_aliases:
        can_delete = bool(img.get("cached")) and not img.get("aliases")
        print(f"{fp}\t{'delete' if can_delete else 'keep'}")
PY
}

refresh_stale_images() {
    local container="$1"
    local source="$2"
    local remote_fp="$3"
    local lines fp policy

    lines=$(find_stale_images "$source" "$remote_fp" 2>/dev/null) || {
        warn "$container: failed to inspect local image cache for $source"
        return 0
    }
    [ -z "$lines" ] && return 0

    while IFS=$'\t' read -r fp policy; do
        [ -n "$fp" ] || continue
        info "$container: refreshing stale cached image ${fp:0:12} for $source (remote ${remote_fp:0:12})"
        if ! incus image refresh "$fp" >/dev/null 2>&1; then
            warn "$container: incus image refresh ${fp:0:12} failed"
        fi
        # Incus 7.8 rebuild can still pick a stale unaliased cached image; remove it if still present.
        if [ "$policy" = "delete" ] && incus image info "$fp" >/dev/null 2>&1; then
            info "$container: removing stale unaliased cache entry ${fp:0:12} so rebuild pulls ${remote_fp:0:12}"
            incus image delete "$fp" || warn "$container: failed to delete stale cached image ${fp:0:12}"
        fi
    done <<< "$lines"
}

rebuild_container() {
    local container="$1"
    local source tag remote_fp new_base_fp

    if [ -n "$FROM_SOURCE" ]; then
        source="$FROM_SOURCE"
        validate_source "$source"
    else
        local details
        details=$(inspect_container "$container") || return 1
        IFS=$'\t' read -r source tag <<< "$details"
        if is_versioned_tag "$tag" && ! $FORCE; then
            warn "$container: image tag '$tag' looks versioned (contains digits); refusing to rebuild without --force"
            return 1
        fi
    fi

    remote_fp=$(remote_image_fingerprint "$source") || remote_fp=''
    if [ -n "$remote_fp" ]; then
        refresh_stale_images "$container" "$source" "$remote_fp"
    else
        warn "$container: could not resolve remote fingerprint for $source; proceeding without cache check"
    fi

    info "$container: rebuilding from $source"
    incus rebuild "$source" "$container" --force || return 1

    new_base_fp=$(incus config get "$container" volatile.base_image 2>/dev/null) || new_base_fp=''
    if [ -n "$remote_fp" ] && [ -n "$new_base_fp" ] && [ "$new_base_fp" != "$remote_fp" ]; then
        warn "$container: rebuilt image fingerprint mismatch (got ${new_base_fp:0:12}, expected ${remote_fp:0:12})"
        return 1
    fi

    info "$container: done"

    # Persist source if it changed or was not previously recorded
    local current_source
    current_source=$(container_source "$container") || current_source=''
    if [ "$source" != "$current_source" ]; then
        incus config set "$container" "user.incus-update.source=$source" 2>/dev/null &&
            info "$container: recorded source $source" ||
            warn "$container: rebuild succeeded but failed to persist source"
    fi

    # Persist the rebuilt image's created timestamp so --check stays accurate
    # even after Incus prunes the local image cache.
    local base_fp img_created
    base_fp=$(incus config get "$container" volatile.base_image 2>/dev/null) || base_fp=''
    if [ -n "$base_fp" ]; then
        img_created=$(incus image list --format json 2>/dev/null | python3 -c '
import json, sys
fp = sys.argv[1]
for img in json.load(sys.stdin):
    if img.get("fingerprint") == fp:
        print(img.get("created_at", ""))
        break
' "$base_fp") || img_created=''
        if [ -n "$img_created" ]; then
            incus config set "$container" "user.incus-update.image-created=$img_created" 2>/dev/null || true
        fi
    fi
}

check_updates() {
    command -v skopeo >/dev/null 2>&1 || die "'skopeo' not found in PATH (required for --check)"

    python3 - <<'PY'
import concurrent.futures
import datetime as dt
import json
import re
import subprocess
import sys
import urllib.parse

MANUAL_CHECK_DAYS = 180  # ~6 months
SKEW_SECONDS = 3600      # ignore minor label vs image config build skew


def run_json(cmd):
    p = subprocess.run(cmd, capture_output=True, text=True)
    if p.returncode != 0:
        raise RuntimeError(p.stderr.strip() or f"{' '.join(cmd)} failed")
    return json.loads(p.stdout)


def parse_dt(value):
    if not value:
        return None
    s = value.strip()
    if s.startswith("0001-01-01") or s.startswith("1970-01-01"):
        return None
    # Handle "+0000" without colon and trailing "Z"
    s = s.replace("Z", "+00:00")
    s = re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", s)
    # Trim nanoseconds to microseconds for Python <3.11 compatibility
    s = re.sub(r"(\.\d{6})\d+", r"\1", s)
    try:
        parsed = dt.datetime.fromisoformat(s)
        if parsed.tzinfo is None:
            parsed = parsed.replace(tzinfo=dt.timezone.utc)
        return parsed.astimezone(dt.timezone.utc)
    except ValueError:
        return None


def build_remotes():
    raw = run_json(["incus", "remote", "list", "--format", "json"])
    by_name = {}
    by_host = {}
    for name, val in raw.items():
        addrs = val.get("Addrs") or ([val["Addr"]] if val.get("Addr") else [])
        for addr in addrs:
            if not addr or addr == "unix://":
                continue
            parsed = urllib.parse.urlparse(addr)
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            if parsed.port:
                host = f"{host}:{parsed.port}"
            creds = None
            if parsed.username:
                creds = f"{parsed.username}:{parsed.password or ''}"
            entry = {"name": name, "host": host, "creds": creds}
            by_name.setdefault(name, entry)
            by_host.setdefault(host, entry)
    return by_name, by_host


def resolve_source(cfg, by_host):
    src = cfg.get("user.incus-update.source", "").strip()
    if not src:
        img_id = cfg.get("image.id", "").strip()
        if not img_id:
            return None
        desc = cfg.get("image.description", "").strip()
        host = desc.removesuffix(" (OCI)").split("/", 1)[0].lower() if desc else "docker.io"
        if not host:
            host = "docker.io"
        if host == "registry-1.docker.io":
            host = "docker.io"
        entry = by_host.get(host)
        remote = entry["name"] if entry else host
        src = f"{remote}:{img_id}"
    return src


def to_skopeo_target(src, by_name, by_host):
    if ":" not in src:
        return None, None, None
    remote, rest = src.split(":", 1)
    entry = by_name.get(remote) or by_host.get(remote.lower())
    if entry:
        host = entry["host"]
        creds = entry["creds"]
    else:
        host = remote
        creds = None

    if host == "registry-1.docker.io":
        host = "docker.io"

    # Split repo and tag (tag is after the last ':' only if after the last '/')
    last_slash = rest.rfind("/")
    last_colon = rest.rfind(":")
    if last_colon > last_slash:
        repo, tag = rest[:last_colon], rest[last_colon + 1:]
    else:
        repo, tag = rest, "latest"

    if host == "docker.io" and "/" not in repo:
        repo = f"library/{repo}"

    return f"docker://{host}/{repo}:{tag}", tag, creds


def build_image_dates():
    raw = run_json(["incus", "image", "list", "--format", "json"])
    dates = {}
    for img in raw:
        fp = img.get("fingerprint", "")
        if not fp:
            continue
        parsed = parse_dt(img.get("created_at", ""))
        if parsed:
            dates[fp] = parsed
    return dates


def local_date(container, cfg, img_dates):
    # 1. Recorded image created timestamp from incus-update rebuild
    val = cfg.get("user.incus-update.image-created", "").strip()
    parsed = parse_dt(val)
    if parsed:
        return parsed, False

    # 2. Local Incus image cache via volatile.base_image (exact match to remote Created)
    fp = cfg.get("volatile.base_image", "").strip()
    if fp and fp in img_dates:
        return img_dates[fp], False

    # 3. OCI image label metadata on container config
    val = cfg.get("image.oci.created", "").strip()
    parsed = parse_dt(val)
    if parsed:
        return parsed, False

    title = cfg.get("image.oci.title", "")
    m = re.search(r"org\.opencontainers\.image\.created=([^,\s]+)", title)
    if m:
        parsed = parse_dt(m.group(1))
        if parsed:
            return parsed, False

    # 4. Fallback to container created_at (does not update on incus rebuild)
    parsed = parse_dt(container.get("created_at", ""))
    return parsed, True


def inspect_one(item, by_name, by_host, now):
    name, src, tag, skopeo_ref, creds, loc_dt, loc_approx = item
    versioned = bool(re.search(r"[0-9]", tag))

    if not skopeo_ref:
        return (name, src or "-", tag, loc_dt, loc_approx, None, versioned, "NO SOURCE", 4)

    cmd = ["skopeo", "inspect", "--no-tags"]
    if creds:
        cmd.extend(["--creds", creds])
    cmd.append(skopeo_ref)

    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=20)
    except subprocess.TimeoutExpired:
        p = None

    rem_dt = None
    err = None
    if p is None:
        err = "timeout"
    elif p.returncode != 0:
        lines = (p.stderr or p.stdout).strip().splitlines()
        err = lines[-1] if lines else "inspect failed"
        if "unauthorized" in err.lower() or "denied" in err.lower():
            err = "auth required"
        elif "manifest unknown" in err.lower() or "not found" in err.lower():
            err = "tag not found"
        elif len(err) > 28:
            err = err[:25] + "..."
    else:
        try:
            data = json.loads(p.stdout)
            rem_dt = parse_dt(data.get("Created", ""))
        except json.JSONDecodeError:
            err = "invalid json"

    ref_dt = rem_dt or loc_dt
    age_days = (now - ref_dt).days if ref_dt else None

    if versioned:
        if age_days is not None and age_days > MANUAL_CHECK_DAYS:
            months = max(6, round(age_days / 30))
            return (name, src, tag, loc_dt, loc_approx, rem_dt, True, f"MANUAL CHECK ({months}mo)", 1)
        if err:
            return (name, src, tag, loc_dt, loc_approx, rem_dt, True, f"ERROR ({err})", 2)
        if not rem_dt:
            return (name, src, tag, loc_dt, loc_approx, rem_dt, True, "NO DATE (pinned)", 3)
        if rem_dt and loc_dt:
            if loc_approx:
                is_newer = rem_dt.date() > loc_dt.date()
            else:
                is_newer = (rem_dt - loc_dt).total_seconds() > SKEW_SECONDS
            if is_newer:
                return (name, src, tag, loc_dt, loc_approx, rem_dt, True, "UPDATE (pinned)", 0)
        return (name, src, tag, loc_dt, loc_approx, rem_dt, True, "OK (pinned)", 3)

    if err:
        if age_days is not None and age_days > MANUAL_CHECK_DAYS:
            months = max(6, round(age_days / 30))
            return (name, src, tag, loc_dt, loc_approx, rem_dt, False, f"MANUAL CHECK ({months}mo)", 1)
        return (name, src, tag, loc_dt, loc_approx, rem_dt, False, f"ERROR ({err})", 2)

    if not rem_dt:
        return (name, src, tag, loc_dt, loc_approx, rem_dt, False, "NO DATE", 3)

    if rem_dt and loc_dt:
        if loc_approx:
            is_newer = rem_dt.date() > loc_dt.date()
        else:
            is_newer = (rem_dt - loc_dt).total_seconds() > SKEW_SECONDS
        if is_newer:
            return (name, src, tag, loc_dt, loc_approx, rem_dt, False, "UPDATE", 0)
    return (name, src, tag, loc_dt, loc_approx, rem_dt, False, "OK", 3)


def fmt_date(val, approx=False):
    if not val:
        return "-"
    s = val.strftime("%Y-%m-%d")
    return f"~{s}" if approx else s


def main():
    by_name, by_host = build_remotes()
    img_dates = build_image_dates()
    containers = run_json(["incus", "list", "--format", "json"])
    now = dt.datetime.now(dt.timezone.utc)

    items = []
    for c in containers:
        cfg = c.get("config", {})
        is_oci = cfg.get("image.type") == "oci" or cfg.get("volatile.container.oci") == "true"
        if not is_oci:
            continue
        name = c["name"]
        src = resolve_source(cfg, by_host)
        loc_dt, loc_approx = local_date(c, cfg, img_dates)
        if not src:
            items.append((name, "", "-", None, None, loc_dt, loc_approx))
            continue
        skopeo_ref, tag, creds = to_skopeo_target(src, by_name, by_host)
        items.append((name, src, tag or "latest", skopeo_ref, creds, loc_dt, loc_approx))

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = [pool.submit(inspect_one, it, by_name, by_host, now) for it in items]
        for f in concurrent.futures.as_completed(futs):
            results.append(f.result())

    results.sort(key=lambda r: (r[8], r[0]))

    w_name = max([len("CONTAINER")] + [len(r[0]) for r in results])
    w_src = max([len("SOURCE")] + [len(r[1]) for r in results])
    w_src = min(w_src, 52)
    header = f"{'CONTAINER':<{w_name}}  {'SOURCE':<{w_src}}  {'LOCAL':<11}  {'REMOTE':<10}  STATUS"
    print(header)
    print("-" * len(header))

    counts = {"update": 0, "manual": 0, "error": 0, "ok": 0}
    for name, src, _tag, loc_dt, loc_approx, rem_dt, _ver, status, rank in results:
        src_disp = src if len(src) <= w_src else src[: w_src - 1] + "…"
        print(f"{name:<{w_name}}  {src_disp:<{w_src}}  {fmt_date(loc_dt, loc_approx):<11}  {fmt_date(rem_dt):<10}  {status}")
        if rank == 0:
            counts["update"] += 1
        elif rank == 1:
            counts["manual"] += 1
        elif rank in (2, 4):
            counts["error"] += 1
        else:
            counts["ok"] += 1

    print(
        f"\nSummary: {counts['update']} update(s), {counts['manual']} manual check(s), "
        f"{counts['ok']} ok, {counts['error']} error(s)  "
        f"(~ = container created_at, not image build date)"
    )


try:
    main()
except Exception as exc:
    print(f"ERROR: {exc}", file=sys.stderr)
    sys.exit(1)
PY
}

list_dated_containers() {
    local container details source tag found=0 untracked=0
    local container_list

    container_list=$(incus list -c n --format csv) || return 1

    printf '%-24s %-64s %s\n' 'CONTAINER' 'RECORDED SOURCE' 'TAG'
    while IFS= read -r container; do
        [ -n "$container" ] || continue
        details=$(inspect_container "$container") || {
            untracked=$((untracked + 1))
            continue
        }
        IFS=$'\t' read -r source tag <<< "$details"
        if is_versioned_tag "$tag"; then
            printf '%-24s %-64s %s\n' "$container" "$source" "$tag"
            found=1
        fi
    done <<< "$container_list"

    [ "$found" -eq 1 ] || info 'no recorded sources have digit-containing tags'
    [ "$untracked" -eq 0 ] || warn "$untracked container(s) have no recorded source and cannot be classified; add one with --set-source or --from"
}

command -v incus >/dev/null 2>&1 || die "'incus' not found in PATH"
command -v python3 >/dev/null 2>&1 || die "'python3' not found in PATH"

FORCE=false
CHECK=false
LIST_DATED=false
SET_SOURCE=false
ALL=false
FROM_SOURCE=""
containers=()

while [ "$#" -gt 0 ]; do
    case "$1" in
        --force) FORCE=true ;;
        --check) CHECK=true ;;
        --from)
            shift
            [ "$#" -gt 0 ] || die "--from requires an image reference argument"
            FROM_SOURCE="$1"
            validate_source "$FROM_SOURCE"
            ;;
        --list-dated) LIST_DATED=true ;;
        --set-source) SET_SOURCE=true ;;
        -a|--all) ALL=true ;;
        -h|--help) usage; exit 0 ;;
        --*) die "unknown option: $1" ;;
        *) containers+=("$1") ;;
    esac
    shift
done

if $CHECK; then
    $SET_SOURCE && die "--check cannot be combined with --set-source"
    $LIST_DATED && die "--check cannot be combined with --list-dated"
    $ALL && die "--check cannot be combined with --all"
    [ -n "$FROM_SOURCE" ] && die "--check cannot be combined with --from"
    [ "${#containers[@]}" -eq 0 ] || die "--check cannot be combined with container names"
    check_updates
    exit $?
fi

if $SET_SOURCE; then
    $LIST_DATED && die "--set-source cannot be combined with --list-dated"
    $ALL && die "--set-source cannot be combined with --all"
    [ "${#containers[@]}" -eq 2 ] || die "--set-source requires <container> and <image-reference>"
    set_container_source "${containers[0]}" "${containers[1]}"
    exit 0
fi

[ -n "$FROM_SOURCE" ] && $ALL && die "--from cannot be combined with --all"
[ -n "$FROM_SOURCE" ] && $LIST_DATED && die "--from cannot be combined with --list-dated"

if $LIST_DATED; then
    $ALL || [ "${#containers[@]}" -eq 0 ] || die "--list-dated cannot be combined with container names"
    list_dated_containers || die 'failed to list Incus containers'
    exit 0
fi

if $ALL && [ "${#containers[@]}" -gt 0 ]; then
    die "--all cannot be combined with container names"
fi
if ! $ALL && [ "${#containers[@]}" -eq 0 ]; then
    usage >&2
    exit 1
fi

if $ALL; then
    container_list=$(incus list -c n --format csv) || die 'failed to list Incus containers'
    mapfile -t containers <<< "$container_list"
fi

failed=0
for container in "${containers[@]}"; do
    rebuild_container "$container" || failed=$((failed + 1))
done

[ "$failed" -eq 0 ] || die "$failed container(s) failed to rebuild"
