#!/bin/sh
# The packager inserts a pinned CLI and release digest per target.
# The bootstrap pins both the CLI and the Linux block worker. The CLI verifies the signed
# component release, pairs this exact key, and installs the user Agent service.
set -eu
umask 077
hbx_version='__HBX_VERSION__'
hbx_origin='__PUBLIC_ORIGIN__'
hbx_server=''
hbx_pair=''
usage() {
    echo 'Usage: install.sh [--connect] --server HTTPS_ORIGIN --token PAIR_ID [--state DIRECTORY] [--foreground]'
    echo 'Targets: macOS arm64, Linux amd64 and Linux arm64. --pair is an alias for --token.'
}
case "${1:-}" in --help|-h) usage; exit 0 ;; esac
hbx_state=""
hbx_explicit_state=0
hbx_foreground=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --connect) shift ;;
        --foreground) hbx_foreground=1; shift ;;
        --help|-h) usage; exit 0 ;;
        --server) [ "$#" -ge 2 ] || { echo 'Missing --server value' >&2; exit 2; }; hbx_server=$2; shift 2 ;;
        --pair|--token) [ "$#" -ge 2 ] && [ -z "$hbx_pair" ] || { echo 'Missing or repeated pairing ID' >&2; exit 2; }; hbx_pair=$2; shift 2 ;;
        --state) [ "$#" -ge 2 ] || { echo 'Missing --state value' >&2; exit 2; }; hbx_state=$2; hbx_explicit_state=1; shift 2 ;;
        *) usage >&2; exit 2 ;;
    esac
done
if [ "$hbx_explicit_state" = 0 ]; then
    hbx_state="${HOME:?HOME must name the target user home}/.hbx-node"
    hbx_legacy="$HOME/.sbx-node"
    if [ ! -e "$hbx_state" ] && [ ! -L "$hbx_state" ] && [ ! -L "$hbx_legacy" ]; then
        for hbx_marker in installation.json node.json; do
            if [ -f "$hbx_legacy/$hbx_marker" ] && [ ! -L "$hbx_legacy/$hbx_marker" ]; then
                hbx_state=$hbx_legacy
                break
            fi
        done
    fi
fi
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) hbx_target=darwin/arm64 ;;
    Linux/x86_64|Linux/amd64) hbx_target=linux/amd64 ;;
    Linux/aarch64|Linux/arm64) hbx_target=linux/arm64 ;;
    *) echo 'Unsupported platform. Requires macOS arm64, Linux amd64 or Linux arm64.' >&2; exit 1 ;;
esac
hbx_suffix=$(printf '%s' "$hbx_target" | tr / -)
case "$hbx_target" in
# __HBX_TARGETS__
    *) echo "No published release for $hbx_target." >&2; exit 1 ;;
esac
[ -n "$hbx_pair" ] || { echo 'Copy the complete command from Add Node.' >&2; exit 2; }
[ "$hbx_server" = "$hbx_origin" ] || { echo 'Installer and requested server do not match.' >&2; exit 2; }
case "$hbx_pair" in *[!a-z0-9-]*|'') echo 'Invalid pairing identifier.' >&2; exit 2 ;; esac
case "$hbx_version:$hbx_sha256:$hbx_size:$hbx_origin" in *'__'*) echo 'This is an unpublished installer template.' >&2; exit 1 ;; esac
case "$hbx_state" in /*) ;; *) echo '--state must be an absolute directory.' >&2; exit 2 ;; esac
directory_mode() {
    case "$hbx_target" in
        darwin/*) stat -f '%Lp' "$1" ;;
        linux/*) stat -c '%a' "$1" ;;
    esac
}
sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum < "$1" | awk '{print $1}'
    else
        shasum -a 256 < "$1" | awk '{print $1}'
    fi
}
[ ! -L "$hbx_state" ] || { echo 'Refusing a symlink state directory.' >&2; exit 1; }
mkdir -p "$hbx_state"
[ "$(directory_mode "$hbx_state")" = 700 ] || { echo 'State directory must have mode 0700; existing permissions were not changed.' >&2; exit 1; }
# Bootstrap has no enrolled device session or control snapshot. It cannot
# authorize replacing a Mac host binary on a live runtime. Check before
# downloading and again at publication, including dangling state links.
protect_mac_runtime() {
    [ "$hbx_target" = darwin/arm64 ] || return 0
    if [ -L "$hbx_state/runtime" ] || [ -L "$hbx_state/runtime/mac" ] ||
       [ -e "$hbx_state/runtime/mac" ] ||
       { [ -f "$hbx_state/installation.json" ] && [ -e "$hbx_state/bin/hbx" ]; }; then
        if [ ! -L "$hbx_state/bin" ] && [ ! -L "$hbx_state/bin/hbx" ] &&
           [ -f "$hbx_state/bin/hbx" ] && [ "$(sha256 "$hbx_state/bin/hbx")" = "$hbx_sha256" ]; then
            hbx_reuse=yes
            return 0
        fi
        echo '{"code":"rollback_blocked","verified":false,"blocking_count":1,"blockers":[{"id":"hbx","reason":"unscoped_downgrade"}]}' >&2
        exit 1
    fi
}
hbx_reuse=no
protect_mac_runtime
hbx_free_kib=$(df -Pk "$hbx_state" | awk 'NR == 2 { print $4 }')
case "$hbx_free_kib:$hbx_size" in *[!0-9:]*|:*) echo 'Cannot verify available disk space.' >&2; exit 1 ;; esac
hbx_needed_kib=$((20971520 + (hbx_size + 1023) / 1024))
[ "$hbx_free_kib" -ge "$hbx_needed_kib" ] || { echo 'CLI bootstrap would leave less than 20 GiB free; free reconstructible caches first.' >&2; exit 1; }
hbx_temporary=$(mktemp -d "$hbx_state/.bootstrap.XXXXXXXX")
trap 'rm -f "$hbx_temporary/hbx" "$hbx_temporary/worker" "$hbx_temporary/release.json"; rmdir "$hbx_temporary" 2>/dev/null || true' 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM
# Check the exact signed envelope pinned by this installer. The CLI verifies
# the signature and host target before it creates or resumes an enrollment.
if [ -n "$hbx_manifest" ]; then
    curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 30 --retry 3 --retry-delay 2 --max-filesize 1048576 \
        "$hbx_origin/downloads/release-$hbx_suffix.json" -o "$hbx_temporary/release.json"
    [ "$(sha256 "$hbx_temporary/release.json")" = "$hbx_manifest" ] || { echo 'Release SHA256 verification failed.' >&2; exit 1; }
fi
curl_download() {
    hbx_url=$1
    hbx_dest=$2
    shift 2
    if [ "${HBX_PROGRESS:-}" != 1 ] && { [ "${HBX_PROGRESS:-}" = 0 ] || ! [ -t 2 ]; }; then
        set -- --silent "$@"
    fi
    curl --fail --show-error --location --proto '=https' --tlsv1.2 --connect-timeout 15 \
        --speed-limit 1024 --speed-time 60 --retry 3 --retry-delay 2 "$@" "$hbx_url" -o "$hbx_dest"
}
hbx_mib=$(LC_ALL=C awk -v size="$hbx_size" 'BEGIN { printf "%.1f", size / 1048576 }')
printf 'Downloading hybridbox CLI (%s, %s MiB) %s…\n' "$hbx_target" "$hbx_mib" "$hbx_version" >&2
# Resume only within this private bootstrap directory. A server may not
# support ranges, so retry from zero after a rejected resume or bad digest.
hbx_attempt=0
hbx_clean_retry=0
while :; do
    hbx_attempt=$((hbx_attempt + 1))
    hbx_error=0
    curl_download "$hbx_origin$hbx_cli" "$hbx_temporary/hbx" --max-filesize "$hbx_size" -C - || hbx_error=$?
    hbx_actual_size=0
    if [ -f "$hbx_temporary/hbx" ]; then
        hbx_actual_size=$(wc -c < "$hbx_temporary/hbx" | tr -d ' ')
    fi
    if [ "$hbx_actual_size" -gt "$hbx_size" ]; then
        rm -f "$hbx_temporary/hbx"
    elif [ "$hbx_actual_size" = "$hbx_size" ]; then
        if [ "$(sha256 "$hbx_temporary/hbx")" = "$hbx_sha256" ]; then
            break
        fi
        [ "$hbx_clean_retry" = 0 ] || { echo 'CLI SHA256 verification failed.' >&2; exit 1; }
        echo 'CLI SHA256 mismatch. Retrying from the beginning.' >&2
        hbx_clean_retry=1
        rm -f "$hbx_temporary/hbx"
        continue
    fi
    if [ "$hbx_attempt" -ge 6 ]; then
        echo 'CLI download incomplete or size verification failed.' >&2
        exit 1
    fi
    case "$hbx_error" in
        22|33|36|63) rm -f "$hbx_temporary/hbx" ;;
    esac
    echo 'CLI download interrupted. Retrying in 2 seconds…' >&2
    sleep 2
done
[ ! -L "$hbx_state/bin" ] || { echo 'Refusing symlink CLI directory.' >&2; exit 1; }
mkdir -p "$hbx_state/bin"
[ "$(directory_mode "$hbx_state/bin")" = 700 ] || { echo 'CLI directory must have mode 0700.' >&2; exit 1; }
[ ! -e "$hbx_state/bin/hbx" ] || [ -f "$hbx_state/bin/hbx" ] || { echo 'Refusing non-file CLI path.' >&2; exit 1; }
[ ! -L "$hbx_state/bin/hbx" ] || { echo 'Refusing existing CLI symlink.' >&2; exit 1; }
# Firecracker installations already require an administrator-provisioned
# jailer, host policy and dedicated agent account. Transport-only enrollment
# never elevates. Never grant the agent a new sudoers rule.
if [ -n "$hbx_driver" ] && [ -x /usr/local/libexec/sbx-host-helper ]; then
    hbx_worker=/usr/local/libexec/sbx-firecracker-helper
    if [ ! -f "$hbx_worker" ] || [ "$(sha256 "$hbx_worker")" != "$hbx_driver" ] ||
       ! python3 -I -c 'import json, sys
p = json.load(open("/etc/hybridbox/host-helper.json"))
sys.exit(not (p.get("bds_helper_sha256") == sys.argv[1] and p.get("bds_slots")))' "$hbx_driver" 2>/dev/null; then
        curl_download "$hbx_origin/downloads/sbx-firecracker-helper-$hbx_suffix" "$hbx_temporary/worker" --max-filesize 134217728
        [ "$(sha256 "$hbx_temporary/worker")" = "$hbx_driver" ] || { echo 'BDS worker checksum mismatch.' >&2; exit 1; }
        echo 'Administrator access required to install the pinned Firecracker block worker.' >&2
        hbx_setup=$(cat <<'PY'
import hashlib, json, os, pathlib, stat, sys, tempfile

worker = pathlib.Path('/usr/local/libexec/sbx-firecracker-helper')
policy = pathlib.Path('/etc/hybridbox/host-helper.json')
for target in (worker, policy):
    for parent in target.parents:
        st = parent.lstat()
        if st.st_uid or not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022:
            raise SystemExit('Untrusted host configuration directory')
st = policy.lstat()
if st.st_uid or not stat.S_ISREG(st.st_mode) or st.st_mode & 0o022:
    raise SystemExit('A root-owned Firecracker policy is required')
cfg = json.loads(policy.read_bytes())
if cfg['agent_uid'] != int(sys.argv[2]) or cfg['uid'] == cfg['agent_uid']:
    raise SystemExit('Expected separate, matching agent and VMM accounts')
with sys.stdin.buffer as source:
    binary = source.read(134217729)
if len(binary) > 134217728 or hashlib.sha256(binary).hexdigest() != sys.argv[1]:
    raise SystemExit('BDS worker checksum mismatch')
cfg['bds_helper_sha256'] = sys.argv[1]
cfg.setdefault('bds_slots', list(range(16)))
if not cfg['bds_slots']:
    raise SystemExit('Empty BDS slot policy')

def replace(path, data, mode, gid=0):
    fd, tmp = tempfile.mkstemp(dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fchown(fd, 0, gid)
            os.fchmod(fd, mode)
            os.fsync(fd)
        os.replace(tmp, path)
        directory = os.open(path.parent, os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

replace(worker, binary, 0o755)
replace(policy, (json.dumps(cfg, indent=2) + '\n').encode(), st.st_mode & 0o777, st.st_gid)
PY
)
        sudo /usr/bin/python3 -I -c "$hbx_setup" "$hbx_driver" "$(id -u)" < "$hbx_temporary/worker"
    fi
    if [ ! -d /sys/module/nbd ]; then
        sudo modprobe nbd nbds_max=16
    fi
fi
chmod 700 "$hbx_temporary/hbx"
protect_mac_runtime
if [ "$hbx_reuse" = no ]; then
    mv -f "$hbx_temporary/hbx" "$hbx_state/bin/hbx"
fi
printf 'CLI: %s\nAfter connecting: %s node status\n' "$hbx_state/bin/hbx" "$hbx_state/bin/hbx"
set --
if [ -n "$hbx_manifest" ]; then set -- --release-sha256 "$hbx_manifest"; fi
if [ "$hbx_foreground" = 1 ]; then set -- "$@" --foreground; fi
"$hbx_state/bin/hbx" node connect --server "$hbx_server" --token "$hbx_pair" --state "$hbx_state" "$@"
