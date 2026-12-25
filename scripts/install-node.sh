#!/bin/sh
# The packager inserts a pinned CLI and release digest per target.
# This bootstrap downloads only the pinned CLI. The CLI verifies the signed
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
hbx_free_kib=$(df -Pk "$hbx_state" | awk 'NR == 2 { print $4 }')
case "$hbx_free_kib:$hbx_size" in *[!0-9:]*|:*) echo 'Cannot verify available disk space.' >&2; exit 1 ;; esac
hbx_needed_kib=$((20971520 + (hbx_size + 1023) / 1024))
[ "$hbx_free_kib" -ge "$hbx_needed_kib" ] || { echo 'CLI bootstrap would leave less than 20 GiB free; free reconstructible caches first.' >&2; exit 1; }
hbx_temporary=$(mktemp -d "$hbx_state/.bootstrap.XXXXXXXX")
trap 'rm -f "$hbx_temporary/hbx" "$hbx_temporary/release.json"; rmdir "$hbx_temporary" 2>/dev/null || true' 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM
# Check the exact signed envelope pinned by this installer. The CLI verifies
# the signature and host target before it creates or resumes an enrollment.
if [ -n "$hbx_manifest" ]; then
    hbx_suffix=$(printf '%s' "$hbx_target" | tr / -)
    curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 30 --retry 3 --retry-delay 2 --max-filesize 1048576 \
        "$hbx_origin/downloads/release-$hbx_suffix.json" -o "$hbx_temporary/release.json"
    [ "$(sha256 "$hbx_temporary/release.json")" = "$hbx_manifest" ] || { echo 'Release SHA256 verification failed.' >&2; exit 1; }
fi
printf 'Downloading hybridbox CLI %s…\n' "$hbx_version"
# Resume only within this private bootstrap directory. A server may not
# support ranges, so retry from zero after a rejected resume or bad digest.
hbx_attempt=0
hbx_clean_retry=0
while :; do
    hbx_attempt=$((hbx_attempt + 1))
    hbx_error=0
    curl --fail --silent --show-error --proto '=https' --tlsv1.2 --connect-timeout 15 \
        --speed-limit 1 --speed-time 60 --max-filesize "$hbx_size" -C - \
        "$hbx_origin$hbx_cli" -o "$hbx_temporary/hbx" || hbx_error=$?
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
chmod 700 "$hbx_temporary/hbx"
mv -f "$hbx_temporary/hbx" "$hbx_state/bin/hbx"
printf 'CLI: %s\nAfter connecting: %s node status\n' "$hbx_state/bin/hbx" "$hbx_state/bin/hbx"
set --
if [ -n "$hbx_manifest" ]; then set -- --release-sha256 "$hbx_manifest"; fi
if [ "$hbx_foreground" = 1 ]; then set -- "$@" --foreground; fi
"$hbx_state/bin/hbx" node connect --server "$hbx_server" --token "$hbx_pair" --state "$hbx_state" "$@"
