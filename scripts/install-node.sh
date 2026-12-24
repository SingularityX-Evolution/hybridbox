#!/bin/sh
# The packager inserts a pinned CLI and release digest per target.
# This bootstrap downloads only the pinned CLI. The CLI verifies the signed
# component release, pairs this exact key, and installs the user Agent service.
set -eu
umask 077
sbx_version='__SBX_VERSION__'
sbx_origin='__PUBLIC_ORIGIN__'
sbx_server=''
sbx_pair=''
usage() {
    echo 'Usage: install.sh [--connect] --server HTTPS_ORIGIN --token PAIR_ID [--state DIRECTORY] [--foreground]'
    echo 'Targets: macOS arm64, Linux amd64 and Linux arm64. --pair is an alias for --token.'
}
case "${1:-}" in --help|-h) usage; exit 0 ;; esac
sbx_state="${HOME:?HOME must name the target user home}/.sbx-node"
sbx_foreground=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --connect) shift ;;
        --foreground) sbx_foreground=1; shift ;;
        --help|-h) usage; exit 0 ;;
        --server) [ "$#" -ge 2 ] || { echo 'Missing --server value' >&2; exit 2; }; sbx_server=$2; shift 2 ;;
        --pair|--token) [ "$#" -ge 2 ] && [ -z "$sbx_pair" ] || { echo 'Missing or repeated pairing ID' >&2; exit 2; }; sbx_pair=$2; shift 2 ;;
        --state) [ "$#" -ge 2 ] || { echo 'Missing --state value' >&2; exit 2; }; sbx_state=$2; shift 2 ;;
        *) usage >&2; exit 2 ;;
    esac
done
case "$(uname -s)/$(uname -m)" in
    Darwin/arm64) sbx_target=darwin/arm64 ;;
    Linux/x86_64|Linux/amd64) sbx_target=linux/amd64 ;;
    Linux/aarch64|Linux/arm64) sbx_target=linux/arm64 ;;
    *) echo 'Unsupported platform. Requires macOS arm64, Linux amd64 or Linux arm64.' >&2; exit 1 ;;
esac
case "$sbx_target" in
# __SBX_TARGETS__
    *) echo "No published release for $sbx_target." >&2; exit 1 ;;
esac
[ -n "$sbx_pair" ] || { echo 'Copy the complete command from Add Node.' >&2; exit 2; }
[ "$sbx_server" = "$sbx_origin" ] || { echo 'Installer and requested server do not match.' >&2; exit 2; }
case "$sbx_pair" in *[!a-z0-9-]*|'') echo 'Invalid pairing identifier.' >&2; exit 2 ;; esac
case "$sbx_version:$sbx_sha256:$sbx_size:$sbx_origin" in *'__'*) echo 'This is an unpublished installer template.' >&2; exit 1 ;; esac
case "$sbx_state" in /*) ;; *) echo '--state must be an absolute directory.' >&2; exit 2 ;; esac
directory_mode() {
    case "$sbx_target" in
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
[ ! -L "$sbx_state" ] || { echo 'Refusing a symlink state directory.' >&2; exit 1; }
mkdir -p "$sbx_state"
[ "$(directory_mode "$sbx_state")" = 700 ] || { echo 'State directory must have mode 0700; existing permissions were not changed.' >&2; exit 1; }
sbx_free_kib=$(df -Pk "$sbx_state" | awk 'NR == 2 { print $4 }')
case "$sbx_free_kib:$sbx_size" in *[!0-9:]*|:*) echo 'Cannot verify available disk space.' >&2; exit 1 ;; esac
sbx_needed_kib=$((20971520 + (sbx_size + 1023) / 1024))
[ "$sbx_free_kib" -ge "$sbx_needed_kib" ] || { echo 'CLI bootstrap would leave less than 20 GiB free; free reconstructible caches first.' >&2; exit 1; }
sbx_temporary=$(mktemp -d "$sbx_state/.bootstrap.XXXXXXXX")
trap 'rm -f "$sbx_temporary/hbx" "$sbx_temporary/release.json"; rmdir "$sbx_temporary" 2>/dev/null || true' 0
trap 'exit 130' INT
trap 'exit 143' HUP TERM
# Check the exact signed envelope pinned by this installer. The CLI verifies
# the signature and host target before it creates or resumes an enrollment.
if [ -n "$sbx_manifest" ]; then
    sbx_suffix=$(printf '%s' "$sbx_target" | tr / -)
    curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 30 --max-filesize 1048576 \
        "$sbx_origin/downloads/release-$sbx_suffix.json" -o "$sbx_temporary/release.json"
    [ "$(sha256 "$sbx_temporary/release.json")" = "$sbx_manifest" ] || { echo 'Release SHA256 verification failed.' >&2; exit 1; }
fi
printf 'Downloading hybridbox CLI %s…\n' "$sbx_version"
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 600 --max-filesize "$sbx_size" "$sbx_origin$sbx_cli" -o "$sbx_temporary/hbx"
sbx_actual_size=$(wc -c < "$sbx_temporary/hbx" | tr -d ' ')
[ "$sbx_actual_size" = "$sbx_size" ] || { echo 'CLI size verification failed.' >&2; exit 1; }
sbx_actual_sha=$(sha256 "$sbx_temporary/hbx")
[ "$sbx_actual_sha" = "$sbx_sha256" ] || { echo 'CLI SHA256 verification failed.' >&2; exit 1; }
[ ! -L "$sbx_state/bin" ] || { echo 'Refusing symlink CLI directory.' >&2; exit 1; }
mkdir -p "$sbx_state/bin"
[ "$(directory_mode "$sbx_state/bin")" = 700 ] || { echo 'CLI directory must have mode 0700.' >&2; exit 1; }
[ ! -e "$sbx_state/bin/hbx" ] || [ -f "$sbx_state/bin/hbx" ] || { echo 'Refusing non-file CLI path.' >&2; exit 1; }
[ ! -L "$sbx_state/bin/hbx" ] || { echo 'Refusing existing CLI symlink.' >&2; exit 1; }
chmod 700 "$sbx_temporary/hbx"
mv -f "$sbx_temporary/hbx" "$sbx_state/bin/hbx"
printf 'CLI: %s\nAfter connecting: %s node status\n' "$sbx_state/bin/hbx" "$sbx_state/bin/hbx"
set --
if [ -n "$sbx_manifest" ]; then set -- --release-sha256 "$sbx_manifest"; fi
if [ "$sbx_foreground" = 1 ]; then set -- "$@" --foreground; fi
"$sbx_state/bin/hbx" node connect --server "$sbx_server" --token "$sbx_pair" --state "$sbx_state" "$@"
