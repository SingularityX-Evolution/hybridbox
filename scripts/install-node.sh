#!/bin/sh
# Release packaging replaces the four __SBX_*__/__PUBLIC_ORIGIN__ markers.
# This bootstrap downloads only the pinned CLI. The CLI verifies the signed
# component release, pairs this exact key, and installs the user Agent service.
set -eu
umask 077
sbx_version='__SBX_VERSION__'
sbx_sha256='__SBX_SHA256__'
sbx_size='__SBX_SIZE__'
sbx_origin='__PUBLIC_ORIGIN__'
sbx_server=''
sbx_pair=''
sbx_state="${HOME:?HOME must name the target user home}/.sbx-node"
sbx_connect=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --connect) sbx_connect=1; shift ;;
        --server) [ "$#" -ge 2 ] || { echo 'Missing --server value' >&2; exit 2; }; sbx_server=$2; shift 2 ;;
        --pair) [ "$#" -ge 2 ] || { echo 'Missing --pair value' >&2; exit 2; }; sbx_pair=$2; shift 2 ;;
        --state) [ "$#" -ge 2 ] || { echo 'Missing --state value' >&2; exit 2; }; sbx_state=$2; shift 2 ;;
        *) echo 'Usage: install.sh --connect --server HTTPS_ORIGIN --pair PAIR_ID [--state DIRECTORY]' >&2; exit 2 ;;
    esac
done
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || { echo 'This installer supports macOS Apple Silicon. Linux onboarding is not released yet.' >&2; exit 1; }
[ "$sbx_connect" = 1 ] && [ -n "$sbx_pair" ] || { echo 'Copy the complete command from Add Node.' >&2; exit 2; }
[ "$sbx_server" = "$sbx_origin" ] || { echo 'Installer and requested server do not match.' >&2; exit 2; }
case "$sbx_pair" in *[!a-z0-9-]*|'') echo 'Invalid pairing identifier.' >&2; exit 2 ;; esac
case "$sbx_version:$sbx_sha256:$sbx_size:$sbx_origin" in *'__'*) echo 'This is an unpublished installer template.' >&2; exit 1 ;; esac
case "$sbx_state" in /*) ;; *) echo '--state must be an absolute directory.' >&2; exit 2 ;; esac
[ ! -L "$sbx_state" ] || { echo 'Refusing a symlink state directory.' >&2; exit 1; }
mkdir -p "$sbx_state"
[ "$(stat -f '%Lp' "$sbx_state")" = 700 ] || { echo 'State directory must have mode 0700; existing permissions were not changed.' >&2; exit 1; }
sbx_free_kib=$(df -Pk "$sbx_state" | awk 'NR == 2 { print $4 }')
case "$sbx_free_kib:$sbx_size" in *[!0-9:]*|:*) echo 'Cannot verify available disk space.' >&2; exit 1 ;; esac
sbx_needed_kib=$((20971520 + (sbx_size + 1023) / 1024))
[ "$sbx_free_kib" -ge "$sbx_needed_kib" ] || { echo 'CLI bootstrap would leave less than 20 GiB free; free reconstructible caches first.' >&2; exit 1; }
sbx_temporary=$(TMPDIR="$sbx_state" mktemp -d -t sbx-bootstrap)
trap 'rm -f "$sbx_temporary/hbx"; rmdir "$sbx_temporary" 2>/dev/null || true' EXIT
trap 'exit 130' INT
trap 'exit 143' HUP TERM
printf 'Downloading hybridbox CLI %s…\n' "$sbx_version"
curl --fail --silent --show-error --proto '=https' --tlsv1.2 --max-time 600 --max-filesize "$sbx_size" "$sbx_origin/downloads/hbx-darwin-arm64" -o "$sbx_temporary/hbx"
sbx_actual_size=$(wc -c < "$sbx_temporary/hbx" | tr -d ' ')
[ "$sbx_actual_size" = "$sbx_size" ] || { echo 'CLI size verification failed.' >&2; exit 1; }
sbx_actual_sha=$(shasum -a 256 "$sbx_temporary/hbx" | awk '{print $1}')
[ "$sbx_actual_sha" = "$sbx_sha256" ] || { echo 'CLI SHA256 verification failed.' >&2; exit 1; }
[ ! -L "$sbx_state/bin" ] || { echo 'Refusing symlink CLI directory.' >&2; exit 1; }
mkdir -p "$sbx_state/bin"
[ "$(stat -f '%Lp' "$sbx_state/bin")" = 700 ] || { echo 'CLI directory must have mode 0700.' >&2; exit 1; }
[ ! -e "$sbx_state/bin/hbx" ] || [ -f "$sbx_state/bin/hbx" ] || { echo 'Refusing non-file CLI path.' >&2; exit 1; }
[ ! -L "$sbx_state/bin/hbx" ] || { echo 'Refusing existing CLI symlink.' >&2; exit 1; }
chmod 700 "$sbx_temporary/hbx"
mv -f "$sbx_temporary/hbx" "$sbx_state/bin/hbx"
printf 'CLI: %s\nAfter connecting: %s node status\n' "$sbx_state/bin/hbx" "$sbx_state/bin/hbx"
"$sbx_state/bin/hbx" node connect --server "$sbx_server" --pair "$sbx_pair" --state "$sbx_state"
