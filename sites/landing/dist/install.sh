#!/bin/sh
# Run only after the complete installer has arrived on stdin.
set -eu

fail() {
    printf 'hbx: %s\n' "$*" >&2
    exit 1
}

cleanup() {
    if [ -n "$work" ]; then rm -rf "$work"; fi
}

fetch() {
    curl -q -g --tlsv1.2 --proto "$protocols" --proto-redir '=https' \
        --connect-timeout 15 --max-time 60 "$@"
}

download_binary() {
    printf 'Downloading %s...\n' "$3" >&2
    flags=-fsSL
    if [ "${HBX_PROGRESS:-}" = 1 ] || { [ "${HBX_PROGRESS:-}" != 0 ] && [ -t 2 ]; }; then
        flags=-fL
    fi
    curl -q -g --tlsv1.2 --proto "$protocols" --proto-redir '=https' \
        --connect-timeout 15 --speed-limit 1024 --speed-time 60 --retry 3 --retry-delay 2 \
        "$flags" -o "$2" "$1"
}

main() {
    export LC_ALL=C
    tag=${HBX_VERSION:-}
    dir=${HBX_INSTALL_DIR:-}
    base=${HBX_RELEASE_BASE_URL:-https://github.com/SingularityX-Evolution/hybridbox/releases}
    base=${base%/}
    skip=${HBX_SKIP_EXEC_CHECK:-0}
    while [ "$#" -gt 0 ]; do
        case "$1" in
            --help|-h)
                echo 'Usage: install.sh [--version vX.Y.Z] [--dir PATH] [--no-verify-exec]'
                echo 'Defaults to the latest release in $HOME/.local/bin. SHA-256 is always checked.'
                return ;;
            --version) [ -n "${2:-}" ] || fail 'Expected --version vX.Y.Z'; tag=$2; shift ;;
            --dir) [ -n "${2:-}" ] || fail 'Expected --dir PATH'; dir=$2; shift ;;
            --no-verify-exec) skip=1 ;;
            *) fail "Unknown argument $1 (see --help)" ;;
        esac
        shift
    done

    os=$(uname -s)
    arch=$(uname -m)
    case "$os/$arch" in
        Darwin/arm64) asset=hbx-darwin-arm64 ;;
        Linux/x86_64|Linux/amd64) asset=hbx-linux-amd64 ;;
        Linux/aarch64|Linux/arm64) asset=hbx-linux-arm64 ;;
        MINGW*|MSYS*|CYGWIN*|Windows*) fail 'Use install.ps1 in Windows PowerShell.' ;;
        *) fail "Unsupported $os/$arch. Build from source with Go 1.27.2." ;;
    esac

    command -v curl >/dev/null || fail 'Install curl and retry.'
    if command -v sha256sum >/dev/null; then
        digest() { sha256sum < "$1"; }
    elif command -v shasum >/dev/null; then
        digest() { shasum -a 256 < "$1"; }
    else
        fail 'Install sha256sum or shasum to verify the download.'
    fi

    case "$base" in
        *[[:space:]]*|*'?'*|*'#'*|*'@'*|*'\'*) fail 'Invalid release URL' ;;
    esac
    protocols='=https'
    case "$base" in
        https://?*) ;;
        http://*)
            printf '%s\n' "$base" | grep -Eq '^http://(127\.0\.0\.1|localhost|\[::1\]):[0-9]+(/|$)' ||
                fail 'Use HTTPS or a loopback test URL with a port.'
            protocols='=http,https' ;;
        *) fail 'Use HTTPS for the release URL.' ;;
    esac
    if [ -z "$tag" ]; then
        endpoint=$base/latest
        # For a local HTTP fixture, validate its first redirect before following.
        # All redirects followed automatically by curl must use HTTPS.
        if [ "$protocols" != '=https' ]; then
            endpoint=$(fetch -fsSI -o /dev/null -w '%{redirect_url}' "$endpoint") ||
                fail "Cannot resolve latest release. Check $base or use --version."
            case "$endpoint" in
                "$base/tag/"*) ;;
                *) fail "No latest release published. Check $base or use --version." ;;
            esac
        fi
        latest=$(fetch -fsSLI -o /dev/null -w '%{url_effective}' "$endpoint") ||
            fail "Cannot resolve latest release. Check $base for a published release or use --version."
        case "$latest" in
            "$base/tag/"*) tag=${latest#"$base/tag/"} ;;
            *) fail "No latest release published. Check $base or use --version." ;;
        esac
    fi
    case "$tag" in *[!0-9A-Za-z.-]*) fail 'Invalid version tag' ;; esac
    printf '%s\n' "$tag" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$' ||
        fail 'Invalid version tag. Expected vX.Y.Z.'

    dir=${dir:-"$HOME/.local/bin"}
    case "$dir" in /*) ;; *) dir=$PWD/$dir ;; esac
    case "$dir" in *:*|*[[:cntrl:]]*) fail 'Directory cannot be used in PATH.' ;; esac
    mkdir -p "$dir"
    target=$dir/hbx
    [ ! -d "$target" ] || fail "$target is a directory"
    work=''
    trap cleanup EXIT
    trap 'exit 1' INT TERM HUP
    # Use six placeholders for both BSD and GNU mktemp.
    pair=XX
    work=$(mktemp -d "$dir/.hbx.$pair$pair$pair")
    url=$base/download/$tag
    fetch -fsSL -o "$work/SHA256SUMS" "$url/SHA256SUMS" || fail "Check release $tag at $base for SHA256SUMS."
    expected=$(awk -v asset="$asset" '
        length($1) == 64 && $1 ~ /^[0-9A-Fa-f]+$/ && $0 == $1 "  " asset {
            print tolower($1)
            count++
        }
        END { if (count != 1) exit 1 }
    ' "$work/SHA256SUMS") || fail "Expected one SHA256SUMS entry for $asset"
    download_binary "$url/$asset" "$work/hbx" "$asset" || fail "Missing $asset or download failed for $tag."
    echo 'Verifying SHA-256 checksum...' >&2
    actual=$(digest "$work/hbx")
    [ "${actual%% *}" = "$expected" ] || fail "SHA-256 mismatch for $asset"
    chmod 0755 "$work/hbx"
    mv -f "$work/hbx" "$target"
    if [ "$skip" != 1 ]; then "$target" version; fi
    printf 'Installed hbx %s to %s\n' "$tag" "$target"
    case ":${PATH:-}:" in
        *":$dir:"*) ;;
        *) escaped=$(printf '%s' "$dir" | sed 's/["$\\`]/\\&/g')
           printf 'export PATH="%s:$PATH"\n' "$escaped" ;;
    esac
}

main "$@"
