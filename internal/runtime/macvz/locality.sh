# Invoked with /bin/sh -eu. All expected values come from the host record.
PATH=/usr/bin:/bin
export PATH
cd /
owner=0
mode=$1
zone=$(printf '%s' "$2" | base64 -d)
shift 2
test -f ".$zone"

absent() {
    test ! -e "$1" && test ! -L "$1"
}

# Ubuntu tmpfiles must not replace the regular locale file on reboot.
# Preserve unrelated rules and the boot-only modifier.
locale_rules() {
    awk -v action="$1" '
        NF == 7 && ($1 == "L+" || $1 == "L+!" || $1 == "L!+") &&
        $2 == "/etc/default/locale" && $7 == "../locale.conf" {
            if (action == "check") exit 1
            sub(/[+]/, "")
        }
        action == "prepare" { print }
    ' "$2"
}

override=./etc/tmpfiles.d/debian.conf
rules=$override
if absent "$rules"; then rules=./usr/lib/tmpfiles.d/debian.conf; fi
install=no
if test "$mode" = initialize && absent ./etc/hybridbox/locality.json; then
    absent ./etc/hybridbox/sandbox-id || exit 1
    install=yes
    tmp=
    trap 'if test -n "$tmp"; then rm -f "$tmp"; fi' EXIT
    if ! absent "$rules"; then
        test -f "$rules" && test ! -L "$rules" || exit 1
        if ! locale_rules check "$rules"; then
            mkdir -p ./etc/tmpfiles.d
            tmp=$(mktemp ./etc/tmpfiles.d/.locale.XXXXXX)
            locale_rules prepare "$rules" > "$tmp"
            chmod 0644 "$tmp"
            mv -f "$tmp" "$override"
            tmp=
            rules=$override
        fi
    fi
    rm -f ./etc/locale.conf ./etc/localtime
    ln -s default/locale ./etc/locale.conf
    ln -s "$zone" ./etc/localtime
fi
test "$(readlink ./etc/localtime)" = "$zone"
test "$(readlink ./etc/locale.conf)" = default/locale
if ! absent "$rules"; then
    test ! -L "$rules"
    test -f "$rules"
    locale_rules check "$rules"
fi

hostname=no
while test "$#" -gt 0; do
    path=$1
    data=$2
    shift 2
    if test "$install" = yes; then
        dir=${path%/*}
        mkdir -p "$dir"
        tmp=$(mktemp "$dir/.locality.XXXXXX")
        printf '%s' "$data" | base64 -d > "$tmp"
        chmod 0644 "$tmp"
        test ! -d "$path"
        mv -f "$tmp" "$path"
        tmp=
    fi
    test "$(find "$path" -prune -type f -user "$owner" ! -perm -020 ! -perm -002 -print)" = "$path"
    printf '%s' "$data" | base64 -d | cmp -s - "$path"
    if test "$path" = ./etc/hostname; then hostname=yes; fi
done

if test "$hostname" = yes; then
    if test "$mode" != inspect; then cat ./etc/hostname > ./proc/sys/kernel/hostname; fi
    test "$(cat ./etc/hostname)" = "$(cat ./proc/sys/kernel/hostname)"
fi
conf=./proc/sys/net/ipv6/conf
if test "$mode" != inspect; then
    # Disable new interfaces before existing ones, including loopback.
    printf '1\n' > "$conf/default/disable_ipv6"
    printf '1\n' > "$conf/all/disable_ipv6"
fi
for interface in "$conf/default" "$conf/all" "$conf"/*; do
    test "$(cat "$interface/disable_ipv6")" = 1
done
