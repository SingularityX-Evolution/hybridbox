# Activate only the verified, read-only guest mount.
if findmnt -rn -M /opt/toolchains -t ext4 -O ro,nodev,nosuid >/dev/null 2>&1; then
    case "$(uname -m)" in
        aarch64) hbx_triplet=aarch64-linux-gnu ;;
        x86_64) hbx_triplet=x86_64-linux-gnu ;;
    esac
    hbx_usr=/opt/toolchains/usr
    export PATH="/opt/toolchains/bin:/opt/toolchains/node/bin:$hbx_usr/bin:$PATH"
    export GOROOT="$hbx_usr/lib/go"
    export LD_LIBRARY_PATH="$hbx_usr/lib/$hbx_triplet${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
    export LIBRARY_PATH="$hbx_usr/lib/$hbx_triplet"
    export CPATH="$hbx_usr/include/$hbx_triplet:$hbx_usr/include"
    export PKG_CONFIG_LIBDIR="$hbx_usr/lib/$hbx_triplet/pkgconfig:$hbx_usr/share/pkgconfig"
    export PKG_CONFIG_SYSROOT_DIR=/opt/toolchains
    unset hbx_triplet hbx_usr
fi
