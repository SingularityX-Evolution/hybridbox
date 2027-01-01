#!/bin/sh
set -eu
apt-get install -y --no-install-recommends python3 python3-venv python3-dev golang-go rustc cargo \
    build-essential gcc pkg-config libssl-dev
dpkg-query -W > /packages.lock
rm -rf /usr/share/doc /usr/share/man /usr/share/info /usr/share/locale /usr/local
# Keep Debian's relative tool/library layout. Relocate absolute links and
# linker scripts so none of the compiler packages must be installed in /usr.
cp -a /usr /opt/toolchains/
ln -s usr/lib /opt/toolchains/lib
python3 -c '
import os, pathlib
for p in pathlib.Path("/opt/toolchains/usr").rglob("*"):
    if p.is_symlink():
        dest = os.readlink(p)
        if dest.startswith("/etc/alternatives/"):
            dest = os.path.realpath(dest)
        if dest.startswith(("/usr/", "/lib/")):
            p.unlink()
            p.symlink_to("/opt/toolchains" + dest)
'
# GNU ld resolves absolute paths in its linker scripts against this sysroot.
if [ -d /usr/lib64 ]; then ln -s usr/lib64 /opt/toolchains/lib64; fi
for compiler in gcc g++; do
    printf '#!/bin/sh\nexec /opt/toolchains/usr/bin/%s --sysroot=/opt/toolchains "$@"\n' "$compiler" > "/opt/toolchains/bin/$compiler"
    chmod 755 "/opt/toolchains/bin/$compiler"
done
ln -s gcc /opt/toolchains/bin/cc
ln -s g++ /opt/toolchains/bin/c++
