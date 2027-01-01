#!/bin/sh
set -eu
if [ "${HBX_CHECK_MOUNT:-}" = 1 ]; then
    findmnt -rn -M /opt/toolchains -t ext4 -O ro,nodev,nosuid
    . /etc/profile.d/hbx-toolchains.sh
else
    # Docker build has a directory instead of a mounted guest disk.
    sed '1,/^if findmnt /d; $d' /etc/profile.d/hbx-toolchains.sh > /tmp/activate
    . /tmp/activate
fi
cd /tmp
python3 -c 'import ssl, sys; assert sys.executable.startswith("/opt/toolchains/")'
uv --version
node -e 'if (process.versions.node.split(".")[0] !== "22") process.exit(1)'
npm --version
go version
gcc --version
rustc --version
cargo --version
printf 'fn main() {}\n' > main.rs
rustc main.rs
./main
printf '#include <openssl/ssl.h>\nint main(void) { return !OPENSSL_init_ssl(0,0); }\n' > test.c
cc test.c $(pkg-config --cflags --libs openssl) -o check
./check
printf '#include <iostream>\nint main() { return std::cin.bad(); }\n' > test.cc
g++ test.cc -o check
./check
