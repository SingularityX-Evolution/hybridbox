#!/bin/sh
set -eu
# In the build container the layer is still a directory. Exercise the exact
# activation body without requiring privileged mounts or downloading packages.
sed '1,/^if findmnt /d; $d' /etc/profile.d/hbx-toolchains.sh > /tmp/activate
. /tmp/activate
cd /tmp
python3 -c 'import ssl, sys; assert sys.executable.startswith("/opt/toolchains/")'
uv --version
node -e 'if (process.versions.node.split(".")[0] !== "22") process.exit(1)'
npm --version
go version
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
