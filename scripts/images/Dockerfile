ARG BASE=debian:bookworm-slim@sha256:d5d3f9c23164ea16f31852f95bd5959aad1c5e854332fe00f7b3a20fcc9f635c
ARG NODE=node:22.22.0-bookworm-slim@sha256:dd9d21971ec4395903fa6143c2b9267d048ae01ca6d3ea96f16cb30df6187d94
ARG UV=ghcr.io/astral-sh/uv:0.9.21@sha256:15f68a476b768083505fe1dbfcc998344d0135f0ca1b8465c4760b323904f05a
FROM ${NODE} AS node
FROM ${UV} AS uv
FROM ${BASE} AS debian
ARG SNAPSHOT
ARG SOURCE_DATE_EPOCH
ENV DEBIAN_FRONTEND=noninteractive
RUN rm -f /etc/apt/sources.list.d/*.sources && \
    printf 'deb [check-valid-until=no] http://snapshot.debian.org/archive/debian/%s/ bookworm main\n' "$SNAPSHOT" > /etc/apt/sources.list && \
    printf 'Package: *\nPin: release n=bookworm\nPin-Priority: 1001\n' > /etc/apt/preferences.d/snapshot && \
    apt-get update && apt-get -y --allow-downgrades --no-install-recommends dist-upgrade

FROM debian AS base
RUN apt-get install -y --no-install-recommends systemd systemd-sysv udev libpam-systemd dbus openssh-server \
    ca-certificates curl git ripgrep jq iproute2 iputils-ping procps sudo e2fsprogs fuse3 rsync && \
    useradd -m -u 1000 -s /bin/bash sbx && install -d -m700 -o sbx -g sbx /home/sbx/.ssh && \
    install -d /etc/hybridbox /workspace /opt/toolchains && \
    echo 'sbx ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/sbx && chmod 440 /etc/sudoers.d/sbx && \
    printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' > /etc/ssh/sshd_config.d/10-hbx.conf
COPY hbx-seed-init cleanup.sh /usr/local/sbin/
COPY hbx-toolchains.sh /etc/profile.d/
COPY hbx-seed-init.service /etc/systemd/system/
RUN systemctl enable systemd-networkd.service ssh.service hbx-seed-init.service && \
    systemctl disable systemd-networkd-wait-online.service

FROM base AS firecracker
COPY sbx-guest-helper /usr/local/bin/
COPY hybridbox-init /sbin/
COPY hybridbox-seed /usr/local/sbin/
RUN echo firecracker > /etc/hybridbox/platform && \
    printf '/dev/vdb /workspace ext4 nodev,nosuid 0 2\n' > /etc/fstab && \
    printf '[Match]\nName=eth0\n[Network]\nAddress=172.30.0.2/30\nGateway=172.30.0.1\n' > /etc/systemd/network/10-hbx.network && \
    /usr/local/sbin/cleanup.sh

FROM base AS macvz
COPY kernel.sh vz-modules /usr/local/sbin/
COPY hbx-lima.service /etc/systemd/system/
RUN apt-get install -y --no-install-recommends tzdata libc-bin coreutils findutils diffutils mawk && \
    echo macvz > /etc/hybridbox/platform && \
    printf '[Match]\nName=eth0\n[Network]\nDHCP=ipv4\n' > /etc/systemd/network/10-hbx.network && \
    systemctl enable hbx-lima.service && /usr/local/sbin/kernel.sh && /usr/local/sbin/cleanup.sh

FROM debian AS toolchain-pack
COPY --from=node /usr/local/ /opt/toolchains/node/
COPY --from=uv /uv /uvx /opt/toolchains/bin/
COPY prepare-tools.sh /usr/local/sbin/
RUN /usr/local/sbin/prepare-tools.sh

# Exercise relocation against the same minimal system that runs the tools.
FROM base AS toolchains
COPY --from=toolchain-pack /opt/toolchains/ /opt/toolchains/
COPY --from=toolchain-pack /packages.lock /packages.lock
COPY smoke-tools.sh /usr/local/sbin/
RUN /usr/local/sbin/smoke-tools.sh
