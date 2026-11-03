# Toolchain image for the Linux build. BASE_IMAGE is a digest-pinned
# image passed in by the caller: build_auditable.sh reads it from the
# BASE_IMAGE file beside it. The binary links against that image's glibc,
# which is the oldest glibc it will run on.
#
# build_auditable.sh uses none of git, python3, file and ccache. They are in
# the image the release was linked in, so they stay here: without them
# this would be a different image from that one.
ARG BASE_IMAGE
FROM ${BASE_IMAGE}

ENV DEBIAN_FRONTEND=noninteractive

# Toolchain pin, set 2026-10-16. The base digest above fixes the runtime
# libraries, but an unversioned apt-get resolves to whatever the mirrors
# serve on the day, so the compiler a later build_auditable.sh run gets
# would drift from the one the release was linked with and DIGEST MATCH
# would stop being reachable. APT_SNAPSHOT freezes the archive at one
# instant (snapshot.ubuntu.com keeps every pocket from 2023-03-01 on).
ARG APT_SNAPSHOT=20261001T000000Z

# ca-certificates comes from the live archive before the rewrite: the
# snapshot host is HTTPS-only and the base image carries no trust store to
# reach it. An arm64 base keeps its ports.ubuntu.com sources and so stays
# unpinned -- the released binary is amd64.
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && \
    sed -Ei "s,https?://([a-z0-9.-]+\.)?(archive|security)\.ubuntu\.com/ubuntu/?,https://snapshot.ubuntu.com/ubuntu/${APT_SNAPSHOT}/,g" \
        /etc/apt/sources.list && \
    apt-get update && apt-get install -y --no-install-recommends \
    build-essential cmake git curl \
    libssl-dev pkg-config python3 file ccache && \
    rm -rf /var/lib/apt/lists/*

# A bind-mounted source tree keeps its host uid; without this git refuses it
# as dubiously owned.
RUN git config --system --add safe.directory '*'

# Where ccache keeps its cache when ccache is used; build_auditable.sh
# does not use it.
ENV CCACHE_DIR=/ccache
