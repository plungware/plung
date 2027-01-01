# Image with plung and plungctl. See docs/container.md for how it is built,
# published and limited. No secret belongs in here: the token and the master
# key are read-only file mounts at run time (docs/v1/decisions.md #10).
#
# The Linux archive of a release holds the same two files: the pipeline takes
# them out of the image that it has tested.

# debian:bookworm-slim. Not the newest Debian on purpose: a program runs with the
# glibc it was linked with and with every newer one.
FROM debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates cmake curl g++ gcc git libc6-dev linux-libc-dev make ninja-build perl \
      pkgconf tar unzip zip \
 && rm -rf /var/lib/apt/lists/*
# OpenSSL writes the time of its build into the library. Any fixed time will do.
ENV SOURCE_DATE_EPOCH=0
WORKDIR /src
# vcpkg at the baseline pinned in vcpkg.json; it builds OpenSSL from source.
# Before the other files, so that a change of them does not repeat this.
COPY vcpkg.json ./
ENV VCPKG_ROOT=/vcpkg VCPKG_DISABLE_METRICS=1
RUN baseline="$(sed -n 's/.*"builtin-baseline": "\([0-9a-f]\{40\}\)".*/\1/p' vcpkg.json)" \
 && test -n "${baseline}" \
 && git init -q "${VCPKG_ROOT}" \
 && git -C "${VCPKG_ROOT}" fetch -q --depth 1 https://github.com/microsoft/vcpkg "${baseline}" \
 && git -C "${VCPKG_ROOT}" checkout -q FETCH_HEAD \
 && "${VCPKG_ROOT}/bootstrap-vcpkg.sh" -disableMetrics \
 && "${VCPKG_ROOT}/vcpkg" install --triplet x64-linux --x-install-root=/build/vcpkg_installed
COPY . .
RUN cmake --preset openssl-linux -G Ninja -B /build -DPLUNG_BUILD_TESTS=OFF \
 && cmake --build /build --target plung plungctl \
 && strip /build/src/core/plung /build/src/ctl/plungctl \
 && install -d -m 0700 /data

# gcr.io/distroless/base-nossl-debian13:nonroot (glibc, no shell, no package
# manager, no OpenSSL, uid 65532)
FROM gcr.io/distroless/base-nossl-debian13@sha256:a6d287ece9070d33e24682f426e24c95f3ee30ca5a5ffc0826d6be87aba0441b
ARG VERSION=dev
ARG REVISION=unknown
LABEL org.opencontainers.image.title="plung" \
      org.opencontainers.image.description="Field-level-encryption middleware daemon and plungctl. Read the Status section of docs/development.md before use: it says what is implemented." \
      org.opencontainers.image.source="https://github.com/plungware/plung" \
      org.opencontainers.image.documentation="https://github.com/plungware/plung/blob/main/docs/container.md" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.revision="${REVISION}"
COPY --from=build /src/LICENSE /src/NOTICE /usr/share/doc/plung/
COPY --from=build /build/vcpkg_installed/x64-linux/share/openssl/copyright /usr/share/doc/openssl/
COPY --from=build /build/src/core/plung /build/src/ctl/plungctl /usr/bin/
# A new named volume mounted here takes over the owner and mode.
COPY --from=build --chown=65532:65532 /data /var/lib/plung
USER 65532:65532
ENTRYPOINT ["/usr/bin/plung"]
