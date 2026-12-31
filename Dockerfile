# Image with plung and plungctl. See docs/container.md for how it is built,
# published and limited. No secret belongs in here: the token and the master
# key are read-only file mounts at run time (docs/v1/decisions.md #10).

# debian:trixie-slim
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates cmake curl g++ gcc git libc6-dev linux-libc-dev make ninja-build perl \
      pkgconf tar unzip zip \
 && rm -rf /var/lib/apt/lists/*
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
RUN cmake --preset openssl-linux -G Ninja -B /build \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_EXE_LINKER_FLAGS=-static-pie \
      -DPLUNG_BUILD_TESTS=OFF \
 && cmake --build /build --target plung plungctl \
 && strip /build/src/core/plung /build/src/ctl/plungctl \
 && install -d -m 0700 /data

# gcr.io/distroless/static-debian13:nonroot (no shell, no package manager, uid 65532)
FROM gcr.io/distroless/static-debian13@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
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
