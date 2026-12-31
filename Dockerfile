# Image with plung and plungctl. See docs/container.md for how it is built,
# published and limited. No secret belongs in here: the token and the master
# key are read-only file mounts at run time (docs/v1/decisions.md #10).

# debian:trixie-slim
FROM debian@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979 AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake gcc libc6-dev ninja-build \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cmake -G Ninja -S . -B /build \
      -DCMAKE_BUILD_TYPE=Release \
      -DCMAKE_POSITION_INDEPENDENT_CODE=ON \
      -DCMAKE_EXE_LINKER_FLAGS=-static-pie \
      -DPLUNG_BUILD_TESTS=OFF \
 && cmake --build /build --target plung plungctl \
 && strip /build/src/core/plung /build/src/ctl/plungctl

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
COPY --from=build /build/src/core/plung /build/src/ctl/plungctl /usr/bin/
USER 65532:65532
ENTRYPOINT ["/usr/bin/plung"]
