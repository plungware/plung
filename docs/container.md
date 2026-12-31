# Container image

The [Dockerfile](../Dockerfile) builds a `linux/amd64` image with the two
programs `plung` and `plungctl`. What those programs can do so far is stated in
the [Status](development.md#status) section of the development guide. Read it first: an
image that builds and starts is not a statement that the daemon is ready for
use.

## Build and check it locally

```sh
docker build -t plung:local .
bash .github/scripts/smoke-test-image.sh plung:local
```

The smoke test runs the image without network, capabilities or a writable file
system. It checks the reported versions, the user, and that the image contains
no shell and nothing that looks like a secret. It also checks that the daemon
refuses to start without a token file, and that with one it listens and stops
cleanly on `docker stop`. CI runs the same
script on every push and pull request.

## What is inside

- `/usr/bin/plung` (the entry point) and `/usr/bin/plungctl`: Release builds,
  statically linked, position independent.
- `/usr/share/doc/plung/`: `LICENSE` and `NOTICE`.
- The base is distroless `static`, pinned by digest: CA certificates and time
  zone data, but no shell and no package manager.
- The process runs as uid and gid 65532, never as root.

The build uses an allow-list ([.dockerignore](../.dockerignore)), so files that
are not needed for the build never reach the Docker daemon.

## Secrets

The bearer token and the master key are files
([decisions.md #10](v1/decisions.md#10-master-key-source)). They are never part
of the image, a build argument or an environment variable. The daemon does not
read a master key yet, so only the token has to be mounted, read-only:

```sh
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
  --mount type=bind,src=/etc/plung/token,dst=/run/plung/token,readonly \
  plung:local --token-file /run/plung/token --port 7000
```

plung refuses a secret file that others can read, so on the host the file needs
mode `0600` and must belong to uid 65532, the user inside the container. The
[development guide](development.md#running-the-daemon) describes its content.

## Networking

plung listens on loopback only, and there is no option to change that
([decisions.md #4](v1/decisions.md#4-transport)). Inside a container, loopback
is the container's own. This has two consequences:

- Publishing a port (`docker run -p`) does not work. The forwarded connection
  arrives on the container's external interface, where nothing listens.
- The application has to share the network namespace of the plung container:
  `docker run --network container:<plung container> <application image>`, or
  two containers in one Kubernetes pod.

Every process in that shared namespace can reach the listener, and the token is
what separates them. Do not put unrelated containers into it.

## When images are published

The [pipeline](../.github/workflows/pipeline.yml) publishes to
`ghcr.io/plungware/plung` for stable releases only: a tag
`vMAJOR.MINOR.PATCH` with `MAJOR` 1 or higher, on `main`, whose version matches
the source, after all checks have passed for that commit. Pre-releases, `v0.x`
tags and ordinary pushes publish nothing. The same rule applies to the
documentation site.

| Image tag | Points to |
| --- | --- |
| `1.2.3` | that release |
| `1.2` | the newest `1.2.x` release |
| `1` | the newest `1.x` release |
| `latest` | the newest release |

A patch release for an older line does not move the tags of a newer one. Each
published image has a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/plungware/plung:<version> --repo plungware/plung
```
