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

The build compiles the pinned OpenSSL with vcpkg first, which takes a few
minutes; Docker reuses that layer until `vcpkg.json` changes.

The smoke test runs the image without network, capabilities or a writable root
file system. It checks the reported versions, the user, and that the image
contains no shell and nothing that looks like a secret. It also checks that the
daemon refuses to start without a token file, a master key file or a database
that was set up, and that with all three it listens and stops cleanly on
`docker stop`. Then `plungctl` has to find nothing wrong with the database.

CI runs the same script on every push and pull request. It also plants files with
the names of secrets in the source tree and checks that none reaches the build
(`.github/scripts/check-build-context.sh`), and it runs the
[example](#example-with-an-application).

## What is inside

- `/usr/bin/plung` (the entry point) and `/usr/bin/plungctl`: Release builds,
  position independent. OpenSSL and SQLite are linked into them; the only library
  that they load is the glibc of the image. The Linux archive of a release has the
  same two files.
- `/usr/share/doc/plung/`: `LICENSE` and `NOTICE`, and next to it the license
  of OpenSSL.
- `/var/lib/plung/`: an empty directory for the database. A new named volume
  mounted there belongs to the user of the image.
- The base is distroless `base-nossl`, pinned by digest: glibc, CA certificates
  and time zone data, but no shell, no package manager and no OpenSSL.
- The process runs as uid and gid 65532, never as root.

The build uses an allow-list ([.dockerignore](../.dockerignore)), so files that
are not needed for the build never reach the Docker daemon.

## Secrets and database

The bearer token and the master key are files
([decisions.md #10](v1/decisions.md#10-master-key-source)). They are never part
of the image, a build argument or an environment variable; mount them
read-only. The database needs a volume of its own that can be written.

Set the database up once, then start the daemon:

```sh
docker volume create plung-data
options=(--read-only --cap-drop ALL --security-opt no-new-privileges
  --mount type=bind,src=/etc/plung,dst=/run/plung,readonly
  --mount type=volume,src=plung-data,dst=/var/lib/plung)
docker run --rm "${options[@]}" plung:local --init \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key
docker run -d "${options[@]}" plung:local \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key \
  --token-file /run/plung/token --port 7000
```

plung refuses a secret file that others can read, so on the host the file needs
mode `0600` and must belong to uid 65532, the user inside the container. The
[installation guide](installation.md#what-the-daemon-needs) describes its content.
Mount the directory of a database, not the file alone: SQLite keeps two more
files next to it, and plung puts the backups before an upgrade there.

`plungctl` uses the same volumes. This protects a column while the daemon is
stopped; see [the guide](installation.md#choose-the-columns-to-protect) for all
commands:

```sh
docker run --rm "${options[@]}" --entrypoint /usr/bin/plungctl plung:local \
  policy set users.ssn random \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key
```

plung warns at the start if it could not lock the master key in memory. Allow
it with `--ulimit memlock=65536` if the host's limit is lower.

## Example with an application

[compose.yaml](../packaging/container/compose.yaml) runs plung together with an
application, here the demo of the Python SDK:

```sh
cd packaging/container
export PLUNG_IMAGE=plung:local
docker compose run --rm protect
docker compose up
```

`protect` is the setup, and runs once: it creates the two secrets in volumes of
their own, sets up the database, creates a table and protects one of its columns. It
fails if there is a database already. `docker compose --profile setup down --volumes`
removes everything again, **with the keys**.

- The master key and the token are files that are mounted read-only. They are in no
  image, environment variable or configuration, so `docker inspect` does not show
  them.
- Only plung gets the master key. The application gets the token and nothing else.
- The application waits until plung is healthy, which `plungctl doctor` decides.

### Kubernetes

The containers of a pod share the loopback interface, so plung and the application
go into one pod. [kubernetes-init.yaml](../packaging/container/kubernetes-init.yaml)
sets the database up, and [kubernetes.yaml](../packaging/container/kubernetes.yaml)
runs the two. Put your image and your application into them, then:

```sh
kubectl create secret generic plung-master-key --from-file=master_key
kubectl create secret generic plung-token --from-file=token
kubectl apply -f packaging/container/kubernetes-init.yaml
kubectl wait --for=condition=complete job/plung-init
kubectl apply -f packaging/container/kubernetes.yaml
```

The two files are made as in the
[installation guide](installation.md#set-up-and-start-on-linux). Kubernetes gives the
files of a secret to root, which plung does not accept. So another container copies
them into memory first, with the right owner and mode. Kubernetes keeps its secrets
unencrypted unless the cluster is configured otherwise; look at that first.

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
the source, after all checks have passed for that commit. It is refused while
the documentation has sentences left that were only true before the first
release, without finished release notes, and without the complete and signed
record in the [release clearance](v1/release-clearance.md) of that commit.
Pre-releases, `v0.x` tags and ordinary pushes publish nothing. The same rules apply
to the documentation site and the files on the release page.

| Image tag | Points to |
| --- | --- |
| `1.2.3` | that release |
| `1.2` | the newest `1.2.x` release |
| `1` | the newest `1.x` release |
| `latest` | the newest release |

A patch release for an older line does not move the tags of a newer one. An image
that was published is never replaced: if the pipeline runs again for its tag, it
keeps the one that is there. If that one has no valid provenance, because the
first run was interrupted, the pipeline stops, and a maintainer has to delete it
before the next run.

A release that turns out to be bad is [withdrawn](rollback.md), and the shared tags
move back. Use the tag of a version, or better its digest, where you need to know what
runs.

Each published image has a build provenance attestation:

```sh
gh attestation verify oci://ghcr.io/plungware/plung:<version> --repo plungware/plung \
  --signer-workflow plungware/plung/.github/workflows/pipeline.yml \
  --source-ref refs/tags/v<version>
```
