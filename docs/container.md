# Container image

Every release includes an image for `linux/amd64` with the two programs `plung` and
`plungctl`: `ghcr.io/plungware/plung`. This guide describes how to verify, configure and
run it. The [example](#example-with-an-application) runs it together with an application.

## Obtain and verify the image

```sh
image=ghcr.io/plungware/plung:1.1.0
docker pull "$image"
gh attestation verify "oci://$image" --repo plungware/plung \
  --signer-workflow plungware/plung/.github/workflows/pipeline.yml \
  --source-ref refs/tags/v1.1.0
```

The last command checks that the pipeline of this repository has built the image from
the tag of the release. It uses the [GitHub CLI](https://cli.github.com), which needs a
GitHub account: run `gh auth login` once. If it fails, do not use the image.

| Image tag | Points to |
| --- | --- |
| `1.2.3` | that release |
| `1.2` | the newest `1.2.x` release |
| `1` | the newest `1.x` release |
| `latest` | the newest release |

The last three move: forward with a new release, and back if one is withdrawn. Where you
need to know what runs, use the tag of a version, or better its digest.
[Pin a version](rollback.md#pin-a-version) shows how to get it.

## Image contents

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

plung refuses a secret file that others can read. So on the host the files need mode
`0600` and must belong to uid 65532, the user inside the container. Make them on a
Linux host:

```sh
sudo install -d -m 0755 /etc/plung
for name in token master_key; do
  sudo install -m 0600 -o 65532 -g 65532 /dev/null "/etc/plung/$name"
  head -c 32 /dev/urandom | base64 | tr -d '\n' | sudo tee "/etc/plung/$name" > /dev/null
done
```

**Keep a copy of the master key in a safe place**, as the
[installation guide](installation.md#required-files) explains. Running these
commands again replaces the keys, and the old database can then not be read.

In the shell in which you have set `image`, set the database up once, then start the
daemon:

```sh
docker volume create plung-data
options=(--read-only --cap-drop ALL --security-opt no-new-privileges
  --mount type=bind,src=/etc/plung,dst=/run/plung,readonly
  --mount type=volume,src=plung-data,dst=/var/lib/plung)
docker run --rm "${options[@]}" "$image" --init \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key
docker run -d --name plung "${options[@]}" "$image" \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key \
  --token-file /run/plung/token --port 7000
```

Mount the directory of a database, not the file alone: SQLite keeps two more
files next to it, and plung puts the backups before an upgrade there.

`plungctl` is in the same image and uses the same volumes. This protects a column. The
table has to exist already; see [the guide](installation.md#select-the-protected-columns)
for all commands:

```sh
docker stop plung
docker run --rm "${options[@]}" --entrypoint /usr/bin/plungctl "$image" \
  policy set users.ssn random \
  --database /var/lib/plung/plung.db --master-key-file /run/plung/master_key
docker start plung
```

plung warns at the start if it could not lock the master key in memory. Allow
it with `--ulimit memlock=65536` if the host's limit is lower.

## Example with an application

[compose.yaml](../packaging/container/compose.yaml) runs plung together with an
application, here the demo of the Python SDK:

```sh
git clone --branch v1.1.0 https://github.com/plungware/plung
cd plung/packaging/container
export PLUNG_IMAGE=ghcr.io/plungware/plung:1.1.0
docker compose run --rm protect
docker compose up
```

The demo stores a person, finds it again and prints `ada@example.org Turin`. It then
searches by a column that cannot be searched, and prints `NOT_SEARCHABLE`. plung goes on
running until you press Ctrl+C.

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
runs the two. They name the image `plung:local` and have a placeholder for the
application. In the clone, put in the image of a release, best with its digest, and your
application:

```sh
sed -i 's|image: plung:local|image: ghcr.io/plungware/plung:1.1.0|' \
  packaging/container/kubernetes*.yaml
```

Make the two secrets:

```sh
(umask 077
 for name in token master_key; do
   head -c 32 /dev/urandom | base64 | tr -d '\n' > "$name"
 done)
```

Hand them to Kubernetes and start plung:

```sh
kubectl create secret generic plung-master-key --from-file=master_key
kubectl create secret generic plung-token --from-file=token
kubectl apply -f packaging/container/kubernetes-init.yaml
kubectl wait --for=condition=complete job/plung-init
kubectl apply -f packaging/container/kubernetes.yaml
```

Keep a copy of the master key in a safe place, and delete the two files here.

Kubernetes gives the files of a secret to root, which plung does not accept. So another
container copies them into memory first, with the right owner and mode. Kubernetes keeps
its secrets unencrypted unless the cluster is configured otherwise. Check this
configuration first.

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

### A socket instead of the network

With a [Unix domain socket](transports.md#unix-domain-socket) the two containers share a
volume and no network. plung then needs no network at all, and the application has one of
its own. [compose.socket.yaml](../packaging/container/compose.socket.yaml) changes the
[example](#example-with-an-application) accordingly:

```sh
export COMPOSE_FILE=compose.yaml:compose.socket.yaml COMPOSE_PATH_SEPARATOR=:
docker compose run --rm protect
docker compose up
```

- Both containers run as the user 65532, and only this user can connect.
- The volume is in memory and belongs to this user. plung refuses a directory that others
  can write to, or that belongs to somebody else.
- The application mounts the volume read-only, so it cannot put another socket there.

In Kubernetes, an `emptyDir` with the same mount in both containers does not work as it is:
Kubernetes lets every user write to it. Use the port there.

## Local build and test

In a clone of the repository:

```sh
docker build -t plung:local .
bash .github/scripts/smoke-test-image.sh plung:local
```

The build compiles the pinned OpenSSL with vcpkg first, which takes a few
minutes; Docker reuses that layer until `vcpkg.json` changes. To use this image in the
examples above, set `image=plung:local` or `PLUNG_IMAGE=plung:local`.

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

## Publication rules

The [pipeline](../.github/workflows/pipeline.yml) publishes stable releases only: a tag
`vMAJOR.MINOR.PATCH` with `MAJOR` 1 or higher, on `main`, whose version matches
the source, after all checks have passed for that commit. It also needs finished
release notes, documentation without sentences from before the first release, and the
complete and signed record in the [release clearance](v1/release-clearance.md) of that
commit. Pre-releases, `v0.x` tags and ordinary pushes publish nothing. The same rules
apply to the documentation site and the files on the release page.

A patch release for an older line does not move the tags of a newer one. An image
that was published is never replaced: if the pipeline runs again for its tag, it
keeps the one that is there. If that one has no valid provenance, because the
first run was interrupted, the pipeline stops, and a maintainer has to delete it
before the next run.
