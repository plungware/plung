#!/usr/bin/env bash
# Point tags of an image at a digest that is in the registry already:
#
#   move-image-tags.sh ghcr.io/OWNER/NAME sha256:DIGEST [TAG...]
#
# Nothing is built or uploaded, so the tags get exactly the image of the digest.
set -euo pipefail

image="${1:?IMAGE is missing}"
digest="${2:?DIGEST is missing}"
shift 2
[[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
  echo "not a digest: ${digest}" >&2
  exit 1
}
for name in "$@"; do
  # Without --prefer-index=false the tag may get a new index around the image,
  # with a digest that has no provenance.
  docker buildx imagetools create --prefer-index=false --tag "${image}:${name}" "${image}@${digest}"
  found="$(bash "$(dirname "$0")/image-digest.sh" "${image}:${name}")"
  if [[ "${found}" != "${digest}" ]]; then
    echo "${image}:${name} points at ${found:-nothing}, not at ${digest}" >&2
    exit 1
  fi
  echo "${image}:${name} is ${digest}"
done
