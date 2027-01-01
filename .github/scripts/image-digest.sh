#!/usr/bin/env bash
# Print the digest of a published image, or nothing if there is no such image:
#
#   image-digest.sh ghcr.io/OWNER/NAME:TAG
#
# Any other failure is an error, so that a registry that does not answer is not
# mistaken for an image that does not exist. test-publishing.sh covers it.
set -euo pipefail

reference="${1:?usage: image-digest.sh IMAGE:TAG}"

errors="$(mktemp)"
trap 'rm -f "${errors}"' EXIT

if digest="$(docker buildx imagetools inspect --format '{{.Manifest.Digest}}' "${reference}" 2>"${errors}")"; then
  [[ "${digest}" =~ ^sha256:[0-9a-f]{64}$ ]] || {
    echo "${reference}: no digest in the answer of the registry" >&2
    exit 1
  }
  echo "${digest}"
# A registry may also refuse to speak about an image that does not exist. Whoever
# may not read it cannot overwrite it either.
elif ! grep -qiE 'not found|manifest unknown|name unknown|denied|403 Forbidden' "${errors}"; then
  cat "${errors}" >&2
  exit 1
fi
