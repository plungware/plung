#!/usr/bin/env bash
# Exit 0 if SUBJECT, a file or oci://IMAGE@DIGEST, was published by the release
# pipeline for TAG at COMMIT. The pipeline signs only behind the release gate,
# so this also proves that the gate was passed.
#
#   verify-provenance.sh SUBJECT TAG COMMIT
set -euo pipefail

subject="${1:?SUBJECT is missing}"
tag="${2:?TAG is missing}"
commit="${3:?COMMIT is missing}"

bash "$(dirname "$0")/release-gate.sh" is-stable "${tag}" || {
  echo "not a stable release tag" >&2
  exit 1
}
[[ "${commit}" =~ ^[0-9a-f]{40}$ ]] || {
  echo "not a commit" >&2
  exit 1
}
# A tag of an image can move, a digest cannot.
if [[ "${subject}" == oci://* && ! "${subject}" =~ @sha256:[0-9a-f]{64}$ ]]; then
  echo "the image needs a digest" >&2
  exit 1
fi

exec gh attestation verify "${subject}" \
  --repo plungware/plung \
  --signer-workflow plungware/plung/.github/workflows/pipeline.yml \
  --source-ref "refs/tags/${tag}" \
  --source-digest "${commit}" \
  --deny-self-hosted-runners
