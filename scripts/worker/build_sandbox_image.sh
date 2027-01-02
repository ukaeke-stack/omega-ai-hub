#!/usr/bin/env bash
set -euo pipefail

: "${PYTHON_BASE_IMAGE:?Set PYTHON_BASE_IMAGE to python:3.12-slim@sha256:<64-hex-digest>}"
if [[ ! "${PYTHON_BASE_IMAGE}" =~ ^python:3\.12-slim@sha256:[0-9a-f]{64}$ ]]; then
  echo "PYTHON_BASE_IMAGE must be an immutable python:3.12-slim@sha256 reference" >&2
  exit 2
fi

docker pull "${PYTHON_BASE_IMAGE}"
docker build --pull=false \
  --build-arg "PYTHON_BASE_IMAGE=${PYTHON_BASE_IMAGE}" \
  --file Dockerfile.sandbox \
  --tag omega-agent-reach-sandbox:local \
  .

image_id="$(docker image inspect --format '{{.Id}}' omega-agent-reach-sandbox:local)"
if [[ ! "${image_id}" =~ ^sha256:[0-9a-f]{64}$ ]]; then
  echo "Docker returned an invalid immutable image ID" >&2
  exit 1
fi

printf 'PYTHON_BASE_IMAGE=%s\nOMEGA_SANDBOX_IMAGE=%s\n' "${PYTHON_BASE_IMAGE}" "${image_id}"
