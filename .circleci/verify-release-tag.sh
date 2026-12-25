#!/usr/bin/env bash

set -euo pipefail

tag=${1:?Usage: verify-release-tag.sh TAG PUBLIC_KEY_FILE}
public_key=${2:?Usage: verify-release-tag.sh TAG PUBLIC_KEY_FILE}
: "${RELEASE_SIGNING_FINGERPRINT:?Set the trusted release-key fingerprint in CircleCI project environment variables.}"

[[ -f "$public_key" ]] || { echo "Missing release public key: $public_key" >&2; exit 1; }
[[ "$(git cat-file -t "refs/tags/$tag" 2>/dev/null || true)" == tag ]] || {
  echo "$tag is not an annotated tag." >&2
  exit 1
}

if ! command -v gpg >/dev/null; then
  if command -v apk >/dev/null; then
    apk add --no-cache gnupg
  elif command -v sudo >/dev/null; then
    sudo apt-get update -qq
    sudo apt-get install -y -qq gnupg
  else
    echo "gpg is required." >&2
    exit 1
  fi
fi

expected_fingerprint=$(printf '%s' "$RELEASE_SIGNING_FINGERPRINT" | tr -d '[:space:]' | tr '[:lower:]' '[:upper:]')
[[ "$expected_fingerprint" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]] || {
  echo "RELEASE_SIGNING_FINGERPRINT must be a full OpenPGP fingerprint." >&2
  exit 1
}

export GNUPGHOME
GNUPGHOME=$(mktemp -d)
chmod 700 "$GNUPGHOME"
trap 'rm -rf "$GNUPGHOME"' EXIT

gpg --batch --import "$public_key"
actual_fingerprint=$(gpg --batch --with-colons --fingerprint --list-keys |
  awk -F: '$1 == "fpr" { print toupper($10); exit }')
[[ "$actual_fingerprint" == "$expected_fingerprint" ]] || {
  echo "RELEASE-KEY.asc fingerprint does not match the pinned release fingerprint." >&2
  exit 1
}

git tag -v "$tag"