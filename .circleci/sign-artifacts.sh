#!/usr/bin/env bash

set -euo pipefail

release_dir=${1:?Usage: sign-artifacts.sh RELEASE_DIRECTORY}
[[ -d "$release_dir" ]] || { echo "Release directory does not exist: $release_dir" >&2; exit 1; }

: "${GPG_SIGNING_KEY:?Missing GPG_SIGNING_KEY in release-signing context.}"
: "${GPG_PASSPHRASE:?Missing GPG_PASSPHRASE in release-signing context.}"
: "${GPG_KEY_ID:?Missing GPG_KEY_ID in release-signing context.}"
: "${RELEASE_SIGNING_FINGERPRINT:?Missing pinned release-key fingerprint.}"

release_key="$release_dir/RELEASE-KEY.asc"
[[ -f "$release_key" ]] || { echo "Missing release public key: $release_key" >&2; exit 1; }
if ! command -v gpg >/dev/null; then
  if command -v apk >/dev/null; then
    apk add --no-cache gnupg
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
verify_gnupghome=$(mktemp -d)
chmod 700 "$verify_gnupghome"
trap 'rm -rf "$GNUPGHOME" "$verify_gnupghome"' EXIT

gpg --batch --import "$release_key"
actual_fingerprint=$(gpg --batch --with-colons --fingerprint --list-keys |
  awk -F: '$1 == "fpr" { print toupper($10); exit }')
[[ "$actual_fingerprint" == "$expected_fingerprint" ]] || {
  echo "Release public-key fingerprint mismatch." >&2
  exit 1
}
gpg --homedir "$verify_gnupghome" --batch --import "$release_key"
printf '%s' "$GPG_SIGNING_KEY" | base64 -d | gpg --batch --import
gpg --batch --list-secret-keys "$GPG_KEY_ID" >/dev/null

cd "$release_dir"
shopt -s nullglob
firmware_images=( *.trx )
((${#firmware_images[@]} > 0)) || { echo "No firmware .trx files found to sign." >&2; exit 1; }

sha256sum "${firmware_images[@]}" > SHA256SUMS
for file in SHA256SUMS "${firmware_images[@]}"; do
  printf '%s' "$GPG_PASSPHRASE" | gpg --batch --yes --pinentry-mode loopback \
    --passphrase-fd 0 --local-user "$GPG_KEY_ID" \
    --armor --detach-sign --output "$file.asc" "$file"
done

sha256sum -c SHA256SUMS
gpg --homedir "$verify_gnupghome" --batch --verify SHA256SUMS.asc SHA256SUMS
for file in "${firmware_images[@]}"; do
  gpg --homedir "$verify_gnupghome" --batch --verify "$file.asc" "$file"
done