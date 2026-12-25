# Release Signing

Stable release tags and firmware images are signed with OpenPGP. The public key
is published as `RELEASE-KEY.asc` in the repository and attached to each stable
GitHub release.

## Verify a release

Download `RELEASE-KEY.asc`, `SHA256SUMS`, `SHA256SUMS.asc`, and the selected
`.trx` image plus its `.asc` signature from the same GitHub release. Confirm the
public-key fingerprint through a trusted channel, then run:

```sh
gpg --import RELEASE-KEY.asc
gpg --verify SHA256SUMS.asc SHA256SUMS
sha256sum --check SHA256SUMS
gpg --verify <firmware-image>.trx.asc <firmware-image>.trx
```

All checks must succeed before flashing. Stable releases include signed image
files and a signed checksum manifest. CI pre-releases are currently unsigned and
must not be treated as stable release artifacts.

These signatures authenticate published files; the router's release discovery
and firmware installation flows do not currently verify these OpenPGP signatures
automatically.