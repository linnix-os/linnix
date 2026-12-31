# Verifying Linnix Releases

Tagged assets built by the release workflow after v0.2.0 and container images
published by the current workflows carry a Sigstore-backed build provenance
attestation from GitHub Actions (`actions/attest-build-provenance`). The
attestation binds the artifact digest to this repository's workflow and
source commit.

## Release assets (tarballs, .deb, .rpm, SBOMs)

Releases built by the current workflow contain:

| File | What it is |
|---|---|
| `linnix-<arch>-unknown-linux-gnu.tar.gz` | `cognitod`, `linnix-cli`, eBPF object |
| `cognitod_<ver>_<arch>.deb`, `cognitod-<ver>.<arch>.rpm` | OS packages |
| `cognitod-<arch>.cdx.json`, `linnix-cli-<arch>.cdx.json`, `linnix-ai-ebpf-<arch>.cdx.json` | CycloneDX SBOMs of the Rust dependency tree, one per shipped binary |
| `SHA256SUMS` | Checksums for all of the above |

Verify with the GitHub CLI (no key management needed):

```bash
gh attestation verify cognitod_0.3.0_amd64.deb --repo linnix-os/linnix
gh attestation verify SHA256SUMS --repo linnix-os/linnix
sha256sum -c SHA256SUMS --ignore-missing
```

Attestations can also be checked offline: download the bundle with
`gh attestation download`, then verify it with `gh attestation verify --bundle`.
See the
[GitHub artifact attestation docs](https://docs.github.com/en/actions/security-for-github-actions/using-artifact-attestations).

### v0.2.0 backfill

The v0.2.0 amd64 backfill is built locally from the v0.2.0 tag with a packaging
patch. Its tarball and packages have SHA-256 checksums and no Sigstore build
provenance attestation. Download the assets and `SHA256SUMS` from the
[v0.2.0 release page](https://github.com/linnix-os/linnix/releases/tag/v0.2.0)
into the same directory and run `sha256sum --check SHA256SUMS`. These checksums
check file integrity against the release manifest.

## Container images

`ghcr.io/linnix-os/cognitod` and `ghcr.io/linnix-os/llama-cpp` are attested
by digest. BuildKit also attaches its own SLSA provenance (`mode=max`) and an
SPDX SBOM to the image index.

```bash
gh attestation verify oci://ghcr.io/linnix-os/cognitod:<tag> --repo linnix-os/linnix

# BuildKit SBOM / provenance
docker buildx imagetools inspect ghcr.io/linnix-os/cognitod:<tag> --format '{{ json .SBOM }}'
docker buildx imagetools inspect ghcr.io/linnix-os/cognitod:<tag> --format '{{ json .Provenance }}'
```

Pin images by digest (`@sha256:...`) in production, not by tag.

## Known gaps

- The BuildKit image SBOM lists Debian packages, not the Rust crates compiled
  into `cognitod`. Use the release `.cdx.json` files for the Rust dependency
  tree.
- Releases are not yet reproducible bit-for-bit.
- `cargo deny check` (licenses, advisories, sources) runs on every PR in CI.
  Image vulnerability scanning is not yet part of the release workflow.
