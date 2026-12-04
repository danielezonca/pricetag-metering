# Image publishing

`.github/workflows/publish.yaml` builds `linux/amd64` images on pushes to
`main` and supports manual dispatch. It publishes the image to:

- `quay.io/redhat-et/pricetag-metering`

This workflow does not migrate existing deployments. In particular, EnMaaS-opps
stage and prod continue to use their configured repository and pinned digest;
app-sre environments have their own release repository. A deployment switch
requires a separate PR coordinating `METERING_IMAGE_REPOSITORY`,
`METERING_IMAGE_DIGEST`, and the destination repository's pull secret.

## Credentials and registry controls

The workflow uses Quay robots with repository-scoped **write** access:

| Repository / scope | GitHub Actions secrets |
| --- | --- |
| `quay.io/redhat-et/pricetag-metering` (build) | `QUAY_ORG_USERNAME`, `QUAY_ORG_TOKEN` |
| `release` environment (promotion) | `QUAY_PROMOTE_USERNAME`, `QUAY_PROMOTE_TOKEN` |

Quay robot permissions are repository-scoped, not tag-scoped, so the build
robot can also write `main`. The build credentials are loaded only on protected
`main`; non-main dry runs do not receive them. Full tag-level isolation would
require publishing builds to a separate repository.

Before enabling publication, a repository administrator must confirm the
robot's write permission in Quay. Restrict that robot to the corresponding
repository, remove unnecessary writers, and keep credentials in Actions
secrets. Authentication uses `--password-stdin` and a dedicated Docker
credential directory; the workflow logs out after every run. Rotate exposed
tokens.

Configure Quay tag immutability for `^sha-[0-9a-f]{40}$` in the repository
where the registry supports that policy. Leave `main` mutable. Check the
effective policy before the first release; this workflow cannot configure or
prove these administrator-controlled settings. See the
[Quay immutable-tag documentation](https://docs.redhat.com/en/documentation/red_hat_quay/3.17/html/use_red_hat_quay/immutable-tag-overview).
The workflow also checks existing manifests before pushing and never
intentionally overwrites a full-SHA tag. Registry enforcement and restricted
writers are necessary to prevent concurrent writes outside this workflow.

## Activate publishing after registry verification

Publication is disabled by default. Every non-dry-run request fails before
checkout unless the repository variable `QUAY_PUBLISH_ENABLED` is exactly
`true`. This prevents the first main-push run after merge from publishing before
registry controls are confirmed. Dry runs remain available while disabled.

A Quay administrator must verify the repository's actual robot grants,
including team/default/inherited access, and effective immutability policies.
Confirm the `sha-<40 hex>` policy covers the workflow's SHA tags while `main`
remains mutable. HTTP 403 from the management API is not evidence that a policy
exists or is absent. Docker robot credentials and registry login do not confer
Quay management-API OAuth access.

Quay does not currently return an `ETag` for manifest `GET` requests and does
not enforce conditional manifest writes. `scripts/promote_image.py` therefore
prefers a strong `ETag` when one is available and otherwise sends
`If-Match: "<previous digest>"` as a best-effort validator. Quay ignores that
header, so the per-promotion lock, restricted writer permissions, protected
`release` environment, and post-write digest check are the controls. A
concurrent external write is detected by the final read and fails the run; it
is not prevented.

If strict compare-and-swap is required, do not activate publishing until Quay
provides a supported conditional-write mechanism. The promotion job still
serializes `:main` updates per ref and fails closed when the final digest does
not match.

After recording the activation decision in the release/change record, a maintainer
can activate publication using their existing authenticated GitHub CLI:

```bash
gh variable set QUAY_PUBLISH_ENABLED --body true --repo redhat-et/pricetag-metering
```

Set the value to `false` to suspend publication. The variable is an explicit
administrator confirmation gate; it does not independently inspect Quay or
prove absence of permissions elsewhere. No new custom GitHub token is required.

Create a `release` environment for the `promote` job and limit deployment
branches to `main`. Do not add required reviewers if main publishing is meant to
remain automatic after administrator activation. Store the promotion robot's
credentials as environment secrets `QUAY_PROMOTE_USERNAME` and
`QUAY_PROMOTE_TOKEN`; keep the build-only `QUAY_ORG_USERNAME` and
`QUAY_ORG_TOKEN` repository secrets separate. The environment scopes the
promotion credentials to the `promote` job; it is not an approval gate unless
required reviewers are configured.

## Manual dispatch and dry runs

Manual dispatch defaults to `dry-run=true`. A main dry run checks secret
presence, formatting, vetting, tests with PostgreSQL, an AMD64 image build,
registry login, an SPDX SBOM, the vulnerability gate, and existing SHA-tag
compatibility. A non-main dry run runs the same build and scan but skips
registry credentials, login, and SHA-tag checks. Dry runs publish no images or
signed attestations. `dry-run=false` requires `refs/heads/main`; another ref
fails explicitly before checkout or publication.

**A successful dry run does not prove repository write permission.** A read-only
robot can authenticate and pass a dry run. Verify the permission in Quay before
the first real publish. There is no scratch-tag write probe because a dry run
must not mutate the registry. A dry run can also fail on an existing SHA
digest mismatch; that is an integrity failure to investigate, not proof of bad
credentials.

## Release and trust policy

Formatting, vetting, tests, and the image build remain gates in the `build`
job even though the PR test workflow also tests the application. This ensures
the exact commit being published has passed those checks, including manual
dispatches. The OCI version and revision labels identify the full commit SHA.
The `build` job is keyed by commit and the `promote` job by ref, so a burst of
main pushes cannot drop an intermediate image.

1. Build the image from digest-pinned base indexes and record its manifest
   digest. Use a `docker-container` buildx driver so file destinations are
   supported, set `SOURCE_DATE_EPOCH` to the commit timestamp, export a Docker
   archive with `type=docker,dest=...` and `rewrite-timestamp=true`, and
   disable buildx provenance/SBOM metadata so rebuilding the same commit
   produces the same digest. Load the archive into Docker, generate its SPDX
   SBOM from the loaded image, and scan the same archive. Fail on
   scanner/database errors or fixable HIGH or CRITICAL vulnerabilities before
   any image push. Unfixed vulnerabilities are outside this gate; this is not a
   claim that the image has no vulnerabilities.
2. Inspect `sha-<full commit SHA>` in the repository. Every existing tag
   must equal the freshly built digest. Missing tags can be published; matching
   tags are left untouched. Any mismatch or registry access error stops the run
   before publishing anything. The registry cannot nominate a different image
   merely by already containing the SHA tag.
3. Use GitHub OIDC and the default workflow token to create Sigstore-signed
   SLSA build provenance and a separate signed SPDX SBOM attestation. Both bind
   the repository name to the built manifest digest. Signing failures stop
   publication. The action emits `provenance.sigstore.json` and
   `sbom.sigstore.json` bundles and creates GitHub attestation records.
   `create-storage-record: false` suppresses artifact-metadata storage records,
   and `push-to-registry: false` suppresses Quay OCI referrers; the workflow
   uploads the bundles as artifacts. Signing cannot rewrite the image or its
   digest.
4. Push only a missing SHA tag. Inspect the resulting manifest and require
   its digest to equal the built digest.
5. Record the immutable image reference in the Actions run summary and expose
   the verified digest as the `build` job output.
6. The `promote` job confirms the GitHub `main` ref still equals the run's
   commit. If main has advanced, promotion is skipped with a notice: the
   immutable SHA image remains available, and the newer run moves `:main`.
   Otherwise, `scripts/promote_image.py` authenticates over HTTPS, reads the
   exact manifest bytes for the verified digest, checks the body hash and the
   registry's `Docker-Content-Digest` header, then re-reads `sha-<commit>` and
   refuses to continue if that immutable tag no longer matches. It writes the
   bytes to `main` with `If-Match` (a strong ETag when available, otherwise the
   verified previous digest) or `If-None-Match: *` for a new tag. It skips an
   idempotent move and re-reads `main` to require the verified digest. After the write, the job
   re-checks the GitHub `main` ref; if it advanced during promotion, the run
   fails and dispatches a reconciliation run for current main. A registry write
   failure, missing manifest, or digest mismatch fails the run and adds
   remediation guidance to its log and summary. The promotion job checks out
   the exact `github.sha` commit and runs under the protected `release`
   environment, so the script and credentials match an approved promotion.

The build concurrency group is `publish-build-<commit>`, so every main commit
gets its own build and reruns or duplicate dispatches of the same commit
serialize behind that commit's build. The promotion group is
`publish-promote-<ref>`, so only one `:main` write runs at a time with one
queued. A queued promotion that is no longer the main tip skips instead of
overwriting a newer release. This preserves the promise that every main commit
gets an immutable SHA image without promising that every commit moves `:main`.

Registry updates are not atomic with respect to other writers. For an existing
tag the promotion script prefers a strong ETag and otherwise uses the verified
previous digest as an `If-Match` validator; when creating `main` it sends
`If-None-Match: *`. Quay ignores conditional writes, so the final digest read is
the authoritative check. The promotion job is serialized per ref and re-checks
the GitHub `main` ref after the write. A merge that landed during promotion
fails the run and dispatches a new run for current main instead of leaving
`:main` stale. Restricted writers, environment-scoped credentials, repository
policy, per-ref serialization, and the final verification are the remaining
controls;
the workflow records the previous `:main` digest when one existed. Other
writers and later runs can change mutable tags after verification.

Deployments must set **`METERING_IMAGE_DIGEST` to the digest in the immutable
image section of the run summary** and use `repository@sha256:...`. **Never
deploy `:main`**, including while recovering a partial publish. Confirm the
intended commit and workflow result before approving a deployment PR.

## Recover a partial publication

Keep the currently deployed digest pinned. Do not delete or overwrite a
`sha-*` tag to make a rerun pass.

- If one SHA push failed, rerun the workflow for the same main commit after
  restoring registry access. It can fill the missing tag only if the new build
  matches the existing SHA tag.
- If a rebuilt digest differs, publication fails closed. Floating base tags,
  build timestamps, and toolchain changes can make rebuilds differ. The
  workflow disables BuildKit provenance/SBOM attestations
  (`--provenance=false --sbom=false`), so a rerun with identical inputs and
  toolchain produces the same manifest digest and can resume the same SHA tag.
  This is not a general byte-for-byte reproducibility guarantee across changed
  inputs. Investigate the original run and artifacts. Prefer a new reviewed
  commit for a new build. A deliberately recovered artifact must come from
  independently verified build evidence, rather than trusting an arbitrary
  existing registry tag.
- If only `main` promotion failed, the verified SHA reference remains available.
  Check the latest GitHub main commit and its successful release first. Rerun
  the latest applicable workflow, or have an operator retag its verified digest
  in Quay and inspect the manifest afterward. Never
  promote an older run over a newer release. Quay's
  [tag operations guide](https://docs.quay.io/guides/tag-operations.html)
  describes retagging and inspecting tag history.

## Verify signed provenance and SBOM

The workflow uses pinned Trivy 0.77.0 and `actions/attest`, with no custom
signing token or long-lived signing key. It uploads the SBOM, filtered scan
report, subject checksums, and signed bundles as a 90-day Actions artifact.
`actions/attest` also records each attestation in GitHub; `create-storage-record:
false` only suppresses artifact-metadata storage records, and
`push-to-registry: false` suppresses the Quay OCI referrer. Keep downloaded
signed bundles with long-lived deployment/rollback records; artifact retention
is not an image expiration policy.

Before deploying a newly published digest, download and unpack the
`metering-security-<sha>-<attempt>` artifact, authenticate to the image registry
as required, and verify both attestation types. Set the digest, commit, and
artifact directory from the successful run summary and the downloaded
artifact:

```bash
IMAGE='quay.io/redhat-et/pricetag-metering'
DIGEST='sha256:replace-with-verified-digest'
COMMIT='replace-with-full-source-commit'
ARTIFACT_DIR='/path/to/unpacked/metering-security-sha-attempt'

gh attestation verify "oci://$IMAGE@$DIGEST" \
  --repo redhat-et/pricetag-metering \
  --bundle "$ARTIFACT_DIR/provenance.sigstore.json" \
  --predicate-type https://slsa.dev/provenance/v1 \
  --signer-workflow redhat-et/pricetag-metering/.github/workflows/publish.yaml \
  --source-ref refs/heads/main --source-digest "$COMMIT" \
  --deny-self-hosted-runners || exit 1

gh attestation verify "oci://$IMAGE@$DIGEST" \
  --repo redhat-et/pricetag-metering \
  --bundle "$ARTIFACT_DIR/sbom.sigstore.json" \
  --predicate-type https://spdx.dev/Document/v2.3 \
  --signer-workflow redhat-et/pricetag-metering/.github/workflows/publish.yaml \
  --source-ref refs/heads/main --source-digest "$COMMIT" \
  --deny-self-hosted-runners || exit 1
```

The first bundle asserts SLSA provenance and the second asserts the SPDX
document. The commands use the downloaded bundles so verification works
offline and does not depend on artifact retention. The GitHub attestation
records created by the action are an additional lookup path; if the 90-day
artifact has expired, retain the bundles with the release record or verify the
GitHub record directly. Existing historical image digests predating this
workflow will not acquire attestations automatically. A digest match alone
establishes neither signing identity nor a vulnerability assessment.

## Retention and release decisions

Retain all `sha-*` tags while they are deployed, pinned in deployment repos, or
needed for rollback. This workflow never expires or deletes them. Do not apply
blanket tag pruning to this repository. An administrator may remove a tag
only after confirming it has no deployment, rollback, or investigation
references; immutable-tag removal requires
the registry's administrative process. Unreferenced layers follow Quay's
configured garbage-collection policy. There is no automated cleanup policy in
this PR.

Both Dockerfile bases use multi-architecture index digests, retaining native
AMD64 and ARM64 image selection. The builder uses the Go 1.26 series required
by `go.mod`, and the runtime uses patched UBI 9.9. The pinned compiler runs with
`GOTOOLCHAIN=local` so Go cannot silently fetch a different toolchain during
image builds. Refresh these pins in a reviewed PR and rerun the build, tests,
and vulnerability gate; tags beside the digest are descriptive, not floating
build inputs. Buildx provenance/SBOM attestations are disabled so the manifest
digest is stable for an identical rebuild; this is not a guarantee of
byte-for-byte reproducibility across changed inputs or toolchains.

The scan gate uses `--ignore-unfixed` and `--severity HIGH,CRITICAL`, for both
OS and Go-library vulnerabilities. Repository ignore files are not applied.
Fixable findings must be remediated; do not suppress failures to publish an
image. The initial real scan found four fixable HIGH findings in `go-jose/v4`
and `x/net`; the `go-jose/v4` and `x/net` upgrades already on `main` remediate
them; this PR's diff is workflow, tests, and documentation only.

After administrator activation, builds and immutable SHA-tag publication
remain automatic on main. `:main` promotion runs under the `release`
environment to scope the promotion credentials; it remains automatic when no
required reviewers are configured. Tag-only releases remain a separate
governance change. The
exact-commit test gate is retained. Docs-only commits still publish: adding
`paths-ignore` would change the promise that main has a corresponding image and
needs a separate release-policy decision. Every push to main builds and publishes its immutable `sha-*` image
because builds are keyed by commit; `:main` promotion is serialized per ref. A
queued promotion that is no longer the tip skips with a notice instead of
overwriting a newer release.

## Review coverage

This table accounts for every point in
[noyitz's first review](https://github.com/redhat-et/pricetag-metering/pull/171#pullrequestreview-6162202464)
and the [follow-up review](https://github.com/redhat-et/pricetag-metering/pull/171#pullrequestreview-6178735654),
including the follow-ups and nits. Administrative verification is a prerequisite
for activation, not a completed setting change claimed by this PR.

| Feedback | Disposition |
| --- | --- |
| Restore deleted docs and correct PR description | Restored guide and updated description with actual behavior and test evidence. |
| Pin `METERING_IMAGE_DIGEST`; never deploy `:main` | Required in the guide and immutable-image run summary. |
| Untrusted reuse of a pre-existing SHA image | Every existing SHA digest must match the fresh build; mismatches fail before writes. |
| Restrict robot writes and enable SHA immutability | Administrator verification still required; publishing defaults off until `QUAY_PUBLISH_ENABLED=true` confirms it. |
| Verify the `:main` tag after moving it | `scripts/promote_image.py` copies the exact manifest bytes via the registry API, sends `If-Match`/`If-None-Match`, skips idempotent moves, and re-reads `main` to require the verified digest. Quay ignores conditional writes, so restricted writers, per-ref serialization, and final verification remain controls. |
| Dry run cannot prove write permission | Explicitly documented in guide, dry-run summary, and PR description; no mutating write probe. |
| Non-main publishing dispatch exits green | Explicit failure before checkout; non-main dry runs remain allowed. |
| Coordinate EnMaaS-opps migration or declare destination | Publishing targets the redhat-et repository only; existing deployment pins remain supported. Repository/digest/pull-secret migration requires its own deployment PR. |
| SBOM | SPDX JSON inventories the exact loaded image before publication. |
| Provenance and signing | Separate Sigstore-signed SLSA provenance and SBOM attestations bind the image to the built digest before any image push. Bundles are retained, GitHub attestation records are created, and no Quay referrer or artifact-metadata storage record is produced. |
| Vulnerability scan gate | Fixable HIGH/CRITICAL OS/library findings and scanner errors fail publication; real scan evidence exercises the policy. |
| Pin base images | Compatible Go/UBI multiarch index digests and a local-only compiler; security dependencies updated to pass the gate. |
| Define retention/cleanup | Retain SHA tags while referenced/deployed/needed for rollback; reviewed manual cleanup only. Security evidence artifacts retained 90 days. |
| Consider docs-only exclusions | Deliberate choice: keep an image for every main commit; no `paths-ignore` that changes the existing contract. |
| OCI version label is `main` | Label is the full source commit SHA. |
| Unused digest output | The build exposes the always-computed `digest` and the main-only `verified_digest`; promotion consumes `verified_digest`. |
| Duplicate Go tests | Deliberate gate: test the exact main merge/dispatch commit with PostgreSQL before publishing, independently of earlier PR tests. |
| Consider reviewer environment or tag-only releases | Builds and SHA publication remain automatic; `:main` promotion uses the `release` environment for environment-scoped credentials and requires no reviewers. Adding reviewers would make promotion manual. Tag-only releases remain a separate governance change. |
| Rebuild digests changed because of BuildKit attestations | `docker buildx build` uses `--provenance=false --sbom=false`; the build-step regression test asserts both flags and the metadata digest output. |
| Per-ref concurrency dropped main commits | The build job is keyed by commit SHA; promotion is keyed by ref. Every main commit keeps its immutable SHA image, and stale promotions skip with a notice instead of overwriting a newer `:main`. |
| Digest hashing via command substitution stripped trailing newlines | Raw manifests are written to files and hashed in place; a regression test hashes a manifest with a trailing newline. |
| Build step was untested because Docker was stubbed | The fake Docker now handles `buildx build` with an exported archive and `--metadata-file`, plus `docker load` and image inspection. Regression tests assert `containerimage.digest` extraction, digest validation, the file-destination exporter, the container buildx driver, and the build flags. |
| Attestation storage wording was ambiguous | Docs now state that `actions/attest` creates GitHub attestation records, while `create-storage-record: false` suppresses artifact-metadata storage records and `push-to-registry: false` suppresses Quay referrers; verification uses downloaded bundles for offline checks and can also use GitHub-backed lookup. |
| Dependency claim did not match the diff | Wording now says the `go-jose/v4` and `x/net` upgrades are already on `main`; this PR's diff is workflow, tests, and documentation only. |
| PyYAML was version-pinned but not hash-pinned | The workflow test environment installs the pinned manylinux wheel with `--require-hashes` and its SHA-256. |
| Promotion depended on a local Docker pull/tag/push | Promotion now uses the registry API and writes the exact manifest bytes read from the verified digest; no local image store is involved. |
| Digest came from client-formatted output | `scripts/promote_image.py` checks the body hash and the registry `Docker-Content-Digest` header before and after the write. |
| `gh api` failure could look like a stale main | The promote job now fails explicitly on API errors and empty refs. |
| Build digest output used an ambiguous step ID | The verification step is `verify_digest`; the job output and test reference it explicitly. |
| Missing-tag detection depended on error text | The promotion script uses HTTP 404 for an absent tag and fails on other statuses. |
| Promotion target was inferred from `github.repository` | The Quay repository is explicit (`redhat-et/pricetag-metering`), and a regression test asserts it matches the built `IMAGE`. |
| Promotion inputs could inject URL path segments | The script validates the repository, tag, digest, registry URL, and manifest media type, and URL-quotes the manifest references. |
| Ref check and registry write were not atomic | The script sends `If-Match`/`If-None-Match` when the registry honors them, and the promote job re-checks the GitHub `main` ref and the final digest after the write; a race fails the run. Quay ignores conditional manifest writes, so the post-write checks are the authoritative race detection. |
| Test workflow used mutable action tags and had no job timeout | `actions/checkout` and `actions/setup-go` are pinned to full SHAs, and both `go-test.yml` jobs have bounded timeouts. |
| Manifest media type was trusted without validation | The script requires a JSON object with a supported manifest media type before writing the tag. |
| Promotion trusted the build-time digest without re-reading the SHA tag | The script re-reads `sha-<commit>` immediately before promotion and refuses if it no longer matches the verified digest. |
| Credentials could be sent over cleartext HTTP | Credentialed promotion requires HTTPS; the script rejects `http` unless `ALLOW_INSECURE_REGISTRY=1` is set for a local test registry. |
| Promotion script could come from a moved branch tip | The job checks out `github.sha` for both build and promotion, so the script matches the run commit. |
| A missing registry digest header was accepted | Every manifest read requires `Docker-Content-Digest` and checks it against the exact body hash. |
| A synthetic `If-Match` was not a real entity tag | The script uses a strong ETag when available and otherwise uses the verified previous digest as a best-effort `If-Match` validator. Quay ignores conditional writes, so the final re-read remains mandatory. |
| Missing security evidence could leave no durable attestation | The security evidence artifact upload fails if no files are found. |
| Promotion secrets were exposed to repo code without an approval gate | The promote job runs under the `release` environment and uses separate `QUAY_PROMOTE_*` environment secrets. No required reviewers are configured, so activation keeps promotion automatic; adding reviewers would require approval. |
| A raced newer main could be left without a promotion run | A post-write ref advance dispatches a non-dry-run publication run for current main. |
| Conditional writes were best-effort without a strong ETag | Quay does not expose ETags, so the script falls back to a digest-based `If-Match`; the per-ref lock, restricted writers, and final digest verification are the controls. |
| Quay might not enforce conditional tag writes | Quay does not enforce `If-Match`; activation accepts that residual race, with serialized promotion, restricted writer credentials, and post-write digest verification. |
| Build credentials were available to non-main dry runs | Credential checks, registry login, and SHA-tag checks now run only on `refs/heads/main`. |
| Build robot can write `main` because Quay grants are repository-scoped | Build credentials are limited to protected `main`; full tag-level isolation requires a separate build repository, which is outside this workflow change. |
| Rebuild timestamps changed the digest | `SOURCE_DATE_EPOCH` is pinned to the commit timestamp, the Docker exporter writes a file destination with `rewrite-timestamp=true`, and buildx provenance/SBOM metadata is disabled, so a rerun can resume the same SHA tag. `SOURCE_DATE_EPOCH` is not passed as an unused Docker build arg. |
| Docker exporter rejected `rewrite-timestamp` with its default unpack path | The build writes a Docker archive to an explicit `dest` and loads it explicitly. A `docker-container` builder provides the file-destination exporter. |
| Real digest stability was unproven | A no-cache two-build GitHub Actions run exported and loaded the same commit twice; both manifest digests were identical. |
| Required reviewers contradicted automatic main promotion | The repository currently has no `release` environment protection rules. The guide creates the `release` environment without required reviewers; adding reviewers would make promotion manual. |

## Validate workflow changes

Run these checks on the remote AMD test host, not against production registries:

```bash
python3 -m venv /tmp/publish-workflow-tests
printf 'PyYAML==6.0.3 --hash=sha256:ba1cc08a7ccde2d2ec775841541641e4548226580ab850948cbfda66a1befcdc\n' \
  > /tmp/publish-workflow-requirements.txt
/tmp/publish-workflow-tests/bin/pip install \
  --require-hashes --no-deps --only-binary :all: \
  -r /tmp/publish-workflow-requirements.txt
/tmp/publish-workflow-tests/bin/python -m unittest discover -s tests -p test_publish_workflow.py -v
/tmp/publish-workflow-tests/bin/python -m unittest discover -s tests -p test_promote_image.py -v
actionlint
```

The workflow regression tests execute the workflow's Bash steps with controlled
registry responses. The promotion tests run `scripts/promote_image.py` against a
local HTTP registry and cover exact manifest-byte copies, idempotent skips,
`If-Match`/`If-None-Match`, the no-ETag digest fallback, authentication failure,
missing source manifests, source digest mismatches, registry rewrites, create
conflicts, and write failures. Together they cover digest mismatch refusal,
safe retries, authentication failure, invalid dispatch refs, stale-main skip,
post-promotion ref advance, idempotent `:main` skip, SHA-tag mismatch, missing
registry digest headers, HTTPS enforcement, invalid verified digests,
registry-digest extraction, archive export/load, build flag checks, and manifest
rewrites. They do not establish real Quay write permission or registry policy
configuration. A real GitHub Actions two-build run built the same commit twice
with `--no-cache`, exported and loaded each archive, and compared the manifest
digests; both were identical. The workflow tests themselves do not rebuild the
image.
