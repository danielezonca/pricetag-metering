# Image publishing

The metering image is built by `.github/workflows/publish.yaml` on every push
to `main`. It is published to both:

```text
quay.io/modden/enmaas-metering-service
quay.io/redhat-et/pricetag-metering
```

The workflow runs formatting, vetting, the Go test suite, and an AMD64 image
build before publishing. Manual workflow dispatches default to a dry run that
validates credentials and the build without publishing.

## Credentials

The workflow uses two repository-scoped Quay robots:

- `QUAY_USERNAME` and `QUAY_TOKEN` write to
  `quay.io/modden/enmaas-metering-service`.
- `QUAY_ORG_USERNAME` and `QUAY_ORG_TOKEN` write to
  `quay.io/redhat-et/pricetag-metering`.

Credentials are passed with `docker login --password-stdin`, never written to
Git, and logged out after every run. Rotate a robot immediately if its token is
exposed or a maintainer with repository access leaves.

## Release policy

Every push to `main` publishes:

- `:sha-<full commit SHA>` as the immutable build tag.
- `:main` as a mutable convenience tag.

The workflow pushes both full-SHA tags, verifies that their raw manifest
digests match, confirms that `main` has not advanced, and only then moves both
mutable `:main` tags. Deployments must pin the digest recorded in the Actions
run summary; they must not deploy `:main`.
