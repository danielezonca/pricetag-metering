# Security hardening: gateway boundary and MaaS transport

The metering service has two trust boundaries that must be configured on every
deployment. This page records the secure defaults and the operator steps the
code cannot take for you.

## Gateway-to-metering API

`/api/v1/events` (billing ingestion) and `/api/v1/customers/{user}` (quota and
entitlement reads) are machine-to-machine endpoints. They expose per-user
financial data and accept billing events, so they are authenticated by
default:

- `M2M_AUTH_REQUIRED` defaults to `true`. Startup fails when it is on and
  `M2M_SHARED_SECRET` is empty (API-serving modes only; a rollup/worker
  deployment serves no gateway routes).
- Create the secret before applying the manifest:
  `oc create secret generic metering-internal-auth --from-literal=token="$(openssl rand -hex 32)"`.
  `deploy/examples/metering-internal-auth-secret.yaml` is the template. It is
  deliberately outside `deploy/` because `kubectl apply -f deploy/` is not
  recursive; its empty value fails closed if applied by mistake.
- The gateway must send `Authorization: Bearer $M2M_SHARED_SECRET` on every
  request. Coordinate the rollout: enable the header in the gateway first in a
  canary, then roll the metering service.
- `M2M_AUTH_REQUIRED=false` is a local-development setting only; startup logs a
  warning when it is used.

Two network controls are not part of the repository because they depend on the
cluster layout, but they are required:

1. **NetworkPolicy** allowing port 8080 only from the gateway pods (and the
   OpenShift router, if the dashboards share this Service).
2. **Do not expose the gateway endpoints on the public dashboard Route.** A
   Route without a path forwards every path to the Service, including
   `/api/v1/events` and `/api/v1/customers/`. Either add a second internal
   Service for gateway traffic and keep the Route on a UI-only Service, or
   restrict the Route to the dashboard paths.

The entitlement response still contains full usage statistics because the
gateway contract expects them. A follow-up should return only
`hasAccess`/`modelAllowed`/`denyReason` to machine callers.

## MaaS transport (API-key validation and key management)

- `MAAS_VALIDATE_URL` defaults to **https**. Plaintext is refused unless the
  host is loopback (local development/tests) or
  `MAAS_VALIDATE_ALLOW_HTTP=true` is set; that opt-in logs a warning because
  the request body is the user's API key.
- The login validator never follows redirects: a redirect would re-send the
  API key to another origin.
- MaaS TLS verification is **on by default in every deployment mode**,
  including cluster. For the in-cluster self-signed endpoint set
  `MAAS_API_CA_FILE` to the service CA bundle. Disabling verification requires
  the explicit `MAAS_API_INSECURE_SKIP_VERIFY=true`, which is logged at boot.

## Local development

`docker-compose.yaml` keeps `M2M_AUTH_REQUIRED=false` and points the validator
at the local `maas-api` stub over plaintext on a non-loopback compose host, so
it sets `MAAS_VALIDATE_ALLOW_HTTP=true` explicitly. That baseline is for laptops
only and must never be copied to a cluster.
`docker-compose.standalone.yaml` keeps M2M authentication on and sets the same
plaintext opt-in for the local stub.

Running the service directly (`go run ./cmd`) needs either
`M2M_AUTH_REQUIRED=false` or a local `M2M_SHARED_SECRET`; the default is
fail-closed.
