# external-dns-nameocean-webhook

An [external-dns](https://github.com/kubernetes-sigs/external-dns) webhook provider for [NameOcean DNS](https://nameocean.net/dns/). external-dns keeps DNS records in your NameOcean zones in sync with Kubernetes Services, Ingresses and other sources; this program translates its webhook calls into NameOcean [API](https://nameocean.net/developers/api/) calls. It runs as a sidecar next to external-dns.

## Quick start (Helm)

1. Create an API key with the `dns:read` and `dns:write` scopes in the [dashboard](https://nameocean.net/dashboard/api/). It can be limited to the domains external-dns manages and to your cluster's egress IP addresses. The zones must be on NameOcean DNS in the same account.

2. Store it in a Secret:

   ```sh
   kubectl create secret generic nameocean-api-key --from-literal=api-key=no_live_...
   ```

3. Install external-dns with the webhook as its provider ([examples/values.yaml](examples/values.yaml)):

   ```yaml
   provider:
     name: webhook
     webhook:
       image:
         repository: ghcr.io/nameocean/external-dns-nameocean-webhook
         tag: 0.1.0
       env:
         - name: NAMEOCEAN_API_KEY
           valueFrom:
             secretKeyRef:
               name: nameocean-api-key
               key: api-key
         - name: DOMAIN_FILTER
           value: example.com
   domainFilters: ["example.com"]
   policy: sync
   txtOwnerId: my-cluster
   ```

   ```sh
   helm repo add external-dns https://kubernetes-sigs.github.io/external-dns/
   helm upgrade --install external-dns external-dns/external-dns -f values.yaml
   ```

4. Annotate a Service or Ingress (external-dns v0.24 and later use the `external-dns.kubernetes.io/` prefix):

   ```yaml
   metadata:
     annotations:
       external-dns.kubernetes.io/hostname: app.example.com
   ```

## Configuration

Environment variables (or the matching flags, see `--help`):

| Variable | Default | |
|---|---|---|
| `NAMEOCEAN_API_KEY` | (required) | API key with `dns:read` and `dns:write` |
| `DOMAIN_FILTER` | every zone the key can see | Comma-separated zones to manage |
| `WEBHOOK_LISTEN_ADDRESS` | `127.0.0.1:8888` | Webhook API, for external-dns only |
| `HEALTH_LISTEN_ADDRESS` | `:8080` | `/healthz` for the probes |
| `DRY_RUN` | `false` | Log changes without making them |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error` |
| `NAMEOCEAN_API_URL` | `https://nameocean.net/api/v1` | API address |

## Behaviour

- **Record types:** A, AAAA, CNAME, TXT, MX, SRV, NS (delegations; the zone's own NS records are not touched) and CAA. NameOcean's ALIAS and HTTP redirect records are not listed and never changed.
- **TTLs:** NameOcean accepts 5m, 15m, 30m, 1h and 1d. The webhook rounds every TTL to the closest of these (a tie goes to the shorter) before external-dns plans, so a TTL it can't store does not cause a change on every sync. Records without a TTL get 5m.
- **TXT registry:** external-dns's ownership records are stored without their surrounding quotes (NameOcean stores TXT text unquoted) and returned with them, so they compare equal.
- **Updates in place:** a changed CNAME target (one CNAME per name) or a changed TTL is a PATCH of the existing record, so the name keeps answering. Deletions run first, then updates, then creations.
- **Errors:** API errors 429 and 5xx are returned to external-dns as soft errors (retried next sync); other errors are logged as failures.

## Development

```sh
go test -race ./...
docker build -t external-dns-nameocean-webhook:dev .
```

The tests run the provider against an in-memory fake of the API that enforces NameOcean's rules, and once through external-dns's own webhook client to check the JSON contract. It was also tested in a kind cluster with external-dns v0.24.0 against a real NameOcean zone: create, update (two targets, TTL change) and delete of a Service's records, with records owned by others left alone.

Releases: `git tag vX.Y.Z && git push --tags`; GitHub Actions tests and pushes `ghcr.io/nameocean/external-dns-nameocean-webhook:X.Y.Z` (amd64, arm64).

## License

Apache-2.0
