# CurlyDots vault

An optional service that keeps the AI provider keys of CurlyDots teams away from the main application. The application only gets a sealed key; the vault decrypts it and calls the provider itself.

You do not need it to self-host [CurlyDots](https://github.com/curlydotshq/curlydots). The manifests in `deploy/` are an example for Kubernetes with Cilium and need your own hostnames, images and certificates.

## Set up

Apply [`schema.sql`](schema.sql) to a MySQL database. Give the vault its own database user and do not let the app or its workers write to these tables. Then set `VAULT_MODE` to `live`, `VAULT_ADDR` to the address to listen on, such as `:8443`, and `VAULT_DIR` to a directory with these files:

| File | Content |
| --- | --- |
| `master.key` | 32 random bytes in Base64, encrypts the stored keys. If you lose it, the stored keys are lost too. |
| `browser.key` | RSA private key with at least 3072 bits, PKCS#8 PEM. The app gets the public key. |
| `server.pem`, `server.key` | Certificate and key of the vault |
| `ca.pem` | CA that signs the certificates of the workers |
| `mysql.dsn` | Database address in the [format of the Go MySQL driver](https://github.com/go-sql-driver/mysql#dsn-data-source-name) |
| `mysql-ca.pem` | Optional CA of the database server |

A worker certificate must carry the DNS name `ai-worker.curlydots.internal`.

The vault trusts the worker to act for every team. The app decides who may use a team's key, so protect the worker certificate like the keys themselves.

## Develop

```bash
go test ./...
docker build -t curlydots-vault .
```

## Issues, not pull requests

Please [open an issue](../../issues) for bugs, questions and ideas. We do not accept pull requests or other code contributions. Report security problems through [private vulnerability reporting](../../security/advisories/new), not in a public issue.

## License

[Functional Source License 1.1, Apache 2.0 future license](LICENSE.md) (FSL-1.1-ALv2).
