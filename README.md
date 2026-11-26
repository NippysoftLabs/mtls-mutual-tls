# Mutual TLS with ASP.NET Core: own CA, Kestrel and HttpClient

A small service (`Orders.Api`) that accepts only clients with a certificate from its own CA, a client
(`Billing.Client`) that sends one and checks the server against the same CA, and a probe that throws hostile
certificates at both. .NET 10, OpenSSL for the PKI, nothing else.

## What it shows

- **Own PKI with OpenSSL** (`certs/make-certs.sh`): root CA (10 years) -> issuing CA (1 year, `pathlen:0`) ->
  leaf certificates valid for **1 day**. Leaf certificates carry `clientAuth` or `serverAuth`, a CRL
  distribution point, and the workload identity as a URI SAN (`spiffe://nippysoft.test/billing`).
- **Kestrel requires a client certificate** (`ClientCertificateMode.RequireCertificate`) and checks it in the
  handshake against our root only (`X509ChainTrustMode.CustomRootTrust`), with the `clientAuth` EKU and the CRL.
- **Certificate authentication** maps the single URI SAN to a `workload` claim; the subject CN is ignored.
- **Authorization is separate**: any valid certificate may call `/whoami`, only `billing` may call `/orders`.
- **The client validates the server** against the same root (`CertificateChainPolicy`), never with a
  "trust everything" callback.
- **Rotation without restart**: `IHttpClientFactory` builds a new handler, with the current certificate, every
  handler lifetime.

## Run it

Requirements: .NET 10 SDK, bash and OpenSSL 3 on `PATH` (on Windows, Git Bash and the OpenSSL it ships work).
The results in `results/` were produced with OpenSSL 3.2.4, the one Git for Windows ships. OpenSSL 3.2 reached end of
life on 23 November 2025 and gets no more public security fixes, so it is fine for this demo but not for real use:
for a real PKI use a supported release, such as 3.5 LTS (supported until 8 April 2030).
Port 5480 must be free: the CRL URL inside the certificates points there.

```bash
bash certs/make-certs.sh                                     # fresh PKI in certs/out (ignored by git)
dotnet run --project src/Orders.Api -- --environment Production  # https://localhost:5443, CRLs on :5480
dotnet run --project src/Billing.Client                      # in another terminal: /whoami and /orders
```

- `bash tools/run-bench.sh`: new PKI, new server, every hostile case. Output in `results/hostile.txt` and the
  server's TLS decisions in `results/server-tls.txt`.
- `dotnet test --solution MutualTlsDemo.slnx`: builds its own PKI in a temporary folder and deletes it at the end.

## Hostile cases (results/hostile.txt)

| Case | Input | Result |
|---|---|---|
| C1 | valid `billing` certificate | 200 on `/whoami` and `/orders`, TLS 1.3 |
| H1a | no certificate, first connection of the process | handshake refused |
| H1b | no certificate, after a `billing` connection in the same process (Windows) | 200 **as billing** |
| H1c | same as H1b, `AllowTlsResume = false` on the handler without certificate | handshake refused |
| H2 | same names, signed by a rogue root with the same CN | refused: `NotSignatureValid` |
| H3 | self-signed copy of `billing` | refused: `UntrustedRoot` |
| H4, H5 | expired yesterday; valid only in 30 days | refused: `NotTimeValid` |
| H6 | right CA, `serverAuth` EKU only | refused: `NotValidForUsage` |
| H7 | signed by the `billing` leaf (`CA:FALSE`) | refused: `InvalidBasicConstraints` |
| H8 | revoked in the CRL | refused: `Revoked` |
| H9a | CRL URL unreachable, first check of the process | refused after about 4 s: `RevocationStatusUnknown, OfflineRevocation` |
| H9b | same certificate once the issuer's CRL was already read | accepted |
| H10 | valid `reports` certificate | `/whoami` 200, `/orders` 403 |
| H11, H12 | two URI SANs; no SAN, only `CN=billing` | 403 |
| H13 | `reports` plus `X-ARR-ClientCert` and similar headers with the billing certificate | 403: headers ignored |
| H14 | server certificate from the rogue root | client refuses |
| H15 | right server, wrong host name (`127.0.0.1`) | client refuses: `RemoteCertificateNameMismatch` |
| H16 | rogue server, client validation turned off | 200 from the rogue server |
| H17 | Kestrel `RequireCertificate` without a validation callback, CA not in the machine store | valid `billing` refused |
| H18 | `AllowAnyClientCertificate()` + `AddCertificate()` defaults | valid `billing` and rogue certificate: both 403 |
| R1 | swap `billing` for `billing-next` in the factory | new serial after the 1 s handler lifetime |

## What this code does not cover

- Several instances, a load balancer or a proxy that terminates TLS: the certificate never reaches the app
  unless the proxy forwards it, and then the app must trust only that proxy.
- Server certificate rotation in Kestrel (the server loads its certificate at start-up).
- OCSP, OCSP stapling and short CRL lifetimes in production; here the CRL is valid for 1 day.
- Protecting the CA keys: they are files in `certs/out`. In a real deployment the root key stays offline.
- What a holder of a valid private key can do: mTLS proves possession of the key, not good intent.

## Notes

- `certs/out` holds private keys. It is generated locally, ignored by git, and never committed.
- The operating system may cache a CRL it downloaded; each run of `make-certs.sh` uses a new URL path, so a CRL
  from an earlier run is never reused.
- Only loopback and `.test` names (RFC 6761) appear in the code.

## License

MIT
