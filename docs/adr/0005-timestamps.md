# ADR 0005: RFC 3161 with digitorus/timestamp

Status: accepted, date 2026-11-28

## Decision

- Use `github.com/digitorus/timestamp` for requests, responses and token parsing. The same library is already a pdfsign dependency.
- `internal/tsa` is a small client. It requests certificates in the token, sends a random nonce, and checks the imprint and nonce of the response before accepting it.
- The verifier requires the TSA certificate in the token, checks the token signature, the imprint (SHA-256/384/512), and the chain to configured TSA anchors at `genTime`, with the `timeStamping` EKU.
- Tests and fixtures use an in-process TSA (`devpki.TSAHandler`) so nothing leaves the machine.

## Open

The production TSA is not chosen. Criteria: published policy, availability SLA, certificate chain verifiers can obtain, and ideally an EU qualified TSA. Use two TSAs if availability requires it. Production deployments configure their TSA with `INKLESS_TSA_URL` ([operations.md](../operations.md)); the operator chooses it against these criteria.
