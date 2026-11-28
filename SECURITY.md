# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on [github.com/edgar4/inkless](https://github.com/edgar4/inkless/security/advisories/new). Do not open a public issue.

Include the affected version or commit, the steps to reproduce, and the impact. Use synthetic data only; never send real documents, personal data or keys.

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Assessment and severity | within 10 working days |
| Fix for high or critical issues | within 30 days of confirmation |
| Advisory and credit | when the fix is released, unless you ask not to be credited |

These are targets for a volunteer-maintained project, not guarantees. If a target slips, you will be told why. Please allow up to 90 days before public disclosure, or less once a fix is released.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest `v0.x` release | yes |
| Older `v0.x` releases and release candidates | no; upgrade |

## Scope

In scope: the service, the ceremony, the `verify` library and CLI, the evidence format, and the Go client. Examples include:

- ways to make a tampered package or PDF pass verification;
- signing without the emailed code;
- getting another application's data;
- weaknesses in key handling.

The guarantees Inkless claims are listed in [docs/threat-model.md](docs/threat-model.md). The residual risks listed there are known limits, not vulnerabilities.
