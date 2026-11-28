# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on [github.com/edgar4/inkless](https://github.com/edgar4/inkless/security/advisories/new). Do not open a public issue.

Include the affected version or commit, the steps to reproduce, and the impact. Use synthetic data only; never send real documents, personal data or keys. You will get an acknowledgement and, once the issue is confirmed, a fix and an advisory. Credit is given unless you ask otherwise.

## Supported versions

Only the latest release receives security fixes while the project is below v1.

## Scope

In scope: the service, the ceremony, the `verify` library and CLI, the evidence format, and the Go client. Examples include:

- ways to make a tampered package or PDF pass verification;
- signing without the emailed code;
- getting another application's data;
- weaknesses in key handling.

The guarantees Inkless claims are listed in [docs/threat-model.md](docs/threat-model.md). The residual risks listed there are known limits, not vulnerabilities.
