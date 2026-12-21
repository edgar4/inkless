# Report a security issue

## Send a private report

Report vulnerabilities privately through GitHub: **Security → Report a vulnerability** on [github.com/edgar4/inkless](https://github.com/edgar4/inkless/security/advisories/new). Do not open a public issue.

Include the affected version or commit, the steps to reproduce, and the impact. Use made-up examples. Never send real documents, personal details or keys.

## When to expect a reply

| Step | Target |
|---|---|
| Acknowledgement | within 3 working days |
| Assessment and severity | within 10 working days |
| Fix for high or critical issues | within 30 days of confirmation |
| Advisory and credit | when the fix is released, unless you ask not to be credited |

Volunteers maintain Inkless. These times are targets. If we need longer, we’ll tell you why. Please allow up to 90 days before public disclosure, or less once a fix is released.

## Supported versions

| Version | Security fixes |
|---|---|
| Latest `v0.x` release | yes |
| Older `v0.x` releases and release candidates | no; upgrade |

## What to report

We cover the server, signing pages, Go client, evidence format, `verify` library and command line. Please tell us if someone can do any of the following.

- Change a PDF or evidence package and still pass verification.
- Skip a required email code or sign without a valid session.
- Access another app's data.
- Use a signing key without permission.

Check [what Inkless protects and its known limits](docs/threat-model.md). A known limitation by itself isn't a vulnerability.
