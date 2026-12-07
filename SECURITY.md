# Security Policy

## Supported versions

| Version | Supported |
|---|---|
| 0.8.x | Yes |
| < 0.8 | No |

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's **private vulnerability reporting**:
open this repository's **Security** tab and choose **Report a vulnerability**.
Don't open a public issue for a security problem.

Please include what you found, the affected file or endpoint, steps to reproduce, and the impact you expect.

You'll get a response within **7 days**. Once a fix is ready, it is released as a new 0.8.x version and the
reporter is credited in the CHANGELOG unless they prefer not to be.

## Scope

In scope: the scanners (`pqc_scan.py`, `repo_cbom_scan.py`, `aws_pqc_scan.py`), the web app (`app.py`, including its
SSRF, rate-limit and upload protections), report generation and the GitHub Actions gate.

Ciphermap is a read-only assessment tool. Results it produces about third-party systems are not vulnerability
reports about Ciphermap.
