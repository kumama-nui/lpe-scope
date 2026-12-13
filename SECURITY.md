# Security policy

## Scope

LPE-Scope is a local, read-only reconnaissance helper for systems the operator owns or is explicitly authorized to assess. It does not include exploit or payload code.

Please do not submit real target data, credentials, exam material, or customer reports in a public issue. Reproduce a bug with synthetic data and remove identifying information.

## Reporting a vulnerability

Use GitHub's private vulnerability reporting feature when it is available for this repository. Include the affected version, operating system, a minimal synthetic reproduction, impact, and a proposed mitigation if known.

Particularly useful reports include:

- a path that causes unintended state change or remote access
- a secret-redaction bypass using synthetic input
- HTML/terminal injection caused by collected metadata
- unsafe path handling or following an unexpected reparse/symlink target
- a false high-confidence result that could cause an operator to act on the wrong object

Do not test a report against a system without permission.
