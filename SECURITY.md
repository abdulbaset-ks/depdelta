# Security policy

## Reporting a vulnerability

Please do not open a public issue for security problems in depdelta itself.
Report them privately through GitHub:
[Report a vulnerability](https://github.com/abdulbaset-ks/depdelta/security/advisories/new).

You should get a reply within a week. Please include steps to reproduce and the
version you tested.

## Scope

depdelta reads lockfiles, which may come from untrusted pull requests, and
posts Markdown built from third-party advisory text. Problems such as a crafted
lockfile crashing or hanging depdelta, or advisory text injecting content into a
pull request comment, are in scope.

Vulnerabilities in the packages depdelta reports on belong to those packages
and their advisory databases, not here.
