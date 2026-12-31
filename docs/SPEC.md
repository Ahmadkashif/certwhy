# Spec

**User:** a developer or administrator whose certificate is refused and who does not know the standards.

## Acceptance criteria

1. For a refused certificate it names the broken rule, the standard and section, the certificate and field, and a fix.
2. It finds a good chain when there is one, even among expired, looping or lookalike certificates, and ends in a short time when there is none.
3. A changed certificate is never accepted. Signatures are checked by a trusted library.
4. Reasons that stop any careful program come before rules that many programs do not enforce, and the two are told apart.
5. The command line checks files and live sites, exports JSON, has exit codes that a build can use, and shows OpenSSL's answer.
6. On cases not used while building, its answers are compared with the suite's and with OpenSSL's.

## Out of scope

Replacing a program's own check, online status, public logs, browsers' block lists, and mail or code signing certificates.
