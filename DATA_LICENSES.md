# Data and licences

| Data | Source | Licence, as written there | Fetched | In this repo |
|---|---|---|---|---|
| x509-limbo, 9,810 certificate test cases | https://github.com/C2SP/x509-limbo, file `limbo.json`, by direct download | "This repository and the Limbo testsuite are licensed under the Apache License" (`README.md`), with "Apache License Version 2.0, January 2004" (`LICENSE`) | 2026-12-31 | Nine cases, in `examples/`, with the licence text. Changed: split into files, and without their private keys. The rest is not included. `study/` holds case names and scores |
| RFC 5280, 6962, 8410, 8813, 9295, 9525, 9881 | https://www.rfc-editor.org | IETF Trust terms | 2026-12-31 | No. Section numbers are cited and the rules are in new words |
| CA/Browser Forum TLS Baseline Requirements 2.3.2 | https://github.com/cabforum/servercert, file `docs/BR.md` | "This work is licensed under the Creative Commons Attribution 4.0 International license." Copyright 2026 CA/Browser Forum | 2026-12-31 | No. Section numbers are cited and the rules are in new words |
| Public suffix list, version 2026-12-23 | https://publicsuffix.org/list/public_suffix_list.dat | "subject to the terms of the Mozilla Public License, v. 2.0" | 2026-12-31 | No. Used for the study only |

The example certificate of cryptography.io is a real, public and expired one, taken from the suite.

The MIT licence in `LICENSE` covers the code only, not the files in `examples/`.
