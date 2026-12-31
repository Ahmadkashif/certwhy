# certwhy

When a program refuses a website's certificate, the ID card that proves who runs the site, it often says only something like "unable to get local issuer certificate". certwhy names the broken rule, where it is written, which certificate and field broke it, and what to change.

It follows fixed rules. No model is used. It explains a refusal and never replaces the check that your browser or program makes.

![The demo page: a website's card, the missing card that should vouch for it, and the reason in plain words](demo/screenshot.png)

## Quick start

```sh
uv run certwhy demo                                   # offline, writes demo/index.html
uv run certwhy site example.com                       # fetch a site's certificates and check them
uv run certwhy check server.pem --chain chain.pem --name example.com
uv run certwhy check server.pem --roots my-ca.pem --name db.internal --private
```

```
REFUSED    A certificate in the middle is missing
Chain:     cryptography.io  <-  ?

1. A certificate in the middle is missing
   In the server's own certificate, field issuer: It was issued by "R3", and no such certificate
   was given. The certificate says where to get it: http://r3.i.lencr.org/
   To fix: Send the missing certificate together with the server's own. Most issuers offer it as
   the chain or bundle file.
   Rule: RFC 5280, section 6.1  https://www.rfc-editor.org/rfc/rfc5280#section-6.1

OpenSSL 3.0.13 30 Jan 2024 says: unable to get local issuer certificate
```

Use `--private` for certificates from your own issuer, so that rules for public websites are left out. The exit code is 0 when no rule is broken, 1 when one is, and 2 on an error. `--json` prints everything.

## How it works

1. **Read.** A small strict reader takes each certificate apart and keeps faults instead of stopping at them.
2. **Build the chain.** It tries every way from the site's certificate up to one that you trust. If none works, it says where the best one stopped.
3. **Check signatures.** The [cryptography](https://cryptography.io) library does all the sums. This project has no cryptography of its own.
4. **Apply the rules.** These come from [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280), [RFC 9525](https://www.rfc-editor.org/rfc/rfc9525) and a few smaller standards, and for public websites from the [CA/Browser Forum rules](https://cabforum.org/working-groups/server/baseline-requirements/requirements/), version 2.3.2.
5. **Sort the reasons.** What makes any careful program refuse comes first. Then come rules for issuers that many programs do not enforce, marked as such.
6. **Compare.** If OpenSSL is installed, its own answer is shown next to it.

## Measured results

The test cases are from [x509-limbo](https://github.com/C2SP/x509-limbo), a public suite in which each case says whether the certificate should pass. The cases were halved by a hash of their names. The rules were written with one half, then frozen (`study/rules.sha256`), and the other half was scored once.

The set-aside half, 120 cases:

| | Right answer | Wrongly accepted | Wrongly refused |
|---|---|---|---|
| **certwhy** | **107 (89%)** | 2 | 11 |
| OpenSSL 3.0.13, strict mode | 89 (74%) | 25 | 6 |
| Always refuse | 82 (68%) | 0 | 38 |

certwhy refuses good cases more often than OpenSSL does. Part of its lead is by design: OpenSSL does not claim to apply the rules for public websites, and certwhy does.

**Does it give the right reason?** For 31 of the set-aside cases that should fail, the suite's own text names a section of a standard. The first reason that certwhy gives comes from that section, or one inside or around it, in 23 of 31. Counting all its reasons, 25 of 31. Three of the misses are a flaw in the count: the "section" picked up there is really the number of an unknown extension, and certwhy did name that extension.

**The 13 wrong answers:**

- 7 break the rule that the common name must be one of the listed names. The suite tests that rule in some cases and breaks it by accident in others. One of the 7 also lists a kind of name that websites may not have.
- 3 pass under the general standard but break the rules for public websites, such as a CA certificate used as a site's own.
- 1 is a real site, fastly.com, whose old root has serial number zero. After scoring I turned this into a remark. The table still shows the frozen score.
- 2 are built to exhaust a program with thousands of names. The suite wants them refused. certwhy reads them and finds no broken rule.

**One repetitive family is kept apart.** BetterTLS adds 9,572 generated cases about chains and name limits. On its set-aside half, 4,749 cases, certwhy is right in all of them and OpenSSL in 4,666. These run in `--private` mode, because the made-up issuer breaks website rules throughout. I chose that after seeing the other half.

**Damage test.** I changed one random byte in 6,000 rounds on cases that pass. When the changed certificate was part of the chain, it was refused every time (4,116 rounds).

**Ordinary sites.** Eight well-known public sites were fetched on 2026-12-31, and all eight passed with no false alarm.

## Limits

- "No broken rule was found" is not a promise that a certificate is safe. If your program refuses and certwhy does not, trust the refusal.
- It does not check public logs (certificate transparency), browsers' own lists of blocked issuers, or online status (OCSP). It checks a cancelled list only if you pass one with `--crl`.
- Names such as `*.co.uk` are judged with the public suffix list if your system has a copy, or with `--suffix-list FILE`. Without it, only names such as `*.com` are caught. The study used the list of 2026-12-23.
- Delta lists and lists signed by a separate issuer are not supported.
- I had seen OpenSSL's total score on the whole suite, and some case names, before splitting it. The suite is public, so knowledge of it may have shaped the rules in ways that I can't measure.

## Reproduce

```sh
python scripts/fetch.py                        # 42 MB, into data/
uv run python scripts/study.py held_out        # also: design, bettertls_design, bettertls_held_out
uv run pytest
```

Sources and licences: [DATA_LICENSES.md](DATA_LICENSES.md). The code is MIT.
