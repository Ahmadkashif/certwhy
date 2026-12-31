"""Copy a few cases of the design half into examples/, without their private keys."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PICK = {
    "missing-middle": ("webpki::cryptographydotio-chain-missing-intermediate", "The server forgot a file"),
    "wrong-name": ("webpki::san::wildcard-match-across-labels-san", "A star that reaches too far"),
    "no-names": ("webpki::san::no-san", "Only the old common name"),
    "expired-root": ("rfc5280::validity::expired-root", "The root ran out"),
    "forbidden-name": ("rfc5280::nc::permitted-dns-mismatch", "Issued outside its area"),
    "too-deep": ("pathlen::intermediate-violates-pathlen-0", "One issuer too many"),
    "cancelled": ("rfc5280::crl::revocation-date-in-future", "Cancelled by its issuer"),
    "wrong-purpose": ("rfc5280::eku::ee-wrong-eku", "Made for something else"),
    "real-site": ("webpki::cryptographydotio-chain", "A real site that passes"),
}
suite = {c["id"]: c for c in json.loads((ROOT / "data/limbo.json").read_text())["testcases"]}
allowed = set(json.loads((ROOT / "scripts/split.json").read_text())["design"])
about = []
for name, (case_id, title) in PICK.items():
    assert case_id in allowed
    case = suite[case_id]
    folder = ROOT / "examples" / name
    folder.mkdir(parents=True, exist_ok=True)
    files = {"server.pem": [case["peer_certificate"]], "chain.pem": case["untrusted_intermediates"],
             "roots.pem": case["trusted_certs"], "list.pem": case["crls"]}
    for file, blocks in files.items():
        if blocks:
            (folder / file).write_text("".join(b.strip() + "\n" for b in blocks))
    # asking for the listed name leaves the issuer's limit as the only fault
    site = "not-example.com" if name == "forbidden-name" else case["expected_peer_name"]["value"]
    about.append({"folder": name, "title": title, "case": case_id, "site": site,
                  "at": case["validation_time"], "expected": case["expected_result"]})
(ROOT / "examples/examples.json").write_text(json.dumps(about, indent=1) + "\n")
print(len(about), "examples")
