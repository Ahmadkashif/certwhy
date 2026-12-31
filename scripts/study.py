"""Score certwhy and OpenSSL on x509-limbo. Usage: study.py design|held_out|bettertls_design|bettertls_held_out"""
import collections
import hashlib
import json
import re
import subprocess
import sys
import tempfile
from datetime import datetime
from pathlib import Path

from certwhy.names import Suffixes
from certwhy.path import Options, explain_files

ROOT = Path(__file__).resolve().parent.parent
SUFFIXES = Suffixes(ROOT / "data/rules/psl.dat")
FORM = {"DNS": "dns", "IP": "ip", "RFC822": "email"}


def moment(case):
    return datetime.fromisoformat(case["validation_time"]) if case["validation_time"] else None


def ours(case):
    wanted = [case["expected_peer_name"]] if case["expected_peer_name"] else case["expected_peer_names"]
    options = Options(
        now=moment(case), names=[(FORM[n["kind"]], n["value"]) for n in wanted],
        purpose="client" if case["validation_kind"] == "CLIENT" else "server",
        # the suite marks cases that the two sets of rules answer differently
        # BetterTLS tests chains and name limits with a made-up private issuer, not website rules
        web="rfc5280-incompatible-with-webpki" not in case["features"] and not case["id"].startswith("bettertls::"),
        max_depth=case["max_chain_depth"], key_usage=frozenset(case["key_usage"]), suffixes=SUFFIXES)
    return explain_files(case["peer_certificate"], case["untrusted_intermediates"], case["trusted_certs"], options, case["crls"])


def openssl(case, folder):
    def put(name, items):
        (folder / name).write_text("\n".join(items))
        return str(folder / name)
    cmd = ["openssl", "verify", "-x509_strict", "-purpose", "sslserver" if case["validation_kind"] == "SERVER" else "sslclient",
           "-CAfile", put("roots", case["trusted_certs"])]
    if case["untrusted_intermediates"]:
        cmd += ["-untrusted", put("middle", case["untrusted_intermediates"])]
    if case["crls"]:
        cmd += ["-CRLfile", put("crls", case["crls"]), "-crl_check"]
    if case["max_chain_depth"] is not None:
        cmd += ["-verify_depth", str(case["max_chain_depth"])]
    if moment(case):
        cmd += ["-attime", str(int(moment(case).timestamp()))]
    name = case["expected_peer_name"]
    if name:
        cmd += ["-verify_ip" if name["kind"] == "IP" else "-verify_hostname", name["value"]]
    run = subprocess.run([*cmd, put("leaf", [case["peer_certificate"]])], capture_output=True, text=True, timeout=20)
    found = re.search(r"error (\d+) at \d+ depth lookup: (.*)", run.stdout + run.stderr)
    return run.returncode == 0, found.group(2) if found else ""


def cited(case):
    """The rule sections that the case's own description names."""
    text = re.sub(r"```.*?```|<[^>]*>", " ", case["description"], flags=re.S)
    found = set(re.findall(r"\b(\d+(?:\.\d+){2,})\b", text))
    return {s for s in found if not re.fullmatch(r"\d+\.\d+\.\d+\.\d+", s) or s.startswith(("4.2.1", "4.1", "7.1", "5.", "6."))}


# RFC 9525 replaced RFC 6125, which the suite still cites for matching names
NEWER = {"6.4.1": "6.3", "6.4.2": "6.3", "6.4.3": "6.3", "6.4.4": "6.3"}


def near(a, b):
    b = NEWER.get(b, b)
    return a == b or a.startswith(b + ".") or b.startswith(a + ".")


def main(part):
    suite = json.loads((ROOT / "data/limbo.json").read_text())["testcases"]
    if part.startswith("bettertls"):
        # one repetitive family of 9,572 cases, halved by the same hash
        half = part.endswith("held_out")
        wanted = {c["id"] for c in suite if c["id"].startswith("bettertls::")
                  and int(hashlib.sha256(c["id"].encode()).hexdigest(), 16) % 2 == half}
    else:
        wanted = set(json.loads((ROOT / "scripts/split.json").read_text())[part])
    count, rows, sections = collections.Counter(), [], collections.Counter()
    with tempfile.TemporaryDirectory() as tmp:
        for case in suite:
            if case["id"] not in wanted:
                continue
            good = case["expected_result"] == "SUCCESS"
            answer = ours(case)
            theirs, message = openssl(case, Path(tmp))
            count["cases"] += 1
            count["should pass" if good else "should fail"] += 1
            for who, said in (("certwhy", answer.accepted), ("certwhy, hard stops only", not answer.stopped), ("openssl", theirs)):
                count[f"{who} right"] += said == good
                count[f"{who} wrongly accepted"] += said and not good
                count[f"{who} wrongly refused"] += good and not said
            row = {"id": case["id"], "expected": "pass" if good else "fail", "certwhy": "pass" if answer.accepted else "fail",
                   "openssl": "pass" if theirs else "fail", "openssl says": message,
                   "reasons": [f"{f.rule} ({f.info.source} {f.info.section}): {f.detail}" for f in answer.reasons]}
            refs = cited(case)
            if not good and not answer.accepted and refs:
                sections["cases with a cited section"] += 1
                hit = [any(near(f.info.section, s) for s in refs) for f in answer.reasons]
                sections["first reason is in a cited section"] += hit[0]
                sections["any reason is in a cited section"] += any(hit)
                row["cited"], row["first"] = sorted(refs), hit[0]
            if not part.startswith("bettertls") or row["expected"] != row["certwhy"]:
                rows.append(row)
    out = {"part": part, "score": dict(count), "reason": dict(sections), "rows": rows}
    (ROOT / f"study/{part}.json").write_text(json.dumps(out, indent=1) + "\n")
    print(json.dumps({k: out[k] for k in ("part", "score", "reason")}, indent=1))
    return rows


if __name__ == "__main__":
    for row in main(sys.argv[1]):
        if row["expected"] != row["certwhy"] or row.get("first") is False:
            print(row["expected"], row["certwhy"], row["id"], "| cites", row.get("cited"), "|", row["reasons"][:3])
