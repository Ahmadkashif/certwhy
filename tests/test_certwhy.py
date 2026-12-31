import json
import socket
import ssl
import threading
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID as Use
from cryptography.x509.oid import NameOID

from certwhy import names, openssl
from certwhy.cli import main
from certwhy.path import Options, explain_files
from certwhy.rules import RULES

ROOT = Path(__file__).resolve().parent.parent
NOW = datetime(2026, 1, 15, tzinfo=timezone.utc)
KEYS = {n: ec.generate_private_key(ec.SECP256R1()) for n in ("root", "mid", "mid2", "leaf", "other")}


def usage(**on):
    names_ = ["digital_signature", "content_commitment", "key_encipherment", "data_encipherment", "key_agreement",
              "key_cert_sign", "crl_sign", "encipher_only", "decipher_only"]
    return x509.KeyUsage(**{n: on.get(n, False) for n in names_})


def make(name, issuer, ca=False, key=None, signer=None, sans=(x509.DNSName("shop.example"),), start=NOW - timedelta(days=10),
         end=NOW + timedelta(days=60), depth=None, extra=(), drop=(), eku=(Use.SERVER_AUTH,), use=None, serial=None, cn=None):
    """A certificate that keeps every rule, unless told otherwise."""
    key, signer = key or KEYS[name], signer or KEYS[issuer]
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn or name)]) if ca or cn else x509.Name([])
    b = (x509.CertificateBuilder().subject_name(subject)
         .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .public_key(key.public_key()).serial_number(serial or x509.random_serial_number()).not_valid_before(start).not_valid_after(end))
    parts = {"ski": (x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False),
             "aki": (x509.AuthorityKeyIdentifier.from_issuer_public_key(signer.public_key()), False)}
    if ca:
        parts["basic"] = (x509.BasicConstraints(True, depth), True)
        parts["use"] = (use or usage(key_cert_sign=True, crl_sign=True), True)
    else:
        parts["use"] = (use or usage(digital_signature=True), True)
        parts["eku"] = (x509.ExtendedKeyUsage(list(eku)), False)
        parts["san"] = (x509.SubjectAlternativeName(list(sans)), not cn)
    for label, part in {**parts, **dict(extra)}.items():
        if label not in drop:
            b = b.add_extension(part[0], critical=part[1])
    return b.sign(signer, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode()


ROOT_CA = make("root", "root", ca=True)
MID = make("mid", "root", ca=True)


def ask(leaf, middle=(MID,), roots=(ROOT_CA,), name="shop.example", **options):
    form = "ip" if name and name[0].isdigit() else "dns"
    return explain_files(leaf, list(middle), list(roots), Options(now=options.pop("now", NOW), names=[(form, name)] if name else [], **options))


def rules(answer):
    return [f.rule for f in answer.reasons]


def test_good_chain_is_accepted():
    answer = ask(make("leaf", "mid"))
    assert answer.accepted and rules(answer) == [] and len(answer.path) == 3


@pytest.mark.parametrize("rule, build", [
    ("expired", lambda: ask(make("leaf", "mid", end=NOW - timedelta(seconds=1)))),
    ("not-yet", lambda: ask(make("leaf", "mid", start=NOW + timedelta(seconds=1)))),
    ("name-mismatch", lambda: ask(make("leaf", "mid"), name="www.shop.example")),
    ("name-mismatch", lambda: ask(make("leaf", "mid", sans=[x509.DNSName("192.0.2.1")]), name="192.0.2.1")),
    ("no-names", lambda: ask(make("leaf", "mid", cn="shop.example", drop=["san"]))),
    ("wrong-purpose", lambda: ask(make("leaf", "mid", eku=[Use.CLIENT_AUTH]))),
    ("issuer-missing", lambda: ask(make("leaf", "mid"), middle=())),
    ("not-trusted", lambda: ask(make("leaf", "mid"), middle=(MID, ROOT_CA), roots=())),
    ("bad-signature", lambda: ask(make("leaf", "mid", signer=KEYS["other"]))),
    ("ca-without-basic", lambda: ask(make("leaf", "mid"), middle=(make("mid", "root", ca=True, drop=["basic"]),))),
    ("not-a-ca", lambda: ask(make("leaf", "mid"), middle=(make("mid", "root", ca=True, extra={"basic": (x509.BasicConstraints(False, None), True)}.items()),))),
    ("ca-key-use", lambda: ask(make("leaf", "mid"), middle=(make("mid", "root", ca=True, use=usage(crl_sign=True)),))),
    ("too-deep", lambda: ask(make("leaf", "mid2"), middle=(make("mid2", "mid", ca=True), make("mid", "root", ca=True, depth=0)))),
    ("too-many-steps", lambda: ask(make("leaf", "mid"), max_depth=0)),
    ("ski-missing", lambda: ask(make("leaf", "mid", drop=["aki"], extra={"aki2": (x509.AuthorityKeyIdentifier.from_issuer_public_key(KEYS["mid"].public_key()), False)}.items()), middle=(make("mid", "root", ca=True, drop=["ski"]),))),
    ("aki-missing", lambda: ask(make("leaf", "mid", drop=["aki"]))),
    ("aki-critical", lambda: ask(make("leaf", "mid", extra={"aki": (x509.AuthorityKeyIdentifier.from_issuer_public_key(KEYS["mid"].public_key()), True)}.items()))),
    ("unknown-critical", lambda: ask(make("leaf", "mid", extra={"odd": (x509.UnrecognizedExtension(x509.ObjectIdentifier("1.2.3.4"), b"\x05\x00"), True)}.items()))),
    ("precertificate", lambda: ask(make("leaf", "mid", extra={"odd": (x509.PrecertPoison(), True)}.items()))),
    ("web-cn", lambda: ask(make("leaf", "mid", cn="old.example"))),
    ("web-wildcard", lambda: ask(make("leaf", "mid", sans=[x509.DNSName("*.example")]), name="shop.example")),
    ("web-purpose-missing", lambda: ask(make("leaf", "mid", drop=["eku"]))),
    ("web-weak-key", lambda: ask(make("leaf", "mid", key=rsa.generate_private_key(65537, 1024)))),
    ("key-use-ec", lambda: ask(make("leaf", "mid", use=usage(digital_signature=True, key_encipherment=True)))),
    ("sign-without-ca", lambda: ask(make("leaf", "mid", use=usage(digital_signature=True, key_cert_sign=True)))),
])
def test_each_fault_is_named_first(rule, build):
    answer = build()
    assert not answer.accepted
    assert rules(answer)[0] == rule, rules(answer)


def test_end_date_counts_to_the_last_second():
    leaf = make("leaf", "mid", end=NOW)
    assert ask(leaf, now=NOW + timedelta(milliseconds=5)).accepted
    assert not ask(leaf, now=NOW + timedelta(seconds=1)).accepted


def limits(permitted=None, excluded=None):
    return make("mid", "root", ca=True, extra={"nc": (x509.NameConstraints(permitted, excluded), True)}.items())


DNS, MAIL, URI, IP = x509.DNSName, x509.RFC822Name, x509.UniformResourceIdentifier, x509.IPAddress


@pytest.mark.parametrize("allowed, banned, sans, ok", [
    ([DNS("shop.example")], None, [DNS("shop.example")], True),
    ([DNS("example")], None, [DNS("shop.example")], True),
    ([DNS("hop.example")], None, [DNS("shop.example")], False),  # ends alike, but is not below it
    ([DNS("other.example")], None, [DNS("shop.example")], False),
    (None, [DNS("bad.example")], [DNS("shop.example"), DNS("x.bad.example")], False),
    ([DNS("shop.example")], [DNS("shop.example")], [DNS("shop.example")], False),
    ([IP(ip_network("192.0.2.0/24"))], None, [DNS("shop.example")], True),  # another kind of name
    ([IP(ip_network("192.0.2.0/24"))], None, [DNS("shop.example"), IP(ip_address("198.51.100.1"))], False),
])
def test_name_limits(allowed, banned, sans, ok):
    answer = ask(make("leaf", "mid", sans=sans), middle=(limits(allowed, banned),))
    assert answer.accepted == ok
    assert ok or rules(answer)[0] == "name-forbidden"


@pytest.mark.parametrize("form, limit, value, exclude, want", [
    ("dns", "foo.example.com", "*.example.com", False, False),
    ("dns", "foo.example.com", "*.example.com", True, True),  # the star may stand for foo
    ("email", "example.com", "a@example.com", False, True),
    ("email", "example.com", "a@sub.example.com", False, False),
    ("email", ".example.com", "a@example.com", False, False),
    ("email", ".example.com", "a@sub.example.com", False, True),
    ("email", "**@example.com", "*@example.com", False, False),
    ("uri", "example.com", "https://example.com/x", False, True),
    ("uri", "example.com", "https://sub.example.com/x", False, False),
    ("uri", ".example.com", "https://192.0.2.1/", False, None),  # cannot be told, so it is refused
])
def test_limit_rules_from_the_standard(form, limit, value, exclude, want):
    assert names.covers(form, limit, value, exclude) is want


@pytest.mark.parametrize("pattern, host, want", [
    ("*.example.com", "a.example.com", True), ("*.example.com", "a.b.example.com", False), ("*.example.com", "example.com", False),
    ("a*.example.com", "ab.example.com", False), ("a.*.com", "a.b.com", False), ("EXAMPLE.com", "example.COM", True),
    ("example.com", "example.com.evil.test", False),
])
def test_stars(pattern, host, want):
    assert names.host_matches(pattern, host) is want


def test_suffix_list_uses_the_official_part_only(tmp_path):
    file = tmp_path / "list.dat"
    file.write_text("// ===BEGIN ICANN DOMAINS===\nco.uk\n*.ck\n!www.ck\n// ===END ICANN DOMAINS===\nhost.test\n")
    s = names.Suffixes(file)
    assert [s.is_suffix(n) for n in ("co.uk", "a.ck", "www.ck", "host.test", "example.co.uk")] == [True, True, False, False, False]


def crl(serials=(), signer="mid", issuer="mid", next_=NOW + timedelta(days=5), number=True, twice=False):
    b = (x509.CertificateRevocationListBuilder().issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
         .last_update(NOW - timedelta(days=1)).next_update(next_)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(KEYS[signer].public_key()), False))
    if number:
        b = b.add_extension(x509.CRLNumber(1), False)
    for s in serials:
        b = b.add_revoked_certificate(x509.RevokedCertificateBuilder().serial_number(s).revocation_date(NOW + timedelta(days=1)).build())
    return b.sign(KEYS[signer], hashes.SHA256()).public_bytes(serialization.Encoding.PEM)


@pytest.mark.parametrize("listing, want", [
    (lambda: crl([99]), []), (lambda: crl([7]), ["revoked"]), (lambda: crl([7], issuer="other", signer="other"), []),
    (lambda: crl([7], signer="other"), ["list-signature"]), (lambda: crl(next_=NOW - timedelta(hours=1)), ["list-old"]),
    (lambda: crl(number=False), ["list-number"]), (lambda: crl([5, 5]), ["list-form"]),
])
def test_cancelled_lists(listing, want):
    answer = explain_files(make("leaf", "mid", serial=7), [MID], [ROOT_CA], Options(now=NOW, names=[("dns", "shop.example")]), [listing()])
    assert rules(answer) == want


def test_finds_a_good_way_round_an_expired_one():
    old = make("mid", "root", ca=True, end=NOW - timedelta(days=1))
    assert ask(make("leaf", "mid"), middle=(old, MID)).accepted


def test_loops_and_many_lookalikes_end():
    a = make("mid", "mid2", ca=True)
    b = make("mid2", "mid", ca=True)
    assert not ask(make("leaf", "mid"), middle=(a, b)).accepted
    many = [make("mid", "mid", ca=True, serial=n + 1) for n in range(60)]
    assert not ask(make("leaf", "mid"), middle=many).accepted


def test_private_mode_leaves_out_website_rules_only():
    leaf = make("leaf", "mid", cn="old.example", drop=["eku"])
    assert set(rules(ask(leaf))) == {"web-cn", "web-purpose-missing"}
    assert ask(leaf, web=False).accepted
    assert not ask(leaf, web=False, name="else.example").accepted


def test_no_changed_byte_in_a_used_certificate_is_accepted():
    import base64
    import random
    draw = random.Random(3)
    good = base64.b64decode("".join(make("leaf", "mid").split("-----")[2].split()))
    for _ in range(400):
        bad = bytearray(good)
        bad[draw.randrange(len(bad))] ^= draw.randrange(1, 256)
        answer = explain_files(bytes(bad), [MID], [ROOT_CA], Options(now=NOW, names=[("dns", "shop.example")]))
        assert not answer.accepted


def test_every_rule_has_a_source_and_a_fix():
    for name, rule in RULES.items():
        assert rule.kind in ("stop", "form", "note") and rule.link.startswith("https://") and rule.section[0].isdigit(), name
        assert rule.fix.endswith(".") and len(rule.title) > 10, name


def test_command_line(tmp_path, capsys):
    for file, text in (("s.pem", make("leaf", "mid")), ("c.pem", MID), ("r.pem", ROOT_CA)):
        (tmp_path / file).write_text(text)
    base = ["check", str(tmp_path / "s.pem"), "--roots", str(tmp_path / "r.pem"), "--at", "2026-01-15", "--name", "shop.example"]
    assert main([*base, "--chain", str(tmp_path / "c.pem")]) == 0
    assert "ACCEPTED" in capsys.readouterr().out
    assert main([*base, "--json"]) == 1
    got = json.loads(capsys.readouterr().out)
    assert got["findings"][0]["rule"] == "issuer-missing" and got["findings"][0]["source"] == "RFC 5280 6.1"
    assert main(["check", str(tmp_path / "none.pem")]) == 2
    assert main([*base[:-1], "shop.example", "--at", "soon"]) == 2
    (tmp_path / "junk.pem").write_text("hello")
    assert main(["check", str(tmp_path / "junk.pem"), *base[2:]]) == 1


@pytest.mark.skipif(openssl.shutil.which("openssl") is None, reason="needs the OpenSSL program")
def test_shows_where_openssl_differs(tmp_path, capsys):
    for file, text in (("s.pem", make("leaf", "mid", cn="old.example")), ("c.pem", MID), ("r.pem", ROOT_CA)):
        (tmp_path / file).write_text(text)
    assert main(["check", str(tmp_path / "s.pem"), "--chain", str(tmp_path / "c.pem"), "--roots", str(tmp_path / "r.pem"),
                 "--at", "2026-01-15", "--name", "shop.example"]) == 1
    out = capsys.readouterr().out
    assert "BREAKS A RULE" in out and "It accepts this certificate. Other programs may not." in out


def test_site_reads_the_chain_a_server_sends(tmp_path, capsys):
    now = datetime.now(timezone.utc)
    span = {"start": now - timedelta(days=1), "end": now + timedelta(days=30)}
    (tmp_path / "s.pem").write_text(make("leaf", "mid", sans=[DNS("localhost")], **span) + make("mid", "root", ca=True, **span))
    (tmp_path / "r.pem").write_text(make("root", "root", ca=True, **span))
    (tmp_path / "k.pem").write_bytes(KEYS["leaf"].private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "s.pem", tmp_path / "k.pem")
    with socket.create_server(("localhost", 0)) as server:
        def serve():
            raw, _ = server.accept()
            with context.wrap_socket(raw, server_side=True) as tls:
                tls.recv(1)
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        code = main(["site", f"localhost:{server.getsockname()[1]}", "--roots", str(tmp_path / "r.pem"), "--no-openssl"])
        thread.join(5)
    assert code == 0, capsys.readouterr().out


EXAMPLES = json.loads((ROOT / "examples/examples.json").read_text())
FIRST = {"missing-middle": "issuer-missing", "wrong-name": "name-mismatch", "no-names": "no-names", "expired-root": "expired",
         "forbidden-name": "name-forbidden", "too-deep": "too-deep", "cancelled": "revoked", "wrong-purpose": "wrong-purpose", "real-site": None}


def test_demo_names_the_right_reason_for_each_example(tmp_path, capsys):
    from certwhy.demo import view
    for about in EXAMPLES:
        answer, _, _ = view(ROOT / "examples", about)
        assert (rules(answer) or [None])[0] == FIRST[about["folder"]], about["folder"]
    assert main(["demo", "--out", str(tmp_path / "page.html")]) == 0
    page = (tmp_path / "page.html").read_text()
    assert "8 of 9 refused" in capsys.readouterr().out
    assert "src=" not in page and "@import" not in page and "PRIVATE KEY" not in page
