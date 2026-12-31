"""The command line."""
import argparse
import ipaddress
import json
import socket
import ssl
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path

from . import openssl
from .cert import load
from .names import Suffixes
from .path import Options, explain_files

SYSTEM_ROOTS = ["/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"]


class Trouble(Exception):
    """Something the user can put right."""


def read(path):
    try:
        return Path(path).read_bytes()
    except OSError as error:
        raise Trouble(f"cannot read {path}: {error.strerror}") from None


def system_roots():
    for path in [ssl.get_default_verify_paths().cafile, *SYSTEM_ROOTS]:
        if path and Path(path).is_file():
            return path
    raise Trouble("no trusted set was found on this machine. Give one with --roots FILE")


def name_pair(text):
    try:
        return "ip", str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if "@" in text:
        return "email", text
    try:
        return "dns", text.encode("idna").decode() if not text.isascii() else text
    except UnicodeError:
        raise Trouble(f"not a name: {text}") from None


def moment(text):
    try:
        when = datetime.fromisoformat(text)
    except ValueError:
        raise Trouble(f"not a date: {text}. Write it like 2026-12-31 or 2026-12-31T12:00:00Z") from None
    return when if when.tzinfo else when.replace(tzinfo=timezone.utc)


def pem(data):
    """OpenSSL wants text files."""
    if b"-----BEGIN" in data:
        return data.decode("latin-1")
    return ssl.DER_cert_to_PEM_cert(data)


def fetch(host, port):
    """The certificates that a site sends, in its own order. Nothing is trusted here."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        is_ip = name_pair(host)[0] == "ip"
        with socket.create_connection((host, port), timeout=15) as raw, \
                context.wrap_socket(raw, server_hostname=None if is_ip else host) as tls:
            if hasattr(tls, "get_unverified_chain"):  # Python 3.13 and later
                return list(tls.get_unverified_chain())
            return [ssl.PEM_cert_to_DER_cert(c.public_bytes()) for c in tls._sslobj.get_unverified_chain()]
    except (OSError, ssl.SSLError) as error:
        raise Trouble(f"cannot connect to {host}:{port}: {error}") from None


def text(answer, theirs=None):
    out = []
    if answer.accepted:
        out.append("ACCEPTED   no broken rule was found")
    elif answer.stopped:
        out.append("REFUSED    " + answer.reasons[0].info.title)
    else:
        out.append("BREAKS A RULE, though many programs let it pass    " + answer.reasons[0].info.title)
    if answer.path:
        out.append("Chain:     " + "  <-  ".join(str(c.subject) for c in answer.path) + ("" if answer.complete else "  <-  ?"))
    for n, f in enumerate(answer.reasons, 1):
        r = f.info
        out += ["", f"{n}. {r.title}" + ("" if f.kind == "stop" else "  (many programs let this pass)"),
                *textwrap.wrap(f"In {f.where}{', field ' + f.field if f.field else ''}: {f.detail}", 96, initial_indent="   ", subsequent_indent="   ", break_long_words=False, break_on_hyphens=False),
                *textwrap.wrap(f"To fix: {r.fix}", 96, initial_indent="   ", subsequent_indent="   ", break_on_hyphens=False),
                f"   Rule: {r.source}, section {r.section}  {r.link}"]
    if answer.notes:
        out += ["", "Worth knowing:"]
        for f in answer.notes:
            out += textwrap.wrap(f"{f.info.title}. {f.detail} ({f.where})", 96, initial_indent=" - ", subsequent_indent="   ", break_on_hyphens=False)
    if theirs:
        out += ["", f"{theirs['version']} says: " + ("OK" if theirs["accepted"] else theirs["message"])]
        if theirs["accepted"] and not answer.accepted:
            out.append("It accepts this certificate. Other programs may not.")
        elif answer.accepted and not theirs["accepted"]:
            out.append("It refuses, and certwhy found no reason. Trust the refusal.")
    return "\n".join(out)


def as_json(answer, theirs):
    return json.dumps({"accepted": answer.accepted, "stopped": answer.stopped, "chain_complete": answer.complete,
                       "chain": [str(c.subject) for c in answer.path], "findings": [f.to_dict() for f in answer.findings],
                       "openssl": theirs}, indent=1)


def judge(args, server, middle):
    roots = read(args.roots or system_roots())
    crls = [read(p) for p in args.crl]
    options = Options(now=moment(args.at) if args.at else None, names=[name_pair(args.name)] if args.name else [],
                      purpose="client" if args.client else "server", web=not args.private, max_depth=args.max_depth,
                      suffixes=Suffixes(args.suffix_list))
    answer = explain_files(server, middle, [roots], options, crls)
    theirs = None
    if not args.no_openssl:
        texts = [pem(server), *map(pem, middle)]
        theirs = openssl.ask(texts[0], texts, [pem(roots)], options, [c.decode("latin-1") for c in crls if b"-----BEGIN" in c])
    print(as_json(answer, theirs) if args.json else text(answer, theirs))
    return 0 if answer.accepted else 1


def main(argv=None):
    p = argparse.ArgumentParser(prog="certwhy", description="Say why a certificate is refused, which rule says so, and what to change.",
                                epilog="It explains a refusal. It never replaces the check that your program makes.")
    sub = p.add_subparsers(dest="command", required=True)
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--roots", metavar="FILE", help="the certificates you trust (default: this machine's own set)")
    common.add_argument("--at", metavar="TIME", help="check as if it were this moment, such as 2026-12-31")
    common.add_argument("--crl", metavar="FILE", action="append", default=[], help="a list of cancelled certificates from an issuer")
    common.add_argument("--private", action="store_true", help="the issuer is your own: leave out the rules for public websites")
    common.add_argument("--client", action="store_true", help="the certificate identifies a client, not a server")
    common.add_argument("--max-depth", type=int, metavar="N", help="the most certificates allowed in the middle")
    common.add_argument("--suffix-list", metavar="FILE", help="a copy of public_suffix_list.dat, to judge names like *.co.uk")
    common.add_argument("--no-openssl", action="store_true", help="do not ask the OpenSSL program for its answer")
    common.add_argument("--json", action="store_true", help="print everything as JSON")
    c = sub.add_parser("check", parents=[common], help="check certificate files")
    c.add_argument("server", help="the server's certificate, PEM or DER. Others in the same file count as the chain")
    c.add_argument("--chain", metavar="FILE", action="append", default=[], help="the certificates in the middle")
    c.add_argument("--name", help="the site name, address or mail address that must be on it")
    s = sub.add_parser("site", parents=[common], help="fetch the certificates from a site and check them")
    s.add_argument("host", help="such as example.com or example.com:8443")
    d = sub.add_parser("demo", help="explain nine examples and write a page, offline")
    d.add_argument("--out", default="demo/index.html")
    args = p.parse_args(argv)
    try:
        if args.command == "demo":
            from .demo import run
            return run(Path(args.out))
        if args.command == "check":
            return judge(args, read(args.server), [read(f) for f in args.chain])
        host, _, port = args.host.partition(":") if args.host.count(":") == 1 else (args.host, "", "")
        if port and not port.isdigit():
            raise Trouble(f"not a port: {port}")
        args.name = host
        found = fetch(host, int(port or 443))
        return judge(args, found[0], found[1:])
    except Trouble as trouble:
        print(f"certwhy: {trouble}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
