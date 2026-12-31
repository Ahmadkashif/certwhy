"""Build chains from the server's certificate to a trusted one, and pick the one that explains most."""
from dataclasses import dataclass, field
from datetime import datetime, timezone

from . import sign
from .cert import Cert, Crl, load
from .checks import Chain
from .names import Suffixes
from .rules import Finding, sort

MOST_SIGNATURES = 400
MOST_CHAINS = 40
LONGEST = 20


@dataclass
class Options:
    now: datetime = None
    names: list = field(default_factory=list)  # (form, value) pairs that must be on the certificate
    purpose: str = "server"
    web: bool = True  # also apply the rules for public websites
    max_depth: int | None = None
    crls: list = field(default_factory=list)
    key_usage: frozenset = frozenset()
    suffixes: Suffixes = None

    def __post_init__(self):
        # certificates count in whole seconds
        self.now = (self.now or datetime.now(timezone.utc)).replace(microsecond=0)
        self.suffixes = self.suffixes or Suffixes()


@dataclass
class Answer:
    accepted: bool
    path: list
    findings: list
    tried: int
    complete: bool  # did the chain reach a trusted certificate?

    @property
    def reasons(self):
        return [f for f in self.findings if f.kind != "note"]

    @property
    def notes(self):
        return [f for f in self.findings if f.kind == "note"]

    @property
    def stopped(self):
        return any(f.kind == "stop" for f in self.findings)


class Builder:
    def __init__(self, leaf, middle, trusted, options):
        self.leaf, self.o = leaf, options
        self.trusted = {c.id for c in trusted}
        self.pool = {}
        for c in [*trusted, *middle]:  # trusted ones first
            self.pool.setdefault(c.subject.key, {})[c.id] = c
        self.signatures, self.cache, self.tried = 0, {}, 0
        self.best = None
        self.dead_ends = []

    def signed_by(self, cert, issuer):
        key = (cert.id, issuer.spki)
        if key not in self.cache:
            self.signatures += 1
            self.cache[key] = sign.check(cert, issuer)
        return self.cache[key]

    def spent(self):
        return self.signatures >= MOST_SIGNATURES or self.tried >= MOST_CHAINS

    def judge(self, path):
        self.tried += 1
        found = sort(Chain(path, self.o).run())
        bad = [f for f in found if f.kind != "note"]
        score = (sum(f.kind == "stop" for f in bad), len(bad), len(path))
        if self.best is None or score < self.best[0]:
            self.best = (score, path, found)
        return not bad

    def walk(self, path):
        """Depth first. True as soon as a chain without faults is found."""
        cert = path[-1]
        if cert.id in self.trusted:
            return self.judge(path)
        if len(path) > LONGEST or self.spent():
            return False
        seen = {(c.subject.key, c.spki) for c in path}
        aki = (cert.get("authorityKeyIdentifier") or {}).get("key")
        choices = [c for c in self.pool.get(cert.issuer.key, {}).values() if (c.subject.key, c.spki) not in seen]
        # a matching key first, then a trusted one, then the one that ends last
        choices.sort(key=lambda c: (aki is not None and c.get("subjectKeyIdentifier") != aki,
                                    c.id not in self.trusted, -c.end.timestamp()))
        went_on = False
        for issuer in choices:
            if self.spent():
                break
            why = self.signed_by(cert, issuer)
            if why:
                self.dead_ends.append((len(path), path, issuer, why))
                continue
            went_on = True
            if self.walk([*path, issuer]):
                return True
        if not went_on:
            self.dead_ends.append((len(path), path, None, None))
        return False

    def dead_end(self):
        """No chain reached a trusted certificate. Say where the longest one stopped."""
        signature = [d for d in self.dead_ends if d[3]]
        longest = max(d[0] for d in self.dead_ends) if self.dead_ends else 1
        ends = [d for d in signature if d[0] == longest] or [d for d in self.dead_ends if d[0] == longest]
        _, path, issuer, why = ends[0] if ends else (1, [self.leaf], None, None)
        chain = Chain(path, self.o)
        found = [f for f in chain.run() if f.kind != "form" or f.rule != "aki-missing"]
        last, i = path[-1], len(path) - 1
        where = chain.where(0) if i == 0 else f"the certificate \"{last.subject}\""
        for f in found:
            if f.cert == i and i:
                f.where = where
        if why:
            f = Finding("bad-signature", where, f"\"{issuer.subject}\" is named as its issuer, but {why}.", i, "signature")
        elif last.self_issued:
            f = Finding("not-trusted", where, f"\"{last.subject}\" signed itself and is not in the trusted set.", i, "issuer")
        else:
            places = [v for m, (form, v) in last.get("authorityInfoAccess") or [] if m == "1.3.6.1.5.5.7.48.2"]
            hint = f" The certificate says where to get it: {places[0]}" if places else ""
            f = Finding("issuer-missing", where, f"It was issued by \"{last.issuer}\", and no such certificate was given.{hint}", i, "issuer")
        return path, sort([*found, f])


def explain(leaf, middle, trusted, options=None):
    """Check one certificate and return an Answer."""
    b = Builder(leaf, middle, trusted, options or Options())
    good = b.walk([leaf])
    if b.best:
        _, path, found = b.best
        return Answer(good, path, found, b.tried, True)
    path, found = b.dead_end()
    return Answer(False, path, found, b.tried, False)


def explain_files(leaf, middle, trusted, options=None, crls=()):
    """The same, from the bytes of PEM or DER files. A file that cannot be read becomes the reason."""
    options = options or Options()
    groups = {}
    for label, data in (("the server's own certificate", [leaf]), ("a certificate in the middle", middle), ("a trusted certificate", trusted)):
        groups[label] = []
        for blob in data:
            try:
                groups[label] += load(blob, Cert)
            except (ValueError, IndexError, TypeError) as error:
                if label.startswith("the server"):
                    return Answer(False, [], [Finding("unreadable", label, f"It cannot be read: {error}.")], 0, False)
                options_note = Finding("unreadable", label, f"It cannot be read: {error}.")
                groups.setdefault("faults", []).append(options_note)
    try:
        options.crls = [*options.crls, *(c for blob in crls for c in load(blob, Crl))]
    except (ValueError, IndexError, TypeError) as error:
        return Answer(False, [], [Finding("list-damaged", "the list of cancelled certificates", f"It cannot be read: {error}.")], 0, False)
    first = groups["the server's own certificate"]
    if not first:
        return Answer(False, [], [Finding("unreadable", "the server's own certificate", "The file holds no certificate.")], 0, False)
    answer = explain(first[0], first[1:] + groups["a certificate in the middle"], groups["a trusted certificate"], options)
    if not answer.accepted and groups.get("faults"):
        answer.findings = sort([*groups["faults"], *answer.findings])
    return answer
