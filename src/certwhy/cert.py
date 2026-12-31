"""Read certificates and revocation lists into plain objects, keeping faults instead of stopping at them."""
import base64
import hashlib
import ipaddress
import re
from functools import cached_property

from . import der
from .der import Bad

EXT = {
    "2.5.29.14": "subjectKeyIdentifier", "2.5.29.15": "keyUsage", "2.5.29.17": "subjectAltName",
    "2.5.29.18": "issuerAltName", "2.5.29.19": "basicConstraints", "2.5.29.20": "cRLNumber",
    "2.5.29.21": "reasonCode", "2.5.29.24": "invalidityDate", "2.5.29.27": "deltaCRLIndicator",
    "2.5.29.28": "issuingDistributionPoint", "2.5.29.29": "certificateIssuer", "2.5.29.30": "nameConstraints",
    "2.5.29.31": "cRLDistributionPoints", "2.5.29.32": "certificatePolicies", "2.5.29.33": "policyMappings",
    "2.5.29.35": "authorityKeyIdentifier", "2.5.29.36": "policyConstraints", "2.5.29.37": "extKeyUsage",
    "2.5.29.46": "freshestCRL", "2.5.29.54": "inhibitAnyPolicy", "1.3.6.1.5.5.7.1.1": "authorityInfoAccess",
    "1.3.6.1.5.5.7.1.11": "subjectInfoAccess", "1.3.6.1.4.1.11129.2.4.2": "signedCertificateTimestamps",
    "1.3.6.1.4.1.11129.2.4.3": "precertificatePoison",
}
USAGE = ["digitalSignature", "nonRepudiation", "keyEncipherment", "dataEncipherment", "keyAgreement",
         "keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"]
PURPOSE = {
    "1.3.6.1.5.5.7.3.1": "serverAuth", "1.3.6.1.5.5.7.3.2": "clientAuth", "1.3.6.1.5.5.7.3.3": "codeSigning",
    "1.3.6.1.5.5.7.3.4": "emailProtection", "1.3.6.1.5.5.7.3.8": "timeStamping", "1.3.6.1.5.5.7.3.9": "OCSPSigning",
    "2.5.29.37.0": "anyExtendedKeyUsage",
}
ATTR = {"2.5.4.3": "CN", "2.5.4.6": "C", "2.5.4.7": "L", "2.5.4.8": "ST", "2.5.4.10": "O", "2.5.4.11": "OU",
        "2.5.4.5": "serialNumber", "1.2.840.113549.1.9.1": "emailAddress", "0.9.2342.19200300.100.1.25": "DC"}
FORM = {0: "other", 1: "email", 2: "dns", 3: "x400", 4: "dn", 5: "edi", 6: "uri", 7: "ip", 8: "rid"}
CURVE = {"1.2.840.10045.3.1.1": "P-192", "1.3.132.0.33": "P-224", "1.2.840.10045.3.1.7": "P-256",
         "1.3.132.0.34": "P-384", "1.3.132.0.35": "P-521", "1.3.132.0.10": "secp256k1"}
KEY = {"1.2.840.113549.1.1.1": "RSA", "1.2.840.113549.1.1.10": "RSA-PSS", "1.2.840.10045.2.1": "EC",
       "1.2.840.10040.4.1": "DSA", "1.3.101.112": "Ed25519", "1.3.101.113": "Ed448",
       "2.16.840.1.101.3.4.3.17": "ML-DSA-44", "2.16.840.1.101.3.4.3.18": "ML-DSA-65",
       "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}


class Name:
    """A subject or issuer name."""

    def __init__(self, node):
        self.raw = node.expect(0x30).raw
        self.parts = []
        for rdn in node.children():
            pairs = []
            for pair in rdn.expect(0x31).children():
                kind, value = pair.expect(0x30).children()
                coding = {0x1E: "utf-16-be", 0x1C: "utf-32-be", 0x0C: "utf-8"}.get(value.tag, "latin-1")
                pairs.append((der.oid(kind), value.value.decode(coding, "replace")))
            self.parts.append(frozenset(pairs))
        # RFC 5280 section 7.1: compare without case and with spaces folded
        self.key = tuple(frozenset((o, " ".join(t.split()).casefold()) for o, t in rdn) for rdn in self.parts)

    def get(self, oid):
        return [t for rdn in self.parts for o, t in rdn if o == oid]

    def __str__(self):
        cn = self.get("2.5.4.3")
        if cn:
            return cn[-1]
        return ", ".join(f"{ATTR.get(o, o)}={t}" for rdn in self.parts for o, t in rdn) or "(no name)"


def general_name(node, limit=False):
    """A (form, value) pair. With limit, an address is a network."""
    n = node.tag & 0x1F
    if node.tag & 0xC0 != 0x80 or n not in FORM:
        raise Bad("a name of an unknown type")
    form = FORM[n]
    if form in ("dns", "email", "uri"):
        try:
            return form, node.value.decode("ascii")
        except UnicodeDecodeError:
            raise Bad(f"a {form} name with letters outside ASCII") from None
    if form == "dn":
        return form, Name(der.one(node.value))
    if form == "ip":
        v = node.value
        if len(v) not in ((8, 32) if limit else (4, 16)):
            raise Bad(f"an IP address{' range' if limit else ''} of {len(v)} bytes")
        if not limit:
            return form, ipaddress.ip_address(v)
        half = len(v) // 2
        mask = int.from_bytes(v[half:], "big")
        size = bin(mask).count("1")
        if mask != ((1 << size) - 1) << (half * 8 - size):
            raise Bad("an IP address range whose mask has gaps")
        return form, ipaddress.ip_network((v[:half], size), strict=False)
    return form, node.value


class Ext:
    def __init__(self, node):
        parts = node.expect(0x30).children()
        self.oid = der.oid(parts[0])
        self.name = EXT.get(self.oid, self.oid)
        self.critical = False
        self.fault = None
        if len(parts) == 3:
            self.critical = der.boolean(parts[1])
            if not self.critical:
                self.fault = "writes out the default value of critical"
        self.raw = parts[-1].expect(0x04).value


def _sequence(raw, least=1):
    items = der.one(raw).expect(0x30).children()
    if len(items) < least:
        raise Bad("an empty list")
    return items


def _key_usage(raw):
    return {USAGE[i] for i in der.bits(der.one(raw)) if i < len(USAGE)}


def _basic(raw):
    items = _sequence(raw, 0)
    ca = bool(items and items[0].tag == 1 and der.boolean(items.pop(0)))
    limit = der.integer(items.pop(0)) if items else None
    if items or limit is not None and limit < 0:
        raise Bad("a depth limit that cannot be read")
    return {"ca": ca, "limit": limit}


def _aki(raw):
    out = {"key": None, "issuer": False, "serial": False}
    for item in _sequence(raw, 0):
        if item.tag == 0x80:
            out["key"] = item.value
        elif item.tag == 0xA1:
            out["issuer"] = True
        elif item.tag == 0x82:
            out["serial"] = True
        else:
            raise Bad("an unknown part")
    return out


def _limits(raw):
    out = {"permitted": None, "excluded": None}
    for item in _sequence(raw, 0):
        side = {0xA0: "permitted", 0xA1: "excluded"}.get(item.tag)
        if not side:
            raise Bad("an unknown part")
        rows = []
        for tree in item.children():
            base, *rest = tree.expect(0x30).children()
            rows.append((*general_name(base, limit=True), bool(rest)))
        out[side] = rows
    return out


def _points(raw):
    """Distribution points: the full names of each, and whether another issuer signs the list."""
    out = []
    for point in _sequence(raw):
        row = {"names": None, "issuer": None, "reasons": False}
        for item in point.expect(0x30).children():
            if item.tag == 0xA0:
                inner = der.one(item.value)
                row["names"] = [general_name(n) for n in inner.children()] if inner.tag == 0xA0 else None
            elif item.tag == 0x81:
                row["reasons"] = True
            elif item.tag == 0xA2:
                row["issuer"] = [general_name(n) for n in item.children()]
        if row["names"] is None and row["issuer"] is None:
            raise Bad("a distribution point without a place")
        out.append(row)
    return out


def _scope(raw):
    out = {"names": None, "user": False, "ca": False, "some": False, "indirect": False, "attribute": False}
    for item in _sequence(raw, 0):
        if item.tag == 0xA0:
            inner = der.one(item.value)
            out["names"] = [general_name(n) for n in inner.children()] if inner.tag == 0xA0 else []
        elif item.tag == 0x83:
            out["some"] = True
        else:
            field = {0x81: "user", 0x82: "ca", 0x84: "indirect", 0x85: "attribute"}.get(item.tag)
            if not field:
                raise Bad("an unknown part")
            out[field] = der.boolean(item, item.tag)
    return out


def _access(raw):
    out = []
    for item in _sequence(raw):
        method, place = item.expect(0x30).children()
        out.append((der.oid(method), general_name(place)))
    return out


def _policy_limits(raw):
    items = _sequence(raw)
    return {{0x80: "require", 0x81: "inhibit"}[i.tag]: der.integer(i, i.tag) for i in items}


READ = {
    "subjectKeyIdentifier": lambda raw: der.one(raw).expect(0x04).value,
    "keyUsage": _key_usage,
    "subjectAltName": lambda raw: [general_name(n) for n in _sequence(raw)],
    "issuerAltName": lambda raw: [general_name(n) for n in _sequence(raw)],
    "basicConstraints": _basic,
    "nameConstraints": _limits,
    "cRLDistributionPoints": _points,
    "freshestCRL": _points,
    "certificatePolicies": lambda raw: [der.oid(p.expect(0x30).children()[0]) for p in _sequence(raw)],
    "policyMappings": lambda raw: [tuple(der.oid(o) for o in p.expect(0x30).children()) for p in _sequence(raw)],
    "authorityKeyIdentifier": _aki,
    "policyConstraints": _policy_limits,
    "extKeyUsage": lambda raw: [der.oid(p) for p in _sequence(raw)],
    "inhibitAnyPolicy": lambda raw: der.integer(der.one(raw)),
    "authorityInfoAccess": _access,
    "subjectInfoAccess": _access,
    "cRLNumber": lambda raw: der.integer(der.one(raw)),
    "deltaCRLIndicator": lambda raw: der.integer(der.one(raw)),
    "issuingDistributionPoint": _scope,
    "reasonCode": lambda raw: der.integer(der.one(raw), 0x0A),
    "certificateIssuer": lambda raw: [general_name(n) for n in _sequence(raw)],
}


class Signed:
    """What certificates and revocation lists share."""

    def _open(self, data):
        self.der = data
        body, outer, signature = der.one(data).expect(0x30).children()
        self.body = body.expect(0x30).raw
        self.outer_alg = outer.expect(0x30)
        self.sig_oid = der.oid(outer.children()[0])
        self.signature = der.bit_bytes(signature)
        return body.children()

    def _extensions(self, node):
        items = node.expect(0x30).children()
        self.empty_extensions = not items
        self.exts = [Ext(i) for i in items]
        self._read()

    def _read(self):
        self.values, self.faults = {}, {}
        for ext in self.exts:
            if ext.name in READ and ext.name not in self.values:
                try:
                    self.values[ext.name] = READ[ext.name](ext.raw)
                except (ValueError, KeyError, IndexError, TypeError) as error:
                    self.faults[ext.name] = str(error) if isinstance(error, Bad) else "the content is damaged"

    def ext(self, name):
        return next((e for e in self.exts if e.name == name), None)

    def get(self, name):
        return self.values.get(name)


class Cert(Signed):
    def __init__(self, data):
        fields = self._open(data)
        self.date_faults = []
        self.version = 1
        if fields[0].tag == 0xA0:
            self.version = der.integer(der.one(fields.pop(0).value)) + 1
        self.serial = der.integer(fields[0])
        self.serial_size = len(fields[0].value)
        self.inner_alg = fields[1].expect(0x30)
        self.issuer = Name(fields[2])
        dates = []
        for label, node in zip(("start date", "end date"), fields[3].expect(0x30).children(), strict=True):
            when, fault = der.time(node)
            dates.append(when)
            if fault:
                self.date_faults.append(f"The {label} {fault}")
        self.start, self.end = dates
        self.subject = Name(fields[4])
        self.spki = fields[5].expect(0x30).raw
        self.unique_ids = any(f.tag in (0x81, 0x82) for f in fields[6:])
        self.exts, self.empty_extensions = [], False
        found = [f for f in fields[6:] if f.tag == 0xA3]
        self._extensions(der.one(found[0].value)) if found else self._read()

    @cached_property
    def id(self):
        return hashlib.sha256(self.der).hexdigest()

    @property
    def names(self):
        return self.get("subjectAltName") or []

    @property
    def is_ca(self):
        return bool((self.get("basicConstraints") or {}).get("ca"))

    @property
    def self_issued(self):
        return self.subject.key == self.issuer.key

    @cached_property
    def key(self):
        """The key as {kind, size, curve, params}."""
        alg, bits = der.one(self.spki).children()
        parts = alg.children()
        kind = KEY.get(der.oid(parts[0]), der.oid(parts[0]))
        out = {"kind": kind, "size": None, "curve": None, "params": parts[1] if len(parts) > 1 else None}
        if kind in ("RSA", "RSA-PSS"):
            n, e = (der.integer(x) for x in der.one(der.bit_bytes(bits)).children())
            out.update(size=n.bit_length(), exponent=e)
        elif kind == "EC":
            named = out["params"] is not None and out["params"].tag == 0x06
            out["curve"] = CURVE.get(der.oid(out["params"]), der.oid(out["params"])) if named else "explicit"
        return out


class Crl(Signed):
    def __init__(self, data):
        fields = self._open(data)
        self.version = der.integer(fields.pop(0)) + 1 if fields[0].tag == 0x02 else 1
        self.inner_alg = fields[0].expect(0x30)
        self.issuer = Name(fields[1])
        self.start = der.time(fields[2])[0]
        rest = fields[3:]
        self.next = der.time(rest.pop(0))[0] if rest and rest[0].tag in (0x17, 0x18) else None
        self.entries, self.empty_entries = [], False
        if rest and rest[0].tag == 0x30:
            rows = rest.pop(0).children()
            self.empty_entries = not rows
            for row in rows:
                parts = row.expect(0x30).children()
                self.entries.append({"serial": der.integer(parts[0]), "date": der.time(parts[1])[0],
                                     "exts": [Ext(e) for e in parts[2].children()] if len(parts) > 2 else []})
        self.exts, self.empty_extensions = [], False
        self._extensions(der.one(rest[0].value)) if rest and rest[0].tag == 0xA0 else self._read()


def pem_blocks(data, label):
    text = data.decode("latin-1") if isinstance(data, bytes) else data
    found = re.findall(rf"-----BEGIN {label}-----(.*?)-----END {label}-----", text, re.S)
    return [base64.b64decode("".join(b.split())) for b in found]


def load(data, kind=Cert):
    """Every certificate (or list) in a PEM or DER file."""
    if isinstance(data, str) or b"-----BEGIN" in data:
        label = "X509 CRL" if kind is Crl else "(?:X509 |TRUSTED )?CERTIFICATE"
        blocks = pem_blocks(data, label)
    else:
        blocks = [data]
    return [kind(b) for b in blocks]
