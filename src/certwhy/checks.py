"""Look at one certificate, one chain and its revocation lists, and collect every broken rule."""
import ipaddress
from datetime import timedelta

from . import names, sign
from .cert import PURPOSE
from .rules import Finding

SIGN_ONLY = {"digitalSignature", "nonRepudiation", "keyCertSign", "cRLSign"}
ANY_POLICY = "2.5.29.32.0"


def day(when):
    return f"{when.day} {when:%B %Y %H:%M:%S} UTC"


def show(form, value):
    return f"{form} {value.hex() if isinstance(value, bytes) else value}"


class Chain:
    """One way from the server's certificate up to a trusted one."""

    def __init__(self, path, options):
        self.path, self.o, self.found = path, options, []

    def where(self, i):
        if i == 0:
            return "the server's own certificate" if self.o.purpose == "server" else "the client's own certificate"
        return ("the trusted certificate " if i == len(self.path) - 1 else "the certificate in the middle ") \
            + f"\"{self.path[i].subject}\""

    def add(self, rule, i, detail, field=""):
        self.found.append(Finding(rule, self.where(i), detail, i, field))

    def run(self):
        for i, cert in enumerate(self.path):
            self.dates(i, cert)
            self.form(i, cert)
            self.parts(i, cert)
            self.key(i, cert)
            self.name_form(i, cert)
            if i:
                self.issuer(i, cert)
        self.leaf()
        self.limits()
        self.policies()
        if self.o.web:
            self.web()
        if self.o.crls:
            self.lists()
        return self.found

    # one certificate

    def dates(self, i, c):
        now = self.o.now
        if now > c.end:
            self.add("expired", i, f"It ended on {day(c.end)}. The check was for {day(now)}.", "validity")
        elif now < c.start:
            self.add("not-yet", i, f"It starts on {day(c.start)}. The check was for {day(now)}.", "validity")

    def form(self, i, c):
        if c.serial < 0:
            self.add("serial", i, "The serial number is below zero.", "serialNumber")
        elif c.serial_size > 20:
            self.add("serial", i, f"The serial number is {c.serial_size} bytes long. The limit is 20.", "serialNumber")
        elif c.serial == 0 and i and i == len(self.path) - 1:
            self.add("serial-zero", i, "It should be above zero, but such roots are in wide use.", "serialNumber")
        elif c.serial == 0:
            self.add("serial", i, "The serial number is zero. It must be above zero.", "serialNumber")
        if c.version != 3 and c.exts:
            self.add("version", i, f"It says version {c.version}, but it has extensions, which need version 3.", "version")
        if c.inner_alg.raw != c.outer_alg.raw:
            self.add("alg-differs", i, "The signed part names one signature method, the outside another.", "signatureAlgorithm")
        for fault in c.date_faults:
            self.add("date-form", i, fault + ".", "validity")
        if c.unique_ids:
            self.add("unique-ids", i, "Issuers must not write these any more.", "uniqueIdentifiers")
        if not c.issuer.parts:
            self.add("no-issuer-name", i, "The issuer field is empty.", "issuer")
        if not c.subject.parts and (i or c.is_ca):
            self.add("ca-no-name", i, "The subject field is empty.", "subject")
        if c.empty_extensions:
            self.add("empty-parts", i, "The field is there but holds nothing.", "extensions")

    def parts(self, i, c):
        seen = set()
        for ext in c.exts:
            if ext.oid in seen:
                self.add("repeated-part", i, f"{ext.name} is there more than once.", ext.name)
            seen.add(ext.oid)
            if ext.fault:
                self.add("part-form", i, f"{ext.name} {ext.fault}.", ext.name)
            if ext.name == "precertificatePoison":
                self.add("precertificate", i, "It has the mark that keeps programs from accepting drafts.", ext.name)
            elif ext.critical and (ext.oid == ext.name or ext.name in ("deltaCRLIndicator", "cRLNumber")):
                self.add("unknown-critical", i, f"The part {ext.oid} is marked critical, so a program that does not know it must refuse.", ext.oid)
        for name, fault in c.faults.items():
            rule = {"nameConstraints": "limit-damaged", "subjectAltName": "bad-name"}.get(name, "damaged-part")
            if name == "nameConstraints" and fault == "an empty list":
                rule = "limit-empty"
            self.add(rule, i, f"{name} has {fault}.", name)

        def critical(name):
            ext = c.ext(name)
            return ext.critical if ext else None

        for name, rule in (("authorityKeyIdentifier", "aki-critical"), ("subjectKeyIdentifier", "ski-critical"),
                           ("authorityInfoAccess", "aia-critical"), ("subjectInfoAccess", "sia-critical"),
                           ("freshestCRL", "fresh-critical")):
            if critical(name):
                self.add(rule, i, "It must not be critical.", name)
        for name, rule in (("policyConstraints", "policy-limits-critical"), ("inhibitAnyPolicy", "any-policy-critical")):
            if critical(name) is False:
                self.add(rule, i, "It must be critical, so that no program skips it.", name)

        aki, ski = c.get("authorityKeyIdentifier"), c.get("subjectKeyIdentifier")
        if c.ext("authorityKeyIdentifier") is None or aki and aki["key"] is None:
            # only a certificate signed with its own key may leave it out
            if not (c.self_issued and sign.check(c, c) is None):
                self.add("aki-missing", i, "Every certificate that another key signed must name that key.", "authorityKeyIdentifier")
        if aki and aki["issuer"] != aki["serial"]:
            self.add("aki-half", i, "The issuer's name and serial number must be given together or not at all.", "authorityKeyIdentifier")
        if i + 1 < len(self.path) and aki and aki["key"]:
            above = self.path[i + 1].get("subjectKeyIdentifier")
            if above is not None and above != aki["key"]:
                self.add("aki-differs", i, f"It names key {aki['key'].hex()[:16]}..., the issuer has {above.hex()[:16]}...", "authorityKeyIdentifier")
        ca = i > 0 or c.is_ca
        if ca and ski is None and "subjectKeyIdentifier" not in c.faults:
            self.add("ski-missing", i, "Every CA certificate must have one.", "subjectKeyIdentifier")

        basic, use = c.get("basicConstraints"), c.get("keyUsage")
        if basic and basic["ca"] and not critical("basicConstraints"):
            self.add("basic-not-critical", i, "A CA must mark it critical.", "basicConstraints")
        if basic and basic["limit"] is not None and (not basic["ca"] or use is not None and "keyCertSign" not in use):
            self.add("depth-without-ca", i, "pathLenConstraint is only for a CA whose key may sign certificates.", "basicConstraints")
        if use is not None:
            if not use:
                self.add("key-use-empty", i, "At least one use must be set.", "keyUsage")
            if "keyCertSign" in use and not c.is_ca:
                self.add("sign-without-ca", i, "keyUsage has keyCertSign, but basicConstraints does not say CA.", "keyUsage")
            if "keyCertSign" not in use and c.is_ca and i == 0:
                self.add("ca-key-use", i, "It says that it is a CA, but keyUsage lacks keyCertSign.", "keyUsage")
        elif ca and "keyUsage" not in c.faults:
            self.add("key-use-missing", i, "A CA must say what its key is for.", "keyUsage")

        if c.ext("nameConstraints"):
            if not ca:
                self.add("limits-on-leaf", i, "Only a CA may have name limits.", "nameConstraints")
            if not critical("nameConstraints") and not self.o.web:
                self.add("limits-not-critical", i, "They must be critical, so that no program skips them.", "nameConstraints")
            got = c.get("nameConstraints")
            if got is not None:
                if got["permitted"] is None and got["excluded"] is None:
                    self.add("limit-empty", i, "Neither allowed nor forbidden names are given.", "nameConstraints")
                for side in ("permitted", "excluded"):
                    if got[side] == []:
                        self.add("limit-empty", i, f"The list of {side} names is there but empty.", "nameConstraints")
                    for form, value, _ in got[side] or []:
                        fault = names.limit_fault(form, value)
                        if fault:
                            self.add("limit-damaged", i, f"The {side} {form} name {value!r} {fault}.", "nameConstraints")
        policies = c.get("certificatePolicies") or []
        if len(set(policies)) != len(policies):
            self.add("policy-repeated", i, "Each policy may be listed once.", "certificatePolicies")
        if any(ANY_POLICY in pair for pair in c.get("policyMappings") or []):
            self.add("policy-any-mapped", i, "anyPolicy may not be mapped.", "policyMappings")

    def key(self, i, c):
        try:
            key = c.key
        except (ValueError, IndexError):
            self.add("damaged-part", i, "The public key cannot be read.", "subjectPublicKeyInfo")
            return
        use, kind = c.get("keyUsage") or set(), key["kind"]
        extra = sorted(use - SIGN_ONLY)
        if kind.startswith("ML-DSA") and extra:
            self.add("key-use-mldsa", i, f"An {kind} key cannot be used for {', '.join(extra)}.", "keyUsage")
        if kind in ("Ed25519", "Ed448") and extra:
            self.add("key-use-edwards", i, f"An {kind} key cannot be used for {', '.join(extra)}.", "keyUsage")
        wrong = sorted(use & {"keyEncipherment", "dataEncipherment"})
        if kind == "EC" and wrong:
            self.add("key-use-ec", i, f"An EC key cannot be used for {', '.join(wrong)}.", "keyUsage")
        if (kind.startswith("ML-DSA") or kind.startswith("Ed")) and key["params"] is not None:
            self.add("key-params" if kind.startswith("ML") else "key-params-edwards", i, f"An {kind} key has no settings, but one is written.", "subjectPublicKeyInfo")
        if i < len(self.path) - 1:
            method = sign.label(c.sig_oid)
            if any(w in method for w in ("MD5", "SHA-1", "SHA-224", "DSA with SHA-1")) or method.startswith("DSA"):
                self.add("web-weak-signature", i, f"It is signed using {method}.", "signatureAlgorithm")
        if not self.o.web:
            return
        weak = None
        if kind in ("RSA", "RSA-PSS"):
            if key["size"] < 2048:
                weak = f"It is an RSA key of {key['size']} bits. At least 2048 are needed."
            elif key["size"] % 8:
                weak = f"It is an RSA key of {key['size']} bits, which is not a multiple of 8."
            elif key["exponent"] < 3 or key["exponent"] % 2 == 0:
                weak = f"The RSA exponent is {key['exponent']}. It must be odd and at least 3."
            elif kind == "RSA-PSS":
                self.add("web-key-form", i, "The key is labelled RSA-PSS. It must be labelled as plain RSA.", "subjectPublicKeyInfo")
        elif kind == "EC" and key["curve"] == "explicit":
            self.add("web-key-form", i, "The curve is written out as numbers instead of by name.", "subjectPublicKeyInfo")
        elif kind == "EC" and key["curve"] not in ("P-256", "P-384", "P-521"):
            weak = f"It is an EC key on {key['curve']}. P-256, P-384 and P-521 are allowed."
        elif kind != "EC" and not kind.startswith("ML-DSA"):
            weak = f"It is a key of type {kind}."
        if weak:
            self.add("web-weak-key", i, weak, "subjectPublicKeyInfo")

    def name_form(self, i, c):
        for form, value in c.names:
            if form == "dns":
                star = "*" in value
                fault = names.host_fault(value, wildcard=True)
                if fault and star:
                    self.add("web-wildcard" if self.o.web else "bad-name", i, f"{value!r} {fault}.", "subjectAltName")
                elif fault:
                    self.add("bad-name", i, f"{value!r} {fault}.", "subjectAltName")
                elif star and self.o.web and self.o.suffixes.is_suffix(value[2:]):
                    self.add("web-wildcard", i, f"{value!r} would cover every site under .{value[2:]}.", "subjectAltName")
            elif form == "email" and (value.count("@") != 1 or not value.rpartition("@")[0] or names.host_fault(value.rpartition("@")[2])):
                self.add("bad-name", i, f"{value!r} is not a mail address.", "subjectAltName")
            elif form == "uri" and ":" not in value:
                self.add("bad-name", i, f"{value!r} is not a full address.", "subjectAltName")
        ext = c.ext("subjectAltName")
        if ext and not c.subject.parts and not ext.critical:
            self.add("names-not-critical", i, "With an empty subject, the names must be marked critical.", "subjectAltName")

    # the chain

    def issuer(self, i, c):
        basic, use = c.get("basicConstraints"), c.get("keyUsage")
        if basic is None:
            if "basicConstraints" not in c.faults:
                self.add("ca-without-basic", i, "It signed another certificate, but basicConstraints is missing.", "basicConstraints")
        elif not basic["ca"]:
            self.add("not-a-ca", i, "It signed another certificate, but basicConstraints says cA is FALSE.", "basicConstraints")
        if use is not None and "keyCertSign" not in use:
            self.add("ca-key-use", i, "It signed another certificate, but keyUsage lacks keyCertSign.", "keyUsage")
        if basic and basic["limit"] is not None:
            below = sum(not c2.self_issued for c2 in self.path[1:i])
            if below > basic["limit"]:
                self.add("too-deep", i, f"It allows {basic['limit']} CA certificates below it. This chain has {below}.", "basicConstraints")
        purposes = c.get("extKeyUsage")
        need = "serverAuth" if self.o.purpose == "server" else "clientAuth"
        if purposes is not None and not {need, "anyExtendedKeyUsage"} & {PURPOSE.get(p) for p in purposes}:
            self.add("wrong-purpose", i, f"This issuer is limited to {self.purposes(purposes)}, not {need}.", "extKeyUsage")

    @staticmethod
    def purposes(oids):
        return ", ".join(PURPOSE.get(p, p) for p in oids)

    def leaf(self):
        c, o = self.path[0], self.o
        purposes = c.get("extKeyUsage")
        need = "serverAuth" if o.purpose == "server" else "clientAuth"
        if purposes is not None and not {need, "anyExtendedKeyUsage"} & {PURPOSE.get(p) for p in purposes}:
            self.add("wrong-purpose", 0, f"It is for {self.purposes(purposes)}, not {need}.", "extKeyUsage")
        use = c.get("keyUsage")
        if use and not use & {"digitalSignature", "keyEncipherment", "keyAgreement"}:
            self.add("wrong-key-use", 0, f"keyUsage allows only {', '.join(sorted(use))}. A connection needs digitalSignature.", "keyUsage")
        elif use is not None and o.key_usage - use:
            self.add("wrong-key-use", 0, f"keyUsage lacks {', '.join(sorted(o.key_usage - use))}.", "keyUsage")
        middle = sum(not x.self_issued for x in self.path[1:-1])
        if o.max_depth is not None and middle > o.max_depth:
            self.add("too-many-steps", 0, f"You allow {o.max_depth} in the middle. This chain has {middle}.")
        for want in o.names:
            self.match(c, want)

    def match(self, c, want):
        if "subjectAltName" in c.faults:
            return
        form, value = want
        have = [v for f, v in c.names if f == form]
        hosts = [str(v) for f, v in c.names if f in ("dns", "ip", "email")]
        listed = ", ".join(hosts[:6]) + (f" and {len(hosts) - 6} more" if len(hosts) > 6 else "")
        if not hosts:
            cn = c.subject.get("2.5.4.3")
            extra = f" The common name says {cn[-1]!r}, which programs ignore." if cn else ""
            self.add("no-names", 0, f"You asked for {value}, and subjectAltName holds no name to compare.{extra}", "subjectAltName")
            return
        if form == "dns":
            ok = any(names.host_matches(v, value) for v in have)
        elif form == "email":
            ok = any(v.rpartition("@")[0] == value.rpartition("@")[0] and v.rpartition("@")[2].lower() == value.rpartition("@")[2].lower() for v in have)
        else:
            ok = ipaddress.ip_address(value) in have
        if ok:
            return
        hint = ""
        if value in [str(v) for f, v in c.names if f != form]:
            hint = " It is written there as another kind of name, so it does not count."
        if form == "dns":
            for v in have:
                if v.startswith("*.") and names.under(value, v[2:]):
                    hint = f" The star in {v} stands for one part, no more and no less."
            if any(value.lower() == "www." + v.lower() or v.lower() == "www." + value.lower() for v in have):
                hint = " The names with and without www are two names."
        self.add("name-mismatch", 0, f"You asked for {value}. It lists {listed}.{hint}", "subjectAltName")

    def limits(self):
        for i in range(1, len(self.path)):
            got = self.path[i].get("nameConstraints")
            if not got:
                continue
            for j in range(i - 1, -1, -1):
                c = self.path[j]
                if j and c.self_issued:
                    continue
                below = list(c.names)
                if c.subject.parts:
                    below.append(("dn", c.subject))
                if not c.names:
                    below += [("email", v) for v in c.subject.get("1.2.840.113549.1.9.1")]
                for form, value in below:
                    self.limit(i, j, got, form, value)

    def limit(self, i, j, got, form, value):
        allowed = [r for r in got["permitted"] or [] if r[0] == form]
        banned = [r for r in got["excluded"] or [] if r[0] == form]
        if not allowed and not banned:
            return
        who = f"\"{self.path[i].subject}\""
        name = show(form, value)
        if form in ("other", "x400", "edi", "rid") or any(r[2] for r in allowed + banned):
            self.add("limit-unknown", j, f"{who} sets a limit on {form} names, and this certificate has one.", "nameConstraints")
            return
        if form == "dns" and names.host_fault(value, wildcard=True):
            return  # already reported as a bad name
        for _, rule, _ in banned:
            hit = names.covers(form, rule, value, exclude=True)
            if hit or hit is None:
                self.add("name-forbidden", j, f"{who} forbids {form} {rule}, and this certificate has {name}.", "nameConstraints")
                return
        if allowed and not any(names.covers(form, r[1], value) for r in allowed):
            only = " or ".join(str(r[1]) for r in allowed[:4])
            self.add("name-forbidden", j, f"{who} allows only {form} {only}, and this certificate has {name}.", "nameConstraints")

    def policies(self):
        """RFC 5280 section 6.1, with every starting policy accepted."""
        n = len(self.path) - 1
        explicit = mapping = any_ok = n + 1
        valid = None  # None stands for every policy
        for step, i in enumerate(range(n - 1, -1, -1), 1):
            c, last = self.path[i], i == 0
            listed = c.get("certificatePolicies")
            if listed is None:
                valid = set()
            else:
                mine = set(listed) - {ANY_POLICY}
                wide = ANY_POLICY in listed and (any_ok > 0 or not last and c.self_issued)
                if valid is None:
                    valid = None if wide else mine
                elif not wide:
                    valid &= mine
            if explicit <= 0 and valid is not None and not valid:
                self.add("policy", i, "An issuer demands a policy that the whole chain shares. This certificate breaks the line.", "certificatePolicies")
                return
            if last:
                limits = c.get("policyConstraints") or {}
                if limits.get("require") == 0 and valid is not None and not valid:
                    self.add("policy", i, "It demands a policy that the whole chain shares, and there is none.", "policyConstraints")
                return
            for old, new in c.get("policyMappings") or []:
                if valid is not None and old in valid:
                    valid.discard(old)
                    if mapping > 0:
                        valid.add(new)
            if not c.self_issued:
                explicit, mapping, any_ok = explicit - 1, mapping - 1, any_ok - 1
            limits = c.get("policyConstraints") or {}
            explicit = min(explicit, limits.get("require", explicit))
            mapping = min(mapping, limits.get("inhibit", mapping))
            any_ok = min(any_ok, c.get("inhibitAnyPolicy") if c.get("inhibitAnyPolicy") is not None else any_ok)

    # public websites

    def web(self):
        for i, c in enumerate(self.path):
            if c.version != 3:
                self.add("web-version", i, f"It says version {c.version}.", "version")
            aki = c.get("authorityKeyIdentifier")
            root = i and c.self_issued and i == len(self.path) - 1
            if aki and root:
                if aki["key"] is None or aki["issuer"] or aki["serial"]:
                    self.add("web-root-aki", i, "It must hold the key identifier and nothing else.", "authorityKeyIdentifier")
                elif aki["key"] != c.get("subjectKeyIdentifier"):
                    self.add("web-root-aki", i, "It must be the same as the root's own key identifier.", "authorityKeyIdentifier")
            elif aki and (aki["issuer"] or aki["serial"]):
                self.add("web-aki", i, "It must hold the key identifier and nothing else.", "authorityKeyIdentifier")
            purposes = c.get("extKeyUsage")
            if purposes is not None and i:
                extra = {PURPOSE.get(p) for p in purposes} - {"serverAuth", "clientAuth", None}
                if root:
                    self.add("web-root-purpose", i, "A root must not have extKeyUsage.", "extKeyUsage")
                elif extra and self.o.purpose == "server":
                    self.add("web-ca-purpose", i, f"It lists {', '.join(sorted(extra))}.", "extKeyUsage")
            got = c.get("nameConstraints")
            if got and any(r[2] for side in got.values() for r in side or []):
                self.add("web-limit-empty", i, "A limit has a minimum or maximum, which must not be there.", "nameConstraints")
        if self.o.purpose != "server":
            return
        c = self.path[0]
        if c.is_ca:
            self.add("web-leaf-ca", 0, "basicConstraints says cA is TRUE. It must be FALSE.", "basicConstraints")
        if c.ext("nameConstraints"):
            self.add("web-leaf-limits", 0, "nameConstraints must not be there.", "nameConstraints")
        ext = c.ext("subjectAltName")
        if ext is None and not self.o.names:
            self.add("no-names", 0, "subjectAltName is missing. Programs ignore the common name.", "subjectAltName")
        if ext and ext.critical and c.subject.parts:
            self.add("web-names-critical", 0, "It may only be critical when the subject is empty.", "subjectAltName")
        odd = sorted({f for f, _ in c.names} - {"dns", "ip"})
        if odd:
            self.add("web-name-kind", 0, f"It lists names of type {', '.join(odd)}. Only dns and ip are allowed.", "subjectAltName")
        self.common_name(c)
        purposes = c.get("extKeyUsage")
        if c.ext("extKeyUsage") is None:
            self.add("web-purpose-missing", 0, "extKeyUsage is missing.", "extKeyUsage")
        else:
            extra = {PURPOSE.get(p) for p in purposes or []} - {"serverAuth", "clientAuth", None}
            if extra:
                self.add("web-purpose-extra", 0, f"It lists {', '.join(sorted(extra))}.", "extKeyUsage")
            if c.ext("extKeyUsage").critical:
                self.add("web-purpose-critical", 0, "It must not be critical.", "extKeyUsage")
        if c.ext("certificatePolicies") is None:
            self.add("web-no-policy", 0, "certificatePolicies is missing.", "certificatePolicies")
        limit = next(d for start, d in ((2029, 47), (2027, 100), (2026, 200), (0, 398))
                     if not start or (c.start.year, c.start.month, c.start.day) >= (start, 3, 15))
        length = c.end - c.start + timedelta(seconds=1)
        if length > timedelta(days=limit):
            self.add("web-too-long", 0, f"It lasts {length.days} days. The limit for its start date is {limit}.", "validity")

    def common_name(self, c):
        cns = c.subject.get("2.5.4.3")
        if len(cns) > 1:
            self.add("web-cn-many", 0, f"It has {len(cns)}.", "subject")
        listed = {str(v) for f, v in c.names if f in ("dns", "ip")}
        for cn in cns:
            if cn not in listed and "subjectAltName" not in c.faults and c.ext("subjectAltName"):
                self.add("web-cn", 0, f"The common name is {cn!r}. The names are {', '.join(sorted(listed)[:6]) or 'none'}.", "subject")

    # revocation lists

    def lists(self):
        for i in range(len(self.path) - 1):
            c, issuer = self.path[i], self.path[i + 1]
            for crl in self.o.crls:
                if crl.issuer.key == c.issuer.key:
                    self.one_list(i, c, issuer, crl)
                elif i == 0 and not any(crl.issuer.key == x.issuer.key for x in self.path):
                    self.add("list-other", i, f"It comes from \"{crl.issuer}\", which did not issue anything here.", "crl")

    def one_list(self, i, c, issuer, crl):
        def add(rule, detail):
            if not any(f.rule == rule and f.detail == detail for f in self.found):
                self.add(rule, i, detail, "crl")

        scope = crl.get("issuingDistributionPoint")
        if scope:
            points = c.get("cRLDistributionPoints") or []
            mine = {str(v) for p in points for _, v in p["names"] or []}
            theirs = {str(v) for _, v in scope["names"] or []}
            other = (scope["user"] and c.is_ca or scope["ca"] and not c.is_ca or scope["attribute"]
                     or theirs and mine and not theirs & mine)
            if other:
                add("list-other", "The list says that it is for other kinds of certificates or another address.")
                return
        why = sign.check(crl, issuer)
        if why:
            add("list-signature", f"The list from \"{crl.issuer}\": {why}.")
            return
        use = issuer.get("keyUsage")
        if use is not None and "cRLSign" not in use:
            add("list-key-use", f"\"{issuer.subject}\" signed the list, but its keyUsage lacks cRLSign.")
        for ext in crl.exts:
            if ext.critical and ext.oid == ext.name:
                add("list-damaged", f"The list has an unknown must-understand part, {ext.oid}.")
        for name, fault in crl.faults.items():
            add("list-damaged", f"{name} on the list has {fault}.")
        if crl.start > self.o.now:
            add("list-old", f"The list is dated {day(crl.start)}, which is still to come.")
        if crl.next is None:
            add("list-form", "The list does not say when the next one comes.")
        elif crl.next < self.o.now:
            add("list-old", f"A new list was due on {day(crl.next)}.")
        if crl.version != 2:
            add("list-form", f"The list says version {crl.version}. It must be 2.")
        if crl.inner_alg.raw != crl.outer_alg.raw:
            add("list-form", "The two signature labels on the list differ.")
        if crl.empty_entries:
            add("list-form", "The list has an empty table, which must be left out instead.")
        number = crl.ext("cRLNumber")
        if number is None:
            add("list-number", "The list has no cRLNumber.")
        elif number.critical:
            add("list-number", "cRLNumber is marked critical. It must not be.")
        elif (crl.get("cRLNumber") or 0) < 0 or (crl.get("cRLNumber") or 0) >= 1 << 159:
            add("list-number", "cRLNumber is out of range.")
        if crl.ext("authorityKeyIdentifier") is None:
            add("list-form", "The list has no authorityKeyIdentifier.")
        elif crl.ext("authorityKeyIdentifier").critical:
            add("list-form", "authorityKeyIdentifier on the list is marked critical.")
        if crl.ext("issuingDistributionPoint") and not crl.ext("issuingDistributionPoint").critical:
            add("list-form", "issuingDistributionPoint on the list is not marked critical.")
        serials = [e["serial"] for e in crl.entries]
        if len(set(serials)) != len(serials) and not (scope and scope["indirect"]):
            add("list-form", "The list names the same serial number twice.")
        for entry in crl.entries:
            if any(e.critical and e.name not in ("certificateIssuer", "reasonCode") for e in entry["exts"]):
                add("list-damaged", "An entry on the list has an unknown must-understand part.")
            if entry["serial"] == c.serial:
                others = [e for e in entry["exts"] if e.name == "certificateIssuer"]
                if not others:
                    add("revoked", f"Its serial number {c.serial:x} is on the list, dated {day(entry['date'])}.")
