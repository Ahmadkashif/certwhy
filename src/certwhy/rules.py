"""Every rule: how serious it is, where it is written, and what to do about it.

Kinds:
  stop  the standard check for a chain fails, so any careful program refuses it
  form  the certificate breaks a MUST for whoever issues certificates; many programs let it pass
  note  worth knowing, never a reason to refuse here
"""
from dataclasses import dataclass

RFC = "RFC 5280"
WEB = "CA/Browser Forum rules"  # TLS Baseline Requirements, version 2.3.2 of 3 December 2026
LINKS = {
    WEB: "https://cabforum.org/working-groups/server/baseline-requirements/requirements/",
}
REISSUE = "Ask the issuer for a new certificate."
FIX_CA = "Issue the CA certificate again with this put right."


@dataclass(frozen=True)
class Rule:
    kind: str
    title: str
    source: str
    section: str
    fix: str

    @property
    def link(self):
        if self.source.startswith("RFC"):
            return f"https://www.rfc-editor.org/rfc/rfc{self.source[4:]}#section-{self.section}"
        return LINKS[self.source]


@dataclass
class Finding:
    rule: str
    where: str
    detail: str
    cert: int = 0
    field: str = ""

    @property
    def info(self):
        return RULES[self.rule]

    @property
    def kind(self):
        return self.info.kind

    def to_dict(self):
        r = self.info
        return {"rule": self.rule, "kind": r.kind, "title": r.title, "where": self.where, "field": self.field,
                "detail": self.detail, "source": f"{r.source} {r.section}", "link": r.link, "fix": r.fix}


R = Rule
# The order is the order in which reasons are given.
RULES = {
    # the path
    "unreadable": R("stop", "The certificate cannot be read", RFC, "4.1", REISSUE),
    "not-trusted": R("stop", "The chain ends at a certificate you do not trust", RFC, "6.1", "Add that root to the trusted set only if you know who runs it. Otherwise use a certificate from an issuer you already trust."),
    "issuer-missing": R("stop", "A certificate in the middle is missing", RFC, "6.1", "Send the missing certificate together with the server's own. Most issuers offer it as the chain or bundle file."),
    "bad-signature": R("stop", "The signature is wrong", RFC, "6.1.3", "The certificate was changed, or another key signed it. Fetch both files again, and check that the issuer file is the right one."),
    "too-many-steps": R("stop", "The chain is longer than you allow", RFC, "6.1", "Allow more certificates in the middle, or use an issuer nearer to the root."),
    "expired": R("stop", "The certificate has expired", RFC, "4.1.2.5", "Renew it, then install the new one."),
    "not-yet": R("stop", "The certificate is not valid yet", RFC, "4.1.2.5", "Check the clock on this machine. If the clock is right, wait for the start date or ask for a new certificate."),
    "revoked": R("stop", "The issuer has cancelled the certificate", RFC, "6.3.3", "Do not use it. Ask the issuer for a new one with a new key."),
    # the name
    "no-names": R("stop", "The certificate does not list any name", RFC, "4.2.1.6", "Ask for a certificate with the name in the subjectAltName field. The common name is no longer used."),
    "name-mismatch": R("stop", "The certificate is for another name", "RFC 9525", "6.3", "Use a name that the certificate lists, or ask for a certificate with this name on it."),
    "wrong-purpose": R("stop", "The certificate is not meant for this use", RFC, "4.2.1.12", "Ask for a certificate with this purpose in extKeyUsage."),
    "wrong-key-use": R("stop", "The key may not be used this way", RFC, "4.2.1.3", "Ask for a certificate whose keyUsage allows it."),
    # the issuers
    "not-a-ca": R("stop", "The issuer is not allowed to issue certificates", RFC, "4.2.1.9", FIX_CA + " It needs basicConstraints with cA set to TRUE."),
    "ca-without-basic": R("stop", "The issuer does not say that it is a CA", RFC, "4.2.1.9", FIX_CA + " It needs basicConstraints with cA set to TRUE."),
    "ca-key-use": R("stop", "The issuer's key may not sign certificates", RFC, "4.2.1.3", FIX_CA + " It needs keyCertSign in keyUsage."),
    "too-deep": R("stop", "The chain is longer than an issuer allows", RFC, "4.2.1.9", "Issue from a CA nearer to the root, or get that CA a certificate with a higher pathLenConstraint."),
    "name-forbidden": R("stop", "An issuer higher up does not allow this name", RFC, "4.2.1.10", "Use an issuer that may issue for this name."),
    "limit-unknown": R("stop", "An issuer limits a kind of name that cannot be checked", RFC, "4.2.1.10", "Take that kind of name off the certificate, or use an issuer without this limit."),
    "limit-damaged": R("stop", "The name limits of an issuer are written wrongly", RFC, "4.2.1.10", FIX_CA),
    "limit-empty": R("form", "The name limits of an issuer are empty", RFC, "4.2.1.10", FIX_CA),
    "policy": R("stop", "The chain needs a shared policy and has none", RFC, "6.1.5", "Use an issuer whose certificates carry the needed policy."),
    "unknown-critical": R("stop", "The certificate has a must-understand part that is unknown here", RFC, "4.2", "Find out what the part is for. If nothing needs it, " + REISSUE[0].lower() + REISSUE[1:]),
    "precertificate": R("stop", "This is a draft certificate, made for public logs", "RFC 6962", "3.1", "Install the final certificate instead of the draft."),
    "damaged-part": R("stop", "Part of the certificate cannot be read", RFC, "4.2", REISSUE),
    # revocation lists
    "list-damaged": R("stop", "The list of cancelled certificates is not valid", RFC, "5.1", "Fetch the list again. If it stays wrong, tell the issuer."),
    "list-old": R("stop", "The list of cancelled certificates is out of date", RFC, "6.3.3", "Fetch a new list from the issuer."),
    "list-signature": R("stop", "The list of cancelled certificates has a wrong signature", RFC, "6.3.3", "Fetch the list again from the issuer. Do not trust this copy."),
    "list-key-use": R("stop", "The issuer's key may not sign lists of cancelled certificates", RFC, "4.2.1.3", FIX_CA + " It needs cRLSign in keyUsage."),
    "list-form": R("form", "The list of cancelled certificates breaks a rule", RFC, "5.2", "Tell the issuer."),
    "list-number": R("form", "The list of cancelled certificates has no proper number", RFC, "5.2.3", "Tell the issuer."),
    "list-other": R("note", "A list does not cover this certificate", RFC, "6.3.3", "Fetch the list that the certificate names, if you need this check."),
    # rules for anyone who issues certificates
    "serial": R("form", "The serial number breaks the rules", RFC, "4.1.2.2", REISSUE),
    "serial-zero": R("note", "An old root has serial number zero", RFC, "4.1.2.2", "Nothing to do. The rules ask programs to cope with it."),
    "version": R("form", "The certificate uses an old version of the format", RFC, "4.1.2.1", REISSUE),
    "alg-differs": R("form", "The two signature labels differ", RFC, "4.1.1.2", REISSUE),
    "date-form": R("form", "A date is written in the wrong form", RFC, "4.1.2.5", REISSUE),
    "unique-ids": R("form", "The certificate uses the old unique identifiers", RFC, "4.1.2.8", REISSUE),
    "no-issuer-name": R("form", "The issuer has no name", RFC, "4.1.2.4", FIX_CA),
    "ca-no-name": R("form", "The CA has no name", RFC, "4.1.2.6", FIX_CA),
    "repeated-part": R("form", "The same part appears twice", RFC, "4.2", REISSUE),
    "empty-parts": R("form", "The list of extensions is empty", RFC, "4.1.2.9", REISSUE),
    "part-form": R("form", "A part is written in a form that is not allowed", RFC, "4.1", REISSUE),
    "bad-name": R("form", "A name on the certificate is not a proper name", RFC, "4.2.1.6", "Ask for a certificate with the name written correctly."),
    "names-not-critical": R("form", "The certificate has no subject and does not mark its names as critical", RFC, "4.2.1.6", REISSUE),
    "aki-critical": R("form", "authorityKeyIdentifier is marked critical", RFC, "4.2.1.1", REISSUE),
    "aki-missing": R("form", "authorityKeyIdentifier is missing", RFC, "4.2.1.1", REISSUE),
    "aki-half": R("form", "authorityKeyIdentifier gives half of the issuer's details", RFC, "4.2.1.1", REISSUE),
    "aki-differs": R("form", "The certificate points at another key than the issuer's", RFC, "4.2.1.2", "Check that you have the right issuer certificate. It may have been renewed with a new key."),
    "ski-critical": R("form", "subjectKeyIdentifier is marked critical", RFC, "4.2.1.2", REISSUE),
    "ski-missing": R("form", "The CA has no subjectKeyIdentifier", RFC, "4.2.1.2", FIX_CA),
    "basic-not-critical": R("form", "basicConstraints is not marked critical on a CA", RFC, "4.2.1.9", FIX_CA),
    "depth-without-ca": R("form", "A depth limit is set where it has no meaning", RFC, "4.2.1.9", REISSUE),
    "sign-without-ca": R("form", "The key may sign certificates, but this is not a CA", RFC, "4.2.1.9", REISSUE + " It should not have keyCertSign in keyUsage."),
    "key-use-empty": R("form", "keyUsage is there but allows nothing", RFC, "4.2.1.3", REISSUE),
    "key-use-missing": R("note", "The CA has no keyUsage", RFC, "4.2.1.3", FIX_CA),
    "limits-on-leaf": R("form", "Name limits are set on a certificate that is not a CA", RFC, "4.2.1.10", REISSUE),
    "limits-not-critical": R("form", "The name limits are not marked critical", RFC, "4.2.1.10", FIX_CA),
    "policy-limits-critical": R("form", "policyConstraints is not marked critical", RFC, "4.2.1.11", FIX_CA),
    "any-policy-critical": R("form", "inhibitAnyPolicy is not marked critical", RFC, "4.2.1.14", FIX_CA),
    "policy-repeated": R("form", "The same policy is listed twice", RFC, "4.2.1.4", REISSUE),
    "policy-any-mapped": R("form", "A policy is mapped to or from anyPolicy", RFC, "4.2.1.5", FIX_CA),
    "aia-critical": R("form", "authorityInfoAccess is marked critical", RFC, "4.2.2.1", REISSUE),
    "sia-critical": R("form", "subjectInfoAccess is marked critical", RFC, "4.2.2.2", REISSUE),
    "fresh-critical": R("form", "freshestCRL is marked critical", RFC, "4.2.1.15", REISSUE),
    "key-use-mldsa": R("form", "The key can only sign, but keyUsage says more", "RFC 9881", "5", REISSUE),
    "key-use-edwards": R("form", "The key can only sign, but keyUsage says more", "RFC 9295", "3", REISSUE),
    "key-use-ec": R("form", "The key cannot encrypt, but keyUsage says so", "RFC 8813", "3", REISSUE),
    "key-params": R("form", "The key type has a setting that must not be there", "RFC 9881", "2", REISSUE),
    "key-params-edwards": R("form", "The key type has a setting that must not be there", "RFC 8410", "3", REISSUE),
    # rules for public websites only
    "web-version": R("form", "The certificate is not version 3", WEB, "7.1.1", REISSUE),
    "web-serial-zero": R("form", "The serial number is zero", WEB, "7.1.2.7", REISSUE),
    "web-weak-key": R("form", "The key is of a kind not allowed for public websites", WEB, "6.1.5", "Make a new key: RSA with at least 2048 bits, or P-256, P-384 or P-521. Then " + REISSUE[0].lower() + REISSUE[1:]),
    "web-key-form": R("form", "The key is not described in the allowed way", WEB, "7.1.3.1", "Make a new key on a named curve such as P-256. Then " + REISSUE[0].lower() + REISSUE[1:]),
    "web-weak-signature": R("form", "The signature uses a method that is no longer allowed", WEB, "7.1.3.2", REISSUE),
    "web-leaf-ca": R("form", "A CA certificate is used as a website's own certificate", WEB, "7.1.2.7.8", "Use the CA to issue a separate certificate for the site."),
    "web-leaf-limits": R("form", "A website's certificate may not carry name limits", WEB, "7.1.2.7.6", REISSUE),
    "web-names-critical": R("form", "The list of names is marked critical although there is a subject", WEB, "7.1.2.7.12", REISSUE),
    "web-name-kind": R("form", "The certificate lists a kind of name not allowed for websites", WEB, "7.1.2.7.12", REISSUE),
    "web-wildcard": R("form", "The wildcard name is not allowed", WEB, "3.2.2.6", "Ask for a name such as *.example.com, with the star as the whole first part."),
    "web-cn": R("form", "The common name is not one of the listed names", WEB, "7.1.4.3", "Ask for a certificate whose common name is copied from subjectAltName, or leave it out."),
    "web-cn-many": R("form", "There is more than one common name", WEB, "7.1.4.3", REISSUE),
    "web-purpose-missing": R("form", "The certificate does not state its purpose", WEB, "7.1.2.7.10", REISSUE + " It needs serverAuth in extKeyUsage."),
    "web-purpose-extra": R("form", "The certificate states a purpose that websites may not have", WEB, "7.1.2.7.10", REISSUE),
    "web-purpose-critical": R("form", "extKeyUsage is marked critical", WEB, "7.1.2.7.6", REISSUE),
    "web-ca-purpose": R("form", "The issuer's purposes do not fit public websites", WEB, "7.1.2.10.6", FIX_CA),
    "web-root-purpose": R("form", "The root states a purpose", WEB, "7.1.2.1.2", FIX_CA),
    "web-root-aki": R("form", "The root's authorityKeyIdentifier is not as required", WEB, "7.1.2.1.3", FIX_CA),
    "web-aki": R("form", "authorityKeyIdentifier has more than the key", WEB, "7.1.2.11.1", REISSUE),
    "web-limit-empty": R("form", "The name limits hold no names", WEB, "7.1.2.10.8", FIX_CA),
    "web-key-use": R("note", "keyUsage has a value not allowed for this key", WEB, "7.1.2.7.11", REISSUE),
    "web-too-long": R("note", "The certificate lasts longer than public websites may use", WEB, "6.3.2", "Ask for a shorter one. Browsers refuse long ones from public issuers."),
    "web-no-policy": R("note", "The certificate names no policy", WEB, "7.1.2.7.6", REISSUE),
}
ORDER = {name: i for i, name in enumerate(RULES)}
RANK = {"stop": 0, "form": 1, "note": 2}


def sort(findings):
    return sorted(findings, key=lambda f: (RANK[f.kind], ORDER[f.rule], f.cert))
