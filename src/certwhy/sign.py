"""Check signatures. The sums are done by the cryptography library, never by this project."""
from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, padding, rsa

from . import der

HASH = {"1.3.14.3.2.26": hashes.SHA1, "2.16.840.1.101.3.4.2.4": hashes.SHA224, "2.16.840.1.101.3.4.2.1": hashes.SHA256,
        "2.16.840.1.101.3.4.2.2": hashes.SHA384, "2.16.840.1.101.3.4.2.3": hashes.SHA512}
RSA = {"1.2.840.113549.1.1.4": ("RSA with MD5", hashes.MD5), "1.2.840.113549.1.1.5": ("RSA with SHA-1", hashes.SHA1),
       "1.2.840.113549.1.1.14": ("RSA with SHA-224", hashes.SHA224),
       "1.2.840.113549.1.1.11": ("RSA with SHA-256", hashes.SHA256),
       "1.2.840.113549.1.1.12": ("RSA with SHA-384", hashes.SHA384),
       "1.2.840.113549.1.1.13": ("RSA with SHA-512", hashes.SHA512)}
EC = {"1.2.840.10045.4.1": ("ECDSA with SHA-1", hashes.SHA1), "1.2.840.10045.4.3.1": ("ECDSA with SHA-224", hashes.SHA224),
      "1.2.840.10045.4.3.2": ("ECDSA with SHA-256", hashes.SHA256),
      "1.2.840.10045.4.3.3": ("ECDSA with SHA-384", hashes.SHA384),
      "1.2.840.10045.4.3.4": ("ECDSA with SHA-512", hashes.SHA512)}
DSA = {"1.2.840.10040.4.3": ("DSA with SHA-1", hashes.SHA1), "2.16.840.1.101.3.4.3.2": ("DSA with SHA-256", hashes.SHA256)}
PSS = "1.2.840.113549.1.1.10"
WHOLE = {"1.3.101.112": "Ed25519", "1.3.101.113": "Ed448", "2.16.840.1.101.3.4.3.17": "ML-DSA-44",
         "2.16.840.1.101.3.4.3.18": "ML-DSA-65", "2.16.840.1.101.3.4.3.19": "ML-DSA-87"}


def label(oid):
    for table in (RSA, EC, DSA):
        if oid in table:
            return table[oid][0]
    return "RSA-PSS" if oid == PSS else WHOLE.get(oid, oid)


def _pss(node):
    digest, salt = hashes.SHA1, 20
    for item in (node.children() if node else []):
        inner = der.one(item.value)
        if item.tag == 0xA0:
            digest = HASH[der.oid(inner.children()[0])]
        elif item.tag == 0xA2:
            salt = der.integer(inner)
    return padding.PSS(padding.MGF1(digest()), salt), digest()


def check(item, issuer):
    """None when the issuer's key made the signature, or the reason why not."""
    parts = item.outer_alg.children()
    oid = der.oid(parts[0])
    try:
        key = serialization.load_der_public_key(issuer.spki)
    except (ValueError, UnsupportedAlgorithm, TypeError):
        return "the issuer's key cannot be read"
    try:
        if oid in RSA and isinstance(key, rsa.RSAPublicKey):
            key.verify(item.signature, item.body, padding.PKCS1v15(), RSA[oid][1]())
        elif oid == PSS and isinstance(key, rsa.RSAPublicKey):
            key.verify(item.signature, item.body, *_pss(parts[1] if len(parts) > 1 else None))
        elif oid in EC and isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(item.signature, item.body, ec.ECDSA(EC[oid][1]()))
        elif oid in DSA and isinstance(key, dsa.DSAPublicKey):
            key.verify(item.signature, item.body, DSA[oid][1]())
        elif oid in WHOLE and WHOLE[oid] == issuer.key["kind"]:
            key.verify(item.signature, item.body)
        else:
            return f"it is signed with {label(oid)}, which does not fit the issuer's key"
    except InvalidSignature:
        return "the signature does not match the issuer's key"
    except (UnsupportedAlgorithm, KeyError, ValueError, TypeError):
        return f"the signature type {label(oid)} cannot be checked here"
    return None


