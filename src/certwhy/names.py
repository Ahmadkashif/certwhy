"""Compare names: the site's name with the certificate, and names with an issuer's limits."""
import ipaddress
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlsplit

LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)$", re.I)
SYSTEM_LISTS = ["/usr/share/publicsuffix/public_suffix_list.dat"]


def host_fault(name, wildcard=False):
    """Say what is wrong with a host name, or None."""
    if wildcard and name.startswith("*."):
        name = name[2:]
    if not name:
        return "is empty"
    if len(name) > 253:
        return "is longer than 253 letters"
    try:
        ipaddress.ip_address(name)
        return "is an IP address, not a host name"
    except ValueError:
        pass
    if name.startswith("."):
        return "starts with a dot"
    if name.endswith("."):
        return "ends with a dot"
    for label in name.split("."):
        if not label:
            return "has two dots in a row"
        if "*" in label:
            return "has a star somewhere else than as the whole first part"
        if not LABEL.match(label):
            return f"has a part that is not allowed: {label[:40]!r}"
        if label.lower().startswith("xn--"):
            try:
                label[4:].encode("ascii").decode("punycode")
            except UnicodeError:
                return f"has a part that cannot be decoded: {label[:40]!r}"
    return None


def host_matches(pattern, host):
    """RFC 9525 section 6.3: a star stands for exactly one whole first part."""
    pattern, host = pattern.lower(), host.lower().rstrip(".")
    if pattern.startswith("*."):
        first, _, rest = host.partition(".")
        return bool(first and rest) and rest == pattern[2:] and not host_fault(pattern, wildcard=True)
    return pattern == host


@lru_cache
def _suffix_rules(path):
    text = Path(path).read_text(encoding="utf-8")
    part = text.partition("===BEGIN ICANN DOMAINS===")[2].partition("===END ICANN DOMAINS===")[0]
    lines = (line.strip() for line in part.splitlines())
    # each part of a rule is either a mark (! or *) or a name that may hold other scripts
    return frozenset(".".join(p if p.isascii() else p.encode("idna").decode() for p in line.split("."))
                     for line in lines if line and not line.startswith("//"))


class Suffixes:
    """The public suffix list, if a copy is at hand. Only its ICANN part counts, as the forum rules say."""

    def __init__(self, path=None):
        found = path or next((p for p in SYSTEM_LISTS if Path(p).is_file()), None)
        self.source = str(found) if found else None
        self.rules = _suffix_rules(self.source) if found else frozenset()

    def is_suffix(self, name):
        name = name.lower()
        if "." not in name:
            return True
        if "!" + name in self.rules:
            return False
        return name in self.rules or "*." + name.partition(".")[2] in self.rules


def under(host, base):
    """Is the host equal to the base or below it?"""
    host, base = host.lower(), base.lower()
    return not base or host == base or host.endswith("." + base)


def limit_fault(form, value):
    if form == "dns":
        return None if not value else host_fault(value)
    if form == "email":
        if value.count("@") > 1:
            return "is not a mail address, a host or a domain"
        local, at, host = value.rpartition("@")
        if at and not local:
            return "has nothing before the @"
        return host_fault(host.removeprefix(".") if not at else host) if value else None
    if form == "uri":
        return host_fault(value.removeprefix(".")) if value else None
    return None


def uri_host(uri):
    try:
        return urlsplit(uri).hostname
    except ValueError:
        return None


def covers(form, limit, value, exclude=False):
    """Does the limit cover the name? None when it cannot be told."""
    if form == "dns":
        if value.startswith("*."):
            rest = value[2:]
            # a star may stand for a name inside the limit, or for one outside it
            return under(rest, limit) or exclude and limit.lower().partition(".")[2] == rest.lower()
        return under(value, limit)
    if form == "ip":
        return limit.version == value.version and value in limit
    if form == "dn":
        return value.key[:len(limit.key)] == limit.key
    if form == "email":
        local, at, host = value.rpartition("@")
        if not at or not local:
            return None
        if "@" in limit:
            want, _, place = limit.rpartition("@")
            return local == want and host.lower() == place.lower()
        return _place(limit, host)
    if form == "uri":
        host = uri_host(value)
        return None if not host or host_fault(host) else _place(limit, host)
    return None


def _place(limit, host):
    limit, host = limit.lower(), host.lower()
    return not limit or (host.endswith(limit) if limit.startswith(".") else host == limit)
