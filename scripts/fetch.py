"""Download the test suite and the public suffix list into data/, once."""
import urllib.request
from pathlib import Path

DATA = Path(__file__).resolve().parent.parent / "data"
FILES = {"limbo.json": "https://raw.githubusercontent.com/C2SP/x509-limbo/main/limbo.json",
         "rules/psl.dat": "https://publicsuffix.org/list/public_suffix_list.dat"}
for name, url in FILES.items():
    target = DATA / name
    if target.exists():
        print("already here:", target)
        continue
    target.parent.mkdir(parents=True, exist_ok=True)
    request = urllib.request.Request(url, headers={"User-Agent": "research-client/1.0"})
    with urllib.request.urlopen(request, timeout=120) as answer:
        target.write_bytes(answer.read())
    print(target, target.stat().st_size, "bytes")
