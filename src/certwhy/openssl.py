"""Ask the OpenSSL program on this machine for its own answer, to show where the two differ."""
import re
import shutil
import subprocess
import tempfile
from pathlib import Path


def ask(leaf, middle, trusted, options, crls=(), strict=False):
    """Return {accepted, message, version}, or None when OpenSSL is not installed. All inputs are PEM text."""
    program = shutil.which("openssl")
    if not program:
        return None
    with tempfile.TemporaryDirectory() as tmp:
        def put(name, items):
            path = Path(tmp) / name
            path.write_text("\n".join(items))
            return str(path)
        cmd = [program, "verify", "-no-CApath", "-no-CAstore", "-CAfile", put("roots", trusted),
               "-purpose", "sslserver" if options.purpose == "server" else "sslclient",
               "-attime", str(int(options.now.timestamp()))]
        if strict:
            cmd.append("-x509_strict")
        if middle:
            cmd += ["-untrusted", put("middle", middle)]
        if crls:
            cmd += ["-CRLfile", put("crls", crls), "-crl_check"]
        if options.max_depth is not None:
            cmd += ["-verify_depth", str(options.max_depth)]
        for form, value in options.names[:1]:
            cmd += [{"dns": "-verify_hostname", "ip": "-verify_ip", "email": "-verify_email"}[form], value]
        run = subprocess.run([*cmd, put("leaf", [leaf])], capture_output=True, text=True, timeout=30)
        version = subprocess.run([program, "version"], capture_output=True, text=True, timeout=10).stdout.split(" (")[0].strip()
    found = re.search(r"error \d+ at (\d+) depth lookup: (.*)", run.stdout + run.stderr)
    said = found.group(2) if found else "" if run.returncode == 0 else (run.stderr.strip().splitlines() or ["could not read the files"])[-1]
    return {"accepted": run.returncode == 0, "message": said, "version": version}
