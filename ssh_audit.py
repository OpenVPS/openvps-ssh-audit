#!/usr/bin/env python3
"""openvps-ssh-audit: check SSH keys and sshd settings for weak spots.

Pure Python 3, no dependencies. It looks at the keys in a directory (by
default ~/.ssh), reads the key type and size out of the public key blob, and
checks the usual sshd_config mistakes.

Usage:
  python3 ssh_audit.py
  python3 ssh_audit.py --path /home/deploy/.ssh --sshd-config /etc/ssh/sshd_config
  python3 ssh_audit.py --max-key-age-days 365 --json

Exit code 0 means no findings, 1 means at least one thing worth fixing.
"""
import argparse
import base64
import json
import os
import stat
import struct
import sys
import time

WEAK_TYPES = {"ssh-dss": "DSA keys are broken, replace them"}
STRONG_TYPES = {"ssh-ed25519", "ssh-rsa", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521", "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com"}
RSA_MIN_BITS = 3072

SSHD_RULES = [
    ("permitrootlogin", "yes", "PermitRootLogin is yes, use prohibit-password or no"),
    ("passwordauthentication", "yes", "PasswordAuthentication is yes, keys only is safer"),
    ("permitemptypasswords", "yes", "PermitEmptyPasswords is yes"),
    ("x11forwarding", "yes", "X11Forwarding is yes and rarely needed"),
    ("protocol", "1", "SSH protocol 1 is obsolete"),
    ("challengeresponseauthentication", "yes", "challenge-response auth is rarely wanted"),
]


def read_public_blob(text):
    """Parse one public key line, return (type, bits, comment) or None."""
    parts = text.strip().split()
    if len(parts) < 2 or not parts[0].startswith(("ssh-", "ecdsa-", "sk-")):
        return None
    key_type, blob = parts[0], parts[1]
    comment = " ".join(parts[2:]) if len(parts) > 2 else ""
    try:
        raw = base64.b64decode(blob, validate=True)
    except Exception:
        return key_type, None, comment
    bits = None
    try:
        if key_type == "ssh-rsa":
            offset = 4 + struct.unpack(">I", raw[:4])[0]
            exp_len = struct.unpack(">I", raw[offset:offset + 4])[0]
            mod_offset = offset + 4 + exp_len
            mod_len = struct.unpack(">I", raw[mod_offset:mod_offset + 4])[0]
            modulus = int.from_bytes(raw[mod_offset + 4:mod_offset + 4 + mod_len], "big")
            bits = modulus.bit_length()
        elif key_type == "ssh-ed25519":
            bits = 256
        elif key_type.startswith("ecdsa-sha2-"):
            bits = {"nistp256": 256, "nistp384": 384, "nistp521": 521}.get(key_type.split("-")[-1])
        elif key_type == "ssh-dss":
            bits = 1024
    except (struct.error, IndexError, ValueError):
        bits = None
    return key_type, bits, comment


def key_findings(key_type, bits, max_age_days, age_days, mode, path, label):
    findings = []
    if key_type in WEAK_TYPES:
        findings.append((path, label, WEAK_TYPES[key_type]))
    elif key_type not in STRONG_TYPES:
        findings.append((path, label, "unknown key type %s" % key_type))
    if key_type == "ssh-rsa" and bits and bits < RSA_MIN_BITS:
        findings.append((path, label, "RSA key is %d bits, use %d or more" % (bits, RSA_MIN_BITS)))
    if mode is not None and mode & 0o077:
        findings.append((path, label, "file is readable by group or others (%s)" % oct(mode & 0o777)))
    if age_days is not None and age_days > max_age_days:
        findings.append((path, label, "key is %.0f days old (limit %d)" % (age_days, max_age_days)))
    return findings


def audit_dir(path, max_age_days):
    rows, findings = [], []
    try:
        names = sorted(os.listdir(path))
    except OSError as e:
        return rows, [(path, "directory", "cannot read: %s" % e.strerror)]

    for name in names:
        full = os.path.join(path, name)
        try:
            st = os.stat(full)
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        try:
            with open(full, "r", encoding="utf-8", errors="replace") as f:
                text = f.read()
        except OSError:
            continue
        age_days = (time.time() - st.st_mtime) / 86400.0
        mode = st.st_mode & 0o777
        first = text.strip().splitlines()[0] if text.strip() else ""

        if "PRIVATE KEY-----" in text:
            # Public half may sit next to it; read the type from the .pub when present.
            key_type, bits = "private", None
            pub = full + ".pub"
            if os.path.exists(pub):
                try:
                    with open(pub, "r", encoding="utf-8", errors="replace") as f:
                        parsed = read_public_blob(f.read())
                    if parsed:
                        key_type, bits = parsed[0], parsed[1]
                except OSError:
                    pass
            rows.append({"file": full, "kind": "private", "type": key_type, "bits": bits,
                         "age_days": round(age_days, 1), "mode": oct(mode)})
            findings.extend(key_findings(key_type, bits, max_age_days, age_days, mode, full, "private key"))
        elif name == "authorized_keys":
            for number, line in enumerate(text.splitlines(), 1):
                if not line.strip() or line.strip().startswith("#"):
                    continue
                parsed = read_public_blob(line)
                if not parsed:
                    findings.append((full, "line %d" % number, "unparseable authorized_keys entry"))
                    continue
                key_type, bits, comment = parsed
                rows.append({"file": full, "kind": "authorized_keys", "type": key_type,
                             "bits": bits, "comment": comment, "line": number})
                findings.extend(key_findings(key_type, bits, max_age_days, None, None,
                                             full, "line %d" % number))
        elif name.endswith(".pub") or first.startswith(("ssh-", "ecdsa-", "sk-")):
            parsed = read_public_blob(first)
            if not parsed:
                continue
            key_type, bits, comment = parsed
            rows.append({"file": full, "kind": "public", "type": key_type, "bits": bits,
                         "age_days": round(age_days, 1), "comment": comment})
            findings.extend(key_findings(key_type, bits, max_age_days, age_days, None, full, "public key"))
    return rows, findings


def audit_sshd(path):
    findings, settings = [], []
    if not path:
        return settings, findings
    if not os.path.exists(path):
        return settings, []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except OSError as e:
        return settings, [(path, "sshd_config", "cannot read: %s" % e.strerror)]

    for number, line in enumerate(lines, 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        parts = stripped.split(None, 1)
        if len(parts) != 2:
            continue
        key, value = parts[0].lower(), parts[1].strip()
        settings.append({"line": number, "key": key, "value": value})
        for rule_key, rule_value, message in SSHD_RULES:
            if key == rule_key and value.lower() == rule_value:
                findings.append((path, "line %d" % number, message))
        if key == "maxauthtries":
            try:
                if int(value) > 6:
                    findings.append((path, "line %d" % number,
                                     "MaxAuthTries is %s, 6 or lower is tighter" % value))
            except ValueError:
                pass
    return settings, findings


def main():
    ap = argparse.ArgumentParser(description="Audit SSH keys and sshd settings")
    ap.add_argument("--path", default=os.path.expanduser("~/.ssh"),
                    help="directory with the keys, default ~/.ssh")
    ap.add_argument("--sshd-config", default="/etc/ssh/sshd_config",
                    help="sshd config to check, default /etc/ssh/sshd_config")
    ap.add_argument("--max-key-age-days", type=int, default=730,
                    help="flag keys older than this, default 730")
    ap.add_argument("--json", action="store_true", help="print JSON instead of text")
    a = ap.parse_args()

    keys, key_findings = audit_dir(a.path, a.max_key_age_days)
    settings, sshd_findings = audit_sshd(a.sshd_config)
    findings = [{"file": f, "where": w, "problem": p} for f, w, p in key_findings + sshd_findings]
    report = {
        "key_dir": a.path,
        "sshd_config": a.sshd_config,
        "max_key_age_days": a.max_key_age_days,
        "keys": keys,
        "sshd_settings": settings,
        "findings": findings,
        "ok": not findings,
    }

    if a.json:
        print(json.dumps(report, indent=2))
    else:
        print("ssh-audit: %s" % a.path)
        for k in keys:
            if k["kind"] == "authorized_keys":
                print("  %-14s %-28s %s  line %d  %s" % (
                    k["kind"], k["type"], "%s bits" % k["bits"] if k["bits"] else "", k["line"],
                    k.get("comment", "")))
            else:
                print("  %-14s %-28s %-10s %s" % (
                    k["kind"], k["type"], "%s bits" % k["bits"] if k["bits"] else "",
                    os.path.basename(k["file"])))
        if settings:
            print("sshd: %s (%d settings read)" % (a.sshd_config, len(settings)))
        if findings:
            print("findings")
            for f in findings:
                print("  %s  %s: %s" % (f["where"], f["file"], f["problem"]))
        print("RESULT  %s" % ("OK" if report["ok"] else "PROBLEM"))

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
