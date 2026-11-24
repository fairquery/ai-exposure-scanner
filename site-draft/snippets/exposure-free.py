#!/usr/bin/env python3
"""Minimal, passive public-exposure check for a domain YOU OWN.
Requests each well-known path once (no brute forcing), reads robots.txt rules for AI crawlers,
and looks up SPF/DMARC. No GitHub scan, no masking, no scoring.
Usage: pip install dnspython && python3 exposure-free.py example.com"""
import re, sys, urllib.error, urllib.request, urllib.robotparser
import dns.resolver

UA = "ExposureCheck/1.0 (+mailto:you@example.com)"
# path -> content signature; a 200 alone is not enough (many sites answer 200 for everything)
PATHS = {
    "/.env": r"(?m)^\s*[A-Z0-9_]+\s*=",
    "/.git/config": r"\[core\]|repositoryformatversion",
    "/config.json": r"(?i)api[_-]?key|secret|password|token",
    "/backup.sql": r"(?i)CREATE TABLE|INSERT INTO",
    "/phpinfo.php": r"PHP Version",
    "/openapi.json": r'"(openapi|swagger)"\s*:',
    "/swagger.json": r'"(openapi|swagger)"\s*:',
}
AI_BOTS = ["GPTBot", "ClaudeBot", "Google-Extended", "CCBot", "PerplexityBot", "Bytespider"]

def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, ""
    except Exception:
        return None, ""

def txt(name):
    try:
        return " ".join(b.decode() for r in dns.resolver.resolve(name, "TXT") for b in r.strings)
    except Exception:
        return ""

def main(domain):
    base = f"https://{domain}"
    rp = urllib.robotparser.RobotFileParser()
    status, body = fetch(base + "/robots.txt")
    rp.parse(body.splitlines() if status == 200 else [])
    print(f"# {domain}")
    for path, sig in PATHS.items():
        if not rp.can_fetch(UA, base + path):
            print(f"  skip (robots.txt): {path}")
            continue
        status, body = fetch(base + path)
        if status in (403, 429):
            print(f"  {path}: HTTP {status}, stopping requests to this host")
            break
        exposed = status == 200 and re.search(sig, body)
        print(f"  {'EXPOSED' if exposed else 'ok':7} {path} ({status})")
    print("  AI crawlers allowed on / by robots.txt:")
    for bot in AI_BOTS:
        print(f"    {bot}: {'allowed' if rp.can_fetch(bot, base + '/') else 'blocked'}")
    print(f"  SPF:   {'present' if 'v=spf1' in txt(domain) else 'MISSING'}")
    print(f"  DMARC: {'present' if 'v=DMARC1' in txt('_dmarc.' + domain) else 'MISSING'}")

if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: exposure-free.py <domain-you-own>")
    main(sys.argv[1])
