#!/usr/bin/env python3
"""Check a website's HTTP security headers and cookies."""
import argparse
import json
import re
import sys
import urllib.error
import urllib.request
from urllib.parse import urlsplit

ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3}
SIX_MONTHS = 15552000


def finding(severity, title, fix):
    return {"severity": severity, "title": title, "fix": fix}


def parse_csp(value):
    """Return {directive: [sources]}. The first copy of a directive wins, as in browsers."""
    policy = {}
    for part in value.split(";"):
        words = part.split()
        if words:
            policy.setdefault(words[0].lower(), [w.lower() for w in words[1:]])
    return policy


def check_csp(values):
    if not values:
        return [finding("medium", "No Content-Security-Policy", "Add a policy, starting with default-src 'self'")]
    results = []
    policies = [parse_csp(v) for v in values]
    # Every policy must allow a script, so one strict policy is enough.
    problems = []
    for policy in policies:
        scripts = policy.get("script-src", policy.get("default-src"))
        issues = []
        if scripts is None:
            issues.append("CSP does not limit scripts")
        else:
            guarded = any(s.startswith(("'nonce-", "'sha256-", "'sha384-", "'sha512-")) for s in scripts)
            if "'unsafe-inline'" in scripts and not guarded:
                issues.append("CSP allows inline scripts")
            if "'unsafe-eval'" in scripts:
                issues.append("CSP allows eval")
            if {"*", "http:", "https:", "data:"} & set(scripts) and "'strict-dynamic'" not in scripts:
                issues.append("CSP allows scripts from very broad sources")
        problems.append(set(issues))
    for issue in sorted(set.intersection(*problems)):
        results.append(finding("medium", issue, "Use nonces or hashes and list only the script sources you need"))
    return results


def check_cookie(raw, https):
    first, *attributes = [p.strip() for p in raw.split(";")]
    name = first.split("=", 1)[0]
    flags = {a.split("=", 1)[0].strip().lower(): a.split("=", 1)[-1].strip().lower() for a in attributes}
    results = []
    if https and "secure" not in flags:
        results.append(finding("medium", f"Cookie {name} has no Secure flag", "Add Secure so it is only sent over HTTPS"))
    if "httponly" not in flags:
        results.append(finding("low", f"Cookie {name} has no HttpOnly flag", "Add HttpOnly unless scripts must read it"))
    if "samesite" not in flags:
        results.append(finding("low", f"Cookie {name} has no SameSite setting", "Set SameSite=Lax or Strict"))
    elif flags["samesite"] == "none" and "secure" not in flags:
        results.append(finding("medium", f"Cookie {name} uses SameSite=None without Secure", "Add Secure"))
    return results


def analyse(url, headers):
    """Check a list of (name, value) response headers."""
    https = urlsplit(url).scheme == "https"
    values = {}
    for name, value in headers:
        values.setdefault(name.lower(), []).append(value.strip())
    get = lambda name: values.get(name, [""])[0]
    results = []

    if not https:
        results.append(finding("high", "Page is not served over HTTPS", "Serve the site over HTTPS and redirect HTTP to it"))
    else:
        match = re.search(r"max-age\s*=\s*\"?(\d+)", get("strict-transport-security"), re.I)
        if not match:
            results.append(finding("medium", "No valid Strict-Transport-Security header", "Add max-age=31536000 once HTTPS works everywhere"))
        elif int(match[1]) < SIX_MONTHS:
            results.append(finding("low", "Strict-Transport-Security lasts under six months", "Raise max-age to 31536000"))

    csp = values.get("content-security-policy", [])
    results += check_csp(csp)
    framed = any("frame-ancestors" in parse_csp(v) for v in csp)
    if not framed and get("x-frame-options").lower() not in ("deny", "sameorigin"):
        results.append(finding("medium", "Other sites can place this page in a frame", "Add frame-ancestors 'self' to the CSP"))
    if get("x-content-type-options").lower() != "nosniff":
        results.append(finding("low", "No X-Content-Type-Options: nosniff", "Add the header to stop content type guessing"))
    if not get("referrer-policy"):
        results.append(finding("info", "No Referrer-Policy", "Consider strict-origin-when-cross-origin"))
    if not get("permissions-policy"):
        results.append(finding("info", "No Permissions-Policy", "Turn off browser features the site does not use"))
    for name in ("server", "x-powered-by"):
        if re.search(r"\d+\.\d+", get(name)):
            results.append(finding("low", f"{name} header shows a version: {get(name)}", "Hide version numbers"))
    for raw in values.get("set-cookie", []):
        results += check_cookie(raw, https)
    return sorted(results, key=lambda r: -ORDER[r["severity"]])


def fetch(url, timeout=10):
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("Enter an http or https address")
    request = urllib.request.Request(url, headers={"User-Agent": "headercheck/1.0"})
    try:
        response = urllib.request.urlopen(request, timeout=timeout)
    except urllib.error.HTTPError as error:
        response = error  # Error pages have headers too.
    with response:
        return response.geturl(), response.status, response.headers.items()


def printable(text):
    """Headers come from the server, so remove terminal control characters."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("url")
    parser.add_argument("--json", action="store_true", help="print JSON")
    parser.add_argument("--fail-on", choices=ORDER, default="medium", help="lowest severity that gives exit code 1")
    args = parser.parse_args(argv)
    try:
        url, status, headers = fetch(args.url)
    except (ValueError, OSError) as error:
        print(f"Could not check the site: {error}", file=sys.stderr)
        return 2
    results = analyse(url, headers)
    if args.json:
        print(json.dumps({"url": url, "status": status, "findings": results}, indent=2))
    else:
        print(f"{printable(url)} (HTTP {status})\n")
        for r in results:
            print(f"[{r['severity'].upper():6}] {printable(r['title'])}\n         Fix: {r['fix']}")
        print(f"\n{len(results)} finding(s)")
    return int(any(ORDER[r["severity"]] >= ORDER[args.fail_on] for r in results))


if __name__ == "__main__":
    sys.exit(main())
