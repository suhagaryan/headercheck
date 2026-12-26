# headercheck

Checks a website's security headers and cookies, explains each problem and suggests a fix.

**Level:** beginner. **Needs:** Python 3.10 or later, with no other packages.

## Use

```bash
python3 headercheck.py example.com
python3 headercheck.py https://example.com --json
python3 headercheck.py example.com --fail-on high
```

It sends one normal page request and follows redirects. Results describe the final page.

Exit codes: `0` nothing at or above the chosen severity, `1` findings, `2` could not check. This makes it easy to use in a build pipeline.

## What it checks

- HTTPS and `Strict-Transport-Security`
- `Content-Security-Policy`, including inline scripts, `eval` and broad sources
- Protection against framing
- `X-Content-Type-Options`, `Referrer-Policy` and `Permissions-Policy`
- `Secure`, `HttpOnly` and `SameSite` on cookies
- Version numbers in server headers

Cookie values are never printed.

## Limits

A missing header is a missing layer of defence, not proof that a site can be attacked. The tool checks one page and does not read policies set in HTML `<meta>` tags.

## Test

```bash
python3 -m unittest -v
```

## License

MIT. See `LICENSE`.
