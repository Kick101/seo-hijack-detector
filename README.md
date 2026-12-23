# SEO Hijack Detector

**A lightweight scanner that detects compromised websites redirecting visitors to gambling and phishing scam pages.**

Built for investigating domains that have been hijacked via **SEO poisoning** — the "fake 404 + hidden JS redirect" pattern that serves gambling content to mobile visitors while showing a harmless 404 to everyone else.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
[![License: MITNC-1.0](https://img.shields.io/badge/License-MITNC--1.0-red.svg)](LICENSE)
![Dependencies](https://img.shields.io/badge/dependencies-requests-blue)

---

## Why

Scammers compromise legitimate high-authority domains and inject obfuscated scripts that redirect mobile users to gambling sites. The compromised page usually:

- Returns a **fake 404** to fool the site owner
- **Hex-encodes** the redirect URL so it's not obvious in the source
- Uses **`noindex, nofollow`** so search engines drop the page
- Only fires the redirect for **Android user agents**

This tool automates the detection of all of the above.

---

## What it detects

| Indicator | Description |
|---|---|
| **Hex-encoded payloads** | Obfuscated URLs embedded as hex strings in JavaScript |
| **Fake 404 pages** | A `<title>404</title>` page containing a hidden redirect script |
| **JavaScript redirects** | `location.replace()`, `window.location`, `go()`, etc. (context only) |
| **Cloaking** | `noindex, nofollow` meta tags combined with redirect logic |
| **Known malicious domains** | Blocklist in `config.yml`, including subdomains |
| **Suspicious TLDs** | `.top`, `.xyz`, `.win`, `.bid`, `.loan`, `.pw`, and others |
| **Trackers** | Chinese analytics SDKs (`sdk.51.la`, `cnzz`, `umeng`), plus GA/GTM |

---

## Screenshot

<img width="1352" height="968" alt="image" src="https://github.com/user-attachments/assets/dca4bfbc-3e71-4922-90ed-fb7b9fc73e3a" />

```
┌─ SUSPICIOUS ────────────────────────────────────────────────┐
│ https://example.com/apps-official-game
│
│ status             200
│ redirect           https://ppe7l.inonline.games
│ size               1600 bytes
│
│ indicators
│   • Hex-encoded payload
│   • Fake 404 redirect
│   • JS redirect
│   • Cloaking (noindex+redir)
│   • 1 hex-encoded string(s)
│
│ hex payload
│   68747470733a2f2f7070653763...
│     -> https://ppe7l.inonline.games
└──────────────────────────────────────────────────────────────┘

┌─ CLEAN ─────────────────────────────────────────────────────┐
│ https://example.com
│
│ status             200
│ size               1256 bytes
└──────────────────────────────────────────────────────────────┘

┌─ SUMMARY ───────────────────────────────────────────────────┐
│ Total scanned      4
│ Clean              1
│ Suspicious         2
│ Errors             1
└──────────────────────────────────────────────────────────────┘
```

---

## Install

```bash
git clone https://github.com/Kick101/seo-hijack-detector.git
cd seo-hijack-detector
pip install -r requirements.txt
```

---

## Usage

Add domains or URLs to `gambling-urls.txt`, one per line (`#` for comments):

```
example.com
https://example.org/suspicious-path
```

Bare domains are scanned over both `http://` and `https://`.

```bash
python seo-hijack-detector.py                          # scan gambling-urls.txt
python seo-hijack-detector.py example.com              # scan one domain
python seo-hijack-detector.py -f domains.txt -w 5      # custom list, 5 workers
python seo-hijack-detector.py -k keywords.txt          # also try keyword paths
```

| Option | Purpose |
|---|---|
| `-f`, `--file` | Domain list |
| `-o`, `--output` | JSON report (default `scan_results.json`) |
| `--csv PATH` | Also write a CSV report |
| `-w`, `--workers` | Parallel scans (default 10) |
| `-t`, `--timeout` | Request timeout in seconds |
| `-k`, `--keywords` | Try each word as a path on every site; only suspicious results are printed |
| `-d`, `--debug` | Show exception and response details for failed requests |
| `--verify` | Treat certificate failures as errors |
| `-c`, `--config` | Alternative settings file |

By default, a certificate verification failure is retried **without** verification and marked `TLS certificate not verified`.

Reports can contain details of compromised systems. Do not commit them to a public repository.

---

## How it works

For each URL the scanner:

1. **Fetches the page** with a mobile Android user-agent and a search-engine referrer, without following redirects
2. **Matches the signatures** in `config.yml` against the HTML
3. **Decodes hex strings** and keeps those that are readable URLs or paths
4. **Extracts redirect URLs** from inline JavaScript
5. **Checks every destination** against the blocklist and suspicious TLDs
6. **Prints a result box** and writes a JSON report

JavaScript redirects, storage use and beacons are reported as context and do not make a page suspicious alone. A cloaking or fake-404 match is also discounted when every extracted destination is on the same site.

---

## Background: what is SEO hijacking?

SEO hijacking is a class of attack where an adversary:

1. Gains write access to a legitimate, high-authority website — via a vulnerable CMS plugin, stolen credentials, or an exposed admin panel
2. Injects pages or scripts that only activate for **search engine crawlers and mobile users**
3. Redirects those visitors to a gambling, adult, or phishing site
4. Serves a **fake 404** to the actual site owner so they don't notice

Victims are usually government portals, universities, and small-business sites with outdated CMS installs. The compromised domain's authority is abused to rank the scam pages in Google, while the site owner has no idea anything is wrong.

The obvious redirect makes it detectable — that's what this tool looks for.

---

## Customization

All detection settings are in `config.yml`: request headers, indicator patterns, `info_only` rules, blocklist, suspicious TLDs, trackers, redirect patterns and defaults.

```yaml
malicious_domains:
  - inonline.games      # subdomains are matched too
  - your-new-domain.example
```

To make a noisy indicator informational, add its name under `info_only`. Keyword paths live in `keywords.txt`.

---

## Limitations

- **Regex-based, not a browser.** JavaScript is not executed and external `.js` files are not fetched.
- **False positives and negatives happen.** Verify suspicious results in the page source. A clean result does not prove a site is safe.
- **Static blocklist.** It is curated by hand.
- **No threat-intel integration yet.**
- **Only inspects the requested page.** It does not follow redirects or crawl links.

---

## Roadmap

- [ ] VirusTotal / URLScan.io integration
- [ ] Optional Playwright mode for JS-rendered redirects
- [x] CSV output alongside JSON
- [x] Config file instead of editing constants
- [x] Concurrency with `ThreadPoolExecutor`
- [ ] UI

---

## Contributing

Pull requests welcome. If you find a new scam pattern or a false positive, open an issue with:

- The URL (or a sanitized version)
- The HTML snippet that matched
- What the correct verdict should be

Please do not open issues containing live scam URLs without sanitizing them first.

---

## Disclaimer

This tool is intended for **defensive security research and incident response**. Only scan domains you own or have explicit permission to investigate. Do not use it to attack, overload, or enumerate systems you don't control.

The author takes no responsibility for misuse.

---

## License

[MIT + NO CLAUDE (MITNC-1.0)](LICENSE). Source-available, not an OSI open source license: it excludes Anthropic from the rights it grants.