#!/usr/bin/env python3
"""
Website Scanner for Gambling Scam/Phishing Indicators
Detects compromised websites redirecting to gambling scams.
"""

import os
import re
import sys
import json
import csv
import argparse
import textwrap
import threading
import requests
import urllib3
import yaml
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse, urljoin
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import List, Optional

# ---------------------------------------------------------------------------
# ANSI colors 
# ---------------------------------------------------------------------------
if os.name == "nt":
    os.system("")
    try:
        import ctypes
        ctypes.windll.kernel32.SetConsoleMode(
            ctypes.windll.kernel32.GetStdHandle(-11), 7
        )
    except Exception:
        pass

GREEN  = "\033[32m"
RED    = "\033[31m"
YELLOW = "\033[33m"
ORANGE = "\033[38;5;208m"
BOLD   = "\033[1m"
DIM    = "\033[2m"
RESET  = "\033[0m"

COLOR = sys.stdout.isatty()

def paint(text, *colors):
    """Wrap text in ANSI color codes (no-op if colors disabled)."""
    return "".join(colors) + str(text) + RESET if COLOR else str(text)


# Box width (excluding the leading │ char)
WIDTH = 66


# ---------------------------------------------------------------------------
# Result container
# ---------------------------------------------------------------------------
@dataclass
class ScanResult:
    url: str
    timestamp: str
    status_code: int
    is_suspicious: bool
    indicators: List[str] = field(default_factory=list)
    redirect_target: Optional[str] = None
    trackers: List[str] = field(default_factory=list)
    hex_strings: List[str] = field(default_factory=list)
    error: Optional[str] = None
    content_length: int = 0
    debug: List[str] = field(default_factory=list)


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------
class ScamDetector:
    def __init__(self, config: dict, timeout: int = 10, debug: bool = False,
                 insecure: bool = True):
        self.headers = config["headers"]
        self.indicators = config["indicators"]
        self.info_only = set(config["info_only"])
        self.malicious_domains = [d.lower() for d in config["malicious_domains"]]
        self.suspicious_tlds = config["suspicious_tlds"]
        self.trackers = config["trackers"]
        self.redirect_patterns = config["redirect_patterns"]
        self.redirect_skip = config["redirect_skip"]
        self.insecure = insecure
        self.debug = debug
        self.timeout = timeout
        self._local = threading.local()

    @property
    def session(self):
        """One requests.Session per worker thread."""
        if not hasattr(self._local, "session"):
            self._local.session = requests.Session()
            self._local.session.headers.update(self.headers)
        return self._local.session

    @staticmethod
    def _decode_hex(text: str):
        """Find hex strings that decode into URLs."""
        out = []
        for h in re.findall(r"[0-9a-fA-F]{20,}", text):
            if len(h) % 2 == 0:
                try:
                    d = bytes.fromhex(h).decode("utf-8")  # strict: random hashes fail
                except ValueError:
                    continue
                if d.isprintable() and " " not in d and d.startswith(
                        ("http://", "https://", "//", "/", "www.")):
                    out.append((h, d))
        return out

    def _find_redirects(self, html: str):
        """Pull redirect URLs out of inline JS."""
        urls = []
        for p in self.redirect_patterns:
            urls.extend(re.findall(p, html))
        return [u for u in urls
                if u.startswith(("http", "/")) and not any(s in u for s in self.redirect_skip)]

    def _blocked(self, url: str):
        """Return the hostname if it is, or is under, a blocklisted domain."""
        try:
            host = (urlparse(url).hostname or "").rstrip(".")
        except ValueError:
            return None
        if any(host == d or host.endswith("." + d) for d in self.malicious_domains):
            return host
        return None

    def _domain_issues(self, url: str):
        """Suspicious-TLD check."""
        try:
            host = (urlparse(url).hostname or "").rstrip(".")
        except ValueError:
            return []
        for tld in self.suspicious_tlds:
            if host.endswith(tld):
                return [f"Suspicious TLD: {tld} ({host})"]
        return []

    def _add_debug(self, r, exc=None, resp=None):
        """Record exception or response details when --debug is on."""
        if not self.debug:
            return
        if exc is not None:
            r.debug.append(f"{type(exc).__name__}: {exc}")
        if resp is not None:
            r.debug.append(f"HTTP {resp.status_code} {resp.reason} "
                           f"in {resp.elapsed.total_seconds():.2f}s")
            r.debug.extend(f"{k}: {v}" for k, v in resp.headers.items()
                           if k.lower() != "set-cookie")
            body = " ".join(resp.text[:500].split())
            if body:
                r.debug.append(f"body: {body}")

    def scan(self, url: str) -> ScanResult:
        """Fetch a URL and check it against all indicators."""
        r = ScanResult(url, datetime.now().isoformat(), 0, False)

        resp = None
        try:
            tls_problem = False
            try:
                resp = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            except requests.exceptions.SSLError as e:
                # Retry only for certificate failures, unless --verify is set
                if not (self.insecure and "CERTIFICATE_VERIFY_FAILED" in str(e)):
                    raise
                tls_problem = True
                self._add_debug(r, e)
                resp = self.session.get(url, timeout=self.timeout,
                                        allow_redirects=False, verify=False)
            r.status_code = resp.status_code
            html = resp.text
            r.content_length = len(html)

            found = []   # strong evidence, drives the verdict
            info = []    # context only
            targets = [] # everywhere the page tries to send the visitor
            if tls_problem:
                info.append("TLS certificate not verified")

            if resp.status_code in (301, 302, 303, 307, 308):
                loc = resp.headers.get("Location", "")
                if loc:
                    loc = urljoin(url, loc)
                    r.redirect_target = loc
                    targets.append(loc)
                    info.append(f"HTTP redirect to {loc}")

            for label, pattern in self.indicators.items():
                if re.search(pattern, html, re.I | re.S):
                    (info if label in self.info_only else found).append(label)

            hexes = self._decode_hex(html)
            if hexes:
                r.hex_strings = [f"{h} -> {d}" for h, d in hexes[:3]]
                found.append("Hex-encoded payload")
                found.append(f"{len(hexes)} hex-encoded string(s)")
                decoded = [urljoin(url, d) for _, d in hexes]
                targets.extend(decoded)
                r.redirect_target = r.redirect_target or decoded[0]

            redirects = self._find_redirects(html)
            if redirects:
                first = urljoin(url, redirects[0])
                targets.extend(urljoin(url, u) for u in redirects)
                r.redirect_target = r.redirect_target or first
                info.append(f"JS redirect -> {first}")

            hosts = {self._blocked(u) for u in [url, *targets]} - {None}
            found.extend(f"Known malicious domain: {h}" for h in sorted(hosts))
            for u in dict.fromkeys([url, *targets]):
                found.extend(i for i in self._domain_issues(u) if i not in found)

            r.trackers = [p for p in self.trackers if re.search(p, html, re.I)]
            r.indicators = found + info
            r.is_suspicious = bool(found)

        # SSLError and ConnectTimeout subclass ConnectionError; details go to --debug
        except requests.exceptions.Timeout as e:
            self._add_debug(r, e)
            r.error = "timeout"
        except requests.exceptions.ConnectionError as e:
            r.error = "connection error"
            self._add_debug(r, e)
        except Exception as e:
            r.error = str(e)
            self._add_debug(r, e)

        if resp is not None and (r.error or resp.status_code >= 400):
            self._add_debug(r, resp=resp)

        return r


# ---------------------------------------------------------------------------
# Display helpers
# ---------------------------------------------------------------------------
def _verdict(r: ScanResult):
    """Return (label, color) based on the result state."""
    if r.error:
        return f"ERROR — {r.error}", YELLOW
    if r.is_suspicious:
        return "SUSPICIOUS", RED
    return "CLEAN", GREEN


def _truncate(text: str, width: int) -> str:
    """Cut text to width, adding ellipsis if it was longer."""
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= width else text[: width - 3] + "..."


def print_result(r: ScanResult):
    """Print one result as a self-contained box."""
    label, color = _verdict(r)
    url_color = ORANGE if r.error else color

    # Top border: ┌─ VERDICT ─────...
    title = f" {label} "
    fill = max(0, WIDTH - len(title) - 2)
    print()
    print(paint("┌─", color) + paint(title, color, BOLD) + paint("─" * fill + "┐", color))

    # URL line
    url_line = _truncate(r.url, WIDTH - 2)
    print(paint("│ ", color) + paint(url_line, url_color, BOLD))

    # Body
    body = []
    if r.status_code:
        s_color = RED if r.status_code >= 400 else (YELLOW if r.status_code >= 300 else GREEN)
        body.append(("status", paint(r.status_code, s_color)))
    if r.redirect_target:
        body.append(("redirect", paint(_truncate(r.redirect_target, WIDTH - 14), YELLOW)))
    if r.content_length:
        body.append(("size", f"{r.content_length} bytes"))

    if body:
        print(paint("│", color))
        for key, value in body:
            print(paint("│ ", color) + f"{paint(key, DIM):<18} {value}")

    # Indicators
    if r.indicators:
        print(paint("│", color))
        print(paint("│ ", color) + paint("indicators", BOLD))
        for ind in r.indicators:
            print(paint("│ ", color) + f"  • {_truncate(ind, WIDTH - 6)}")

    # Trackers
    if r.trackers:
        print(paint("│", color))
        print(paint("│ ", color) + paint("trackers", BOLD))
        for t in r.trackers:
            print(paint("│ ", color) + f"  • {t}")

    # Hex (decoded URL on its own line to avoid wrapping)
    if r.hex_strings:
        print(paint("│", color))
        print(paint("│ ", color) + paint("hex payload", BOLD))
        for entry in r.hex_strings:
            hex_part, _, url_part = entry.partition(" -> ")
            print(paint("│ ", color) + f"  {_truncate(hex_part, WIDTH - 6)}")
            print(paint("│ ", color) + f"    -> {paint(_truncate(url_part, WIDTH - 10), YELLOW)}")

    # Debug details, wrapped rather than truncated
    if r.debug:
        print(paint("│", color))
        print(paint("│ ", color) + paint("debug", BOLD))
        for line in r.debug:
            for part in textwrap.wrap(line, WIDTH - 4):
                print(paint("│ ", color) + f"  {_truncate(part, WIDTH - 4)}")

    # Bottom border
    print(paint("└" + "─" * (WIDTH - 1) + "┘", color))


def print_summary(results: List[ScanResult]):
    """Total / clean / suspicious / errored counts."""
    clean   = [r for r in results if not r.is_suspicious and not r.error]
    bad     = [r for r in results if r.is_suspicious]
    errored = [r for r in results if r.error]

    print()
    print(paint("┌─ SUMMARY " + "─" * (WIDTH - 11) + "┐", BOLD))
    print(paint("│ ", BOLD) + f"{'Total scanned':<18} {len(results)}")
    print(paint("│ ", BOLD) + f"{'Clean':<18} {paint(len(clean), GREEN)}")
    print(paint("│ ", BOLD) + f"{'Suspicious':<18} {paint(len(bad), RED)}")
    print(paint("│ ", BOLD) + f"{'Errors':<18} {paint(len(errored), YELLOW)}")
    print(paint("└" + "─" * (WIDTH - 1) + "┘", BOLD))

    if bad:
        print()
        print(paint("Suspicious URLs", RED, BOLD))
        for r in bad:
            print(f"  {paint('•', RED)} {r.url}")
            if r.redirect_target:
                print(f"      {paint('->', DIM)} {r.redirect_target}")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------
def load_config(path):
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.safe_load(f)
    except (OSError, yaml.YAMLError) as e:
        sys.exit(f"Cannot load config {path}: {e}")


def parse_args():
    ap = argparse.ArgumentParser(description="Detect SEO-hijacked pages.")
    ap.add_argument("urls", nargs="*", help="domains or URLs to scan (overrides --file)")
    ap.add_argument("-f", "--file", help="domain list")
    ap.add_argument("-o", "--output", help="JSON report")
    ap.add_argument("--csv", metavar="PATH", help="also write a CSV report")
    ap.add_argument("-w", "--workers", type=int, help="parallel scans")
    ap.add_argument("-t", "--timeout", type=int, help="seconds")
    ap.add_argument("-k", "--keywords", metavar="PATH",
                    help="also try each word in this file as a path on every site "
                         "(authorised targets only)")
    ap.add_argument("-d", "--debug", action="store_true",
                    help="show exception and response details for failed requests")
    ap.add_argument("--verify", action="store_true",
                    help="report certificate failures as errors instead of scanning")
    ap.add_argument("-c", "--config",
                    default=os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                         "config.yml"),
                    help="settings file")
    args = ap.parse_args()
    if not args.verify:
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
    return args


def expand(urls, words):
    """Return site-root + keyword guesses that are not already in urls."""
    guesses = []
    for u in urls:
        parts = urlparse(u)
        root = f"{parts.scheme}://{parts.netloc}/"
        guesses.extend(urljoin(root, w.lstrip("/")) for w in words
                       if "://" not in w)
    return [g for g in dict.fromkeys(guesses) if g not in urls]


def load_urls(path):
    try:
        with open(path, encoding="utf-8-sig") as f:
            lines = [ln.strip() for ln in f]
    except OSError as e:
        sys.exit(f"Cannot read {path}: {e}")
    return [ln for ln in lines if ln and not ln.startswith("#")]


def write_csv(path, results):
    def safe(v):  # stop spreadsheet formula injection from hostile pages
        v = "; ".join(v) if isinstance(v, list) else v
        return "'" + v if isinstance(v, str) and v.startswith(("=", "+", "-", "@")) else v

    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=list(ScanResult.__dataclass_fields__))
        w.writeheader()
        w.writerows({k: safe(v) for k, v in asdict(r).items()} for r in results)


def main():
    args = parse_args()
    config = load_config(args.config)
    d = config["defaults"]
    args.file = args.file or d["url_file"]
    args.output = args.output or d["output"]
    args.workers = args.workers or d["workers"]
    args.timeout = args.timeout or d["timeout"]
    urls = args.urls or load_urls(args.file)
    # Bare domains are scanned over both schemes; full URLs are kept as given
    urls = list(dict.fromkeys(
        full for u in urls
        for full in ([u] if "://" in u else [f"http://{u}", f"https://{u}"])))
    if not urls:
        sys.exit("No domains to scan.")

    guesses = expand(urls, load_urls(args.keywords)) if args.keywords else []
    if guesses:
        print(f"Trying {len(guesses)} keyword URLs; only suspicious results are shown")
    urls += guesses

    detector = ScamDetector(config, timeout=args.timeout, debug=args.debug,
                            insecure=not args.verify)
    results = []
    done, lock, total = [0], threading.Lock(), len(urls)
    live = sys.stderr.isatty()

    def clear_progress():
        if live:
            sys.stderr.write("\r\033[K")
            sys.stderr.flush()

    def scan_and_count(u):
        r = detector.scan(u)
        with lock:  # counts finished scans, even while an earlier one is slow
            done[0] += 1
            msg = f"Scanned {done[0]}/{total} ({done[0] * 100 // total}%)"
            if live:
                sys.stderr.write(f"\r\033[K{msg}")
                sys.stderr.flush()
            elif done[0] % 50 == 0 or done[0] == total:
                print(msg, file=sys.stderr, flush=True)
        return r

    with ThreadPoolExecutor(max_workers=max(1, args.workers)) as pool:
        for r in pool.map(scan_and_count, urls):  # keeps input order
            results.append(r)
            failed = args.debug and (r.error or (r.status_code >= 400 and r.status_code != 404))  # --debug shows failures
            if not args.keywords or r.is_suspicious or failed:
                with lock:
                    clear_progress()
                    print_result(r)
                    sys.stdout.flush()
    clear_progress()
    print_summary(results)

    report = {
        "scan_timestamp": datetime.now().isoformat(),
        "total_scanned": len(results),
        "suspicious_count": sum(r.is_suspicious for r in results),
        "results": [asdict(r) for r in results],
    }
    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)

    print()
    print(f"Report saved to {args.output}")
    if args.csv:
        write_csv(args.csv, results)
        print(f"CSV saved to {args.csv}")


if __name__ == "__main__":
    main()