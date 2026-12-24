"""Offline defensive email inspection; not an authentication or reputation verifier."""
from __future__ import annotations

import argparse
import ipaddress
import json
import re
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

MAX_BYTES = 5 * 1024 * 1024
DOC_NETS = tuple(ipaddress.ip_network(n) for n in (
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32"
))
AUTH_RE = re.compile(r"\b(spf|dkim|dmarc|arc)\s*=\s*([a-z][a-z0-9_-]*)\b", re.I)
DOMAIN_RE = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?", re.I)
ADMIN_RE = re.compile(r"\b(?:administrative settings|admin settings|verify (?:your )?account|confirm (?:your )?account|update (?:your )?api hooks)\b", re.I)


def normalize_host(value: str) -> str:
    """IDNA normalization, case folding and trailing DNS-dot removal."""
    try:
        return value.rstrip(".").encode("idna").decode("ascii").lower()
    except (UnicodeError, ValueError):
        return ""


def label_host(label: str) -> str:
    """Only domain-shaped or HTTP(S) URL-shaped anchor labels, not arbitrary prose."""
    label = label.strip()
    if label.casefold().startswith(("http://", "https://")):
        try:
            label = urlsplit(label).hostname or ""
        except ValueError:
            return ""
    normalized = normalize_host(label)
    return normalized if DOMAIN_RE.fullmatch(normalized) else ""


def href_host(href: str) -> str:
    try:
        parsed = urlsplit(href.strip())
        if parsed.scheme.lower() not in ("http", "https"):
            return ""
        host = normalize_host(parsed.hostname or "")
        if DOMAIN_RE.fullmatch(host):
            return host
        try:
            return str(ipaddress.ip_address(host))
        except ValueError:
            return ""
    except ValueError:
        return ""


def defang(host: str) -> str:
    return host.replace(".", "[.]").replace(":", "[:]")


class AnchorParser(HTMLParser):
    """Collect textual anchor labels and href attributes without rendering HTML."""
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.current: tuple[str, list[str]] | None = None
        self.anchors: list[tuple[str, str]] = []
        self.body_text: list[str] = []
        self.ignored_depth = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style"}:
            self.ignored_depth += 1
        if tag == "a" and not self.ignored_depth:
            self.finish_anchor()
            self.current = (dict(attrs).get("href") or "", [])

    def handle_endtag(self, tag):
        if tag in {"script", "style"} and self.ignored_depth:
            self.ignored_depth -= 1
        if tag == "a":
            self.finish_anchor()

    def handle_data(self, data):
        if not self.ignored_depth:
            self.body_text.append(data)
            if self.current is not None:
                self.current[1].append(data)

    def finish_anchor(self):
        if self.current is not None:
            href, pieces = self.current
            self.anchors.append(("".join(pieces), href))
            self.current = None


def declared_claims(message) -> dict[str, str]:
    collected = {k: set() for k in ("spf", "dkim", "dmarc", "arc")}
    for header in message.get_all("Authentication-Results", []):
        # Ignore simple parenthesized comments and the authserv-id segment.
        # This is intentionally a heuristic, not a complete RFC parser.
        cleaned = re.sub(r"\([^()]*\)", "", str(header))
        for segment in cleaned.split(";")[1:]:
            found = AUTH_RE.match(segment.strip())
            if found:
                collected[found[1].lower()].add(found[2].lower())
    return {
        method: "unknown" if not values else (
            next(iter(values)) if len(values) == 1 else "conflicting"
        )
        for method, values in collected.items()
    }


def documentation_ips(header_values: list[str]) -> list[str]:
    found = set()
    for header in header_values:
        for token in re.findall(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|\[[0-9a-fA-F:]+\]", header):
            try:
                addr = ipaddress.ip_address(token.strip("[]"))
            except ValueError:
                continue
            if any(addr.version == net.version and addr in net for net in DOC_NETS):
                found.add(str(addr))
    return sorted(found)


def analyze_bytes(raw: bytes) -> dict:
    if len(raw) > MAX_BYTES:
        raise ValueError(f"Message exceeds {MAX_BYTES} bytes")
    message = BytesParser(policy=policy.default).parsebytes(raw)
    header_values = [str(v) for h in ("Received", "X-Originating-IP")
                     for v in message.get_all(h, [])]
    doc_ips = documentation_ips(header_values)
    markers = []
    # Inspect literal signature/hash values rather than d=example.org, selector,
    # or other fields that can legitimately contain a word such as "example".
    signature_values = [
        match.group(1).strip()
        for h in ("DKIM-Signature", "ARC-Seal", "ARC-Message-Signature")
        for value in message.get_all(h, [])
        for match in re.finditer(r"(?:^|;)\s*(?:b|bh)\s*=\s*([^;]+)", str(value), re.I)
    ]
    signature_placeholder = any(
        re.search(r"placeholder|simulation|example", value, re.I)
        for value in signature_values
    )
    if doc_ips:
        markers.append("documentation_ip_in_claimed_route")
    if any("grayarea-promo" in str(v).lower() for v in message.get_all("X-Campaign-ID", [])):
        markers.append("simulation_like_campaign_marker")

    mismatches = set()
    html_link_count = 0
    attachment_count = 0
    body_text = []
    parse_warnings = set()
    has_simulation_boundary = False
    # Do not analyze attached or forwarded messages as if they were the outer body.
    def inspect(part):
        nonlocal html_link_count, attachment_count, has_simulation_boundary
        if part.get_content_disposition() == "attachment" or part.get_filename():
            attachment_count += 1
            return
        if part.defects:
            parse_warnings.update(type(defect).__name__ for defect in part.defects)
        if part.get_content_maintype() == "multipart":
            if "simengine" in (part.get_boundary() or "").lower():
                has_simulation_boundary = True
            for child in part.iter_parts():
                inspect(child)
            return
        if part.get_content_type() not in ("text/plain", "text/html"):
            return
        try:
            content = part.get_content()
        except (LookupError, UnicodeError, ValueError):
            parse_warnings.add("text_decode_failed")
            return
        if not isinstance(content, str):
            return
        if part.get_content_type() == "text/plain":
            body_text.append(content)
            return
        parser = AnchorParser()
        parser.feed(content)
        parser.close()
        parser.finish_anchor()
        body_text.extend(parser.body_text)
        for label, href in parser.anchors:
            target = href_host(href)
            if not target:
                continue
            html_link_count += 1
            display = label_host(label)
            if display and display != target:
                mismatches.add((display, target))
    inspect(message)
    if has_simulation_boundary:
        markers.insert(0, "explicit_simulation_boundary")
    if signature_placeholder:
        markers.insert(1 if has_simulation_boundary else 0, "signature_placeholder")

    admin_request = bool(ADMIN_RE.search(" ".join(body_text)))
    if markers:
        assessment = "simulation_indicators_present"
    elif mismatches or admin_request:
        assessment = "review_recommended"
    else:
        assessment = "no_supported_signal_observed"

    return {
        "schema_version": "1.0",
        "event_type": "email_analysis",
        "attachment_count": attachment_count,
        "html_http_link_count": html_link_count,
        "link_mismatch_count": len(mismatches),
        "link_mismatches": [
            {"display_host": defang(a), "href_host": defang(b)}
            for a, b in sorted(mismatches)
        ],
        "admin_request": admin_request,
        "simulation_marker_count": len(markers),
        "simulation_markers": markers,
        "documentation_ips": [defang(ip) for ip in doc_ips],
        "declared_authentication": declared_claims(message),
        "authentication_verified": False,
        "assessment": assessment,
        "parse_warnings": sorted(parse_warnings),
        "limitations": [
            "Offline heuristics; no DNS, signature, reputation or redirect verification.",
            "Exact-host comparison can flag benign aliases and tracking links.",
            "Campaign-context markers are review signals, not authorization proof.",
            "No supported signal does not mean safe."
        ]
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("message", type=Path, help="Local EML file; no network activity")
    parser.add_argument("--compact", action="store_true", help="Single-line JSON")
    args = parser.parse_args()
    try:
        with args.message.open("rb") as source:
            result = analyze_bytes(source.read(MAX_BYTES + 1))
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Analysis failed: {exc}\n")
    print(json.dumps(result, indent=None if args.compact else 2, ensure_ascii=True))


if __name__ == "__main__":
    main()
