from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Dict, Optional, Tuple


@dataclass(frozen=True)
class AdvisoryEntry:
    package: str
    ecosystem: str
    max_vulnerable_version: str
    safe_version: str
    cve_id: str
    severity: str  # critical | high | medium | low
    title: str
    description: str


PYTHON_CVE_CATALOG: Dict[str, AdvisoryEntry] = {
    "pyyaml": AdvisoryEntry(
        package="PyYAML",
        ecosystem="pypi",
        max_vulnerable_version="5.3.1",
        safe_version="6.0.2",
        cve_id="CVE-2020-14343",
        severity="critical",
        title="Arbitrary code execution in PyYAML < 5.4",
        description="PyYAML before 5.4 allows arbitrary Python object execution via yaml.load / FullLoader on untrusted YAML payloads.",
    ),
    "flask": AdvisoryEntry(
        package="Flask",
        ecosystem="pypi",
        max_vulnerable_version="2.2.4",
        safe_version="3.1.0",
        cve_id="CVE-2023-30861",
        severity="high",
        title="Session cookie caching leak in legacy Flask",
        description="Legacy Flask versions omit Vary: Cookie on certain responses, allowing reverse proxies to cache authenticated session cookies across users.",
    ),
    "requests": AdvisoryEntry(
        package="requests",
        ecosystem="pypi",
        max_vulnerable_version="2.30.0",
        safe_version="2.32.3",
        cve_id="CVE-2023-32681",
        severity="high",
        title="Proxy-Authorization header leak in requests < 2.31.0",
        description="Unintended leak of Proxy-Authorization headers to destination servers during cross-origin HTTP redirects.",
    ),
    "urllib3": AdvisoryEntry(
        package="urllib3",
        ecosystem="pypi",
        max_vulnerable_version="1.26.17",
        safe_version="2.2.3",
        cve_id="CVE-2023-45803",
        severity="medium",
        title="Request body not stripped on 303 redirects in urllib3",
        description="Legacy urllib3 1.x retains sensitive request bodies and Cookie headers across cross-origin redirects.",
    ),
    "pyjwt": AdvisoryEntry(
        package="PyJWT",
        ecosystem="pypi",
        max_vulnerable_version="2.3.0",
        safe_version="2.10.1",
        cve_id="CVE-2022-29217",
        severity="critical",
        title="JWT key confusion vulnerability in PyJWT < 2.4.0",
        description="Attackers can forge signatures via algorithm/key confusion when explicit algorithm allow-lists are missing.",
    ),
    "cryptography": AdvisoryEntry(
        package="cryptography",
        ecosystem="pypi",
        max_vulnerable_version="41.0.5",
        safe_version="43.0.3",
        cve_id="CVE-2023-49083",
        severity="high",
        title="NULL pointer dereference & legacy TLS flaws in cryptography",
        description="Outdated cryptography wheels expose PKCS7/TLS parsing crashes and lack modern OpenSSL 3 security fixes.",
    ),
    "django": AdvisoryEntry(
        package="Django",
        ecosystem="pypi",
        max_vulnerable_version="3.2.23",
        safe_version="5.1.3",
        cve_id="CVE-2024-24680",
        severity="high",
        title="Denial of Service in legacy Django template filters",
        description="End-of-life Django 3.x branch lacks security patches for template DoS and SQL injection edge cases.",
    ),
    "jinja2": AdvisoryEntry(
        package="Jinja2",
        ecosystem="pypi",
        max_vulnerable_version="3.1.3",
        safe_version="3.1.4",
        cve_id="CVE-2024-34064",
        severity="medium",
        title="HTML attribute injection in xmlattr filter",
        description="Jinja2 before 3.1.4 permits whitespace characters in xmlattr keys, enabling XSS attribute injection.",
    ),
}

NPM_CVE_CATALOG: Dict[str, AdvisoryEntry] = {
    "lodash": AdvisoryEntry(
        package="lodash",
        ecosystem="npm",
        max_vulnerable_version="4.17.20",
        safe_version="4.17.21",
        cve_id="CVE-2021-23337",
        severity="critical",
        title="Command injection & prototype pollution in lodash < 4.17.21",
        description="Legacy lodash template() and zipObjectDeep() permit command injection and prototype pollution.",
    ),
    "express": AdvisoryEntry(
        package="express",
        ecosystem="npm",
        max_vulnerable_version="4.18.2",
        safe_version="4.21.1",
        cve_id="CVE-2024-29041",
        severity="high",
        title="Open redirect vulnerability in Express < 4.19.2",
        description="Malformed URLs passed to res.redirect() can redirect users to untrusted external origins.",
    ),
    "jquery": AdvisoryEntry(
        package="jquery",
        ecosystem="npm",
        max_vulnerable_version="3.4.1",
        safe_version="3.7.1",
        cve_id="CVE-2019-11358",
        severity="high",
        title="Prototype pollution & XSS in jQuery < 3.5.0",
        description="jQuery.extend(true, ...) modifies Object.prototype and htmlPrefilter allows untrusted script execution.",
    ),
    "minimist": AdvisoryEntry(
        package="minimist",
        ecosystem="npm",
        max_vulnerable_version="1.2.5",
        safe_version="1.2.8",
        cve_id="CVE-2021-44906",
        severity="critical",
        title="Prototype pollution in minimist < 1.2.6",
        description="Unchecked __proto__ keys in CLI argument parsing pollute Object.prototype across the Node runtime.",
    ),
    "axios": AdvisoryEntry(
        package="axios",
        ecosystem="npm",
        max_vulnerable_version="1.5.1",
        safe_version="1.7.7",
        cve_id="CVE-2023-45857",
        severity="high",
        title="XSRF-TOKEN header leakage in axios < 1.6.0",
        description="Confidential XSRF-TOKEN cookies are inadvertently forwarded to third-party hosts.",
    ),
}

DOCKER_EOL_CATALOG: Dict[str, Tuple[str, str, str]] = {
    # prefix -> (safe_image, severity, reason)
    "python:3.6": ("python:3.11-slim", "critical", "Python 3.6 reached End-of-Life in December 2021; base OS receives zero CVE patches."),
    "python:3.7": ("python:3.11-slim", "critical", "Python 3.7 reached End-of-Life in June 2023; OpenSSL and glibc packages are unpatched."),
    "python:3.8": ("python:3.11-slim", "high", "Python 3.8 reached End-of-Life in October 2024; security updates have ended."),
    "node:12": ("node:20-slim", "critical", "Node.js 12 reached End-of-Life in April 2022; V8 and OpenSSL carry critical CVEs."),
    "node:14": ("node:20-slim", "critical", "Node.js 14 reached End-of-Life in April 2023; unpatched HTTP parser & TLS flaws."),
    "node:16": ("node:20-slim", "high", "Node.js 16 reached End-of-Life in September 2023; upgrade to Node 20 LTS."),
    "ubuntu:18.04": ("ubuntu:24.04", "high", "Ubuntu 18.04 LTS standard support ended in May 2023."),
}


def parse_version_tuple(raw: str) -> Tuple[int, ...]:
    cleaned = re.sub(r"^[\^~>=<=\s]+", "", raw.strip())
    nums = re.findall(r"\d+", cleaned)
    if not nums:
        return (0,)
    return tuple(int(n) for n in nums[:4])


def is_version_lte(current: str, ceiling: str) -> bool:
    cur = parse_version_tuple(current)
    max_v = parse_version_tuple(ceiling)
    length = max(len(cur), len(max_v))
    cur_pad = cur + (0,) * (length - len(cur))
    max_pad = max_v + (0,) * (length - len(max_v))
    return cur_pad <= max_pad


def lookup_python_advisory(pkg_name: str, version: Optional[str]) -> Optional[AdvisoryEntry]:
    entry = PYTHON_CVE_CATALOG.get(pkg_name.lower().strip())
    if not entry:
        return None
    if not version:
        return entry
    if is_version_lte(version, entry.max_vulnerable_version):
        return entry
    return None


def lookup_npm_advisory(pkg_name: str, version: Optional[str]) -> Optional[AdvisoryEntry]:
    entry = NPM_CVE_CATALOG.get(pkg_name.lower().strip())
    if not entry:
        return None
    if not version:
        return entry
    if is_version_lte(version, entry.max_vulnerable_version):
        return entry
    return None


def total_catalog_entries() -> int:
    return len(PYTHON_CVE_CATALOG) + len(NPM_CVE_CATALOG) + len(DOCKER_EOL_CATALOG)
