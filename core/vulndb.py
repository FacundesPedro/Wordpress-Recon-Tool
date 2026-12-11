"""Vulnerability database abstraction layer.

Provides unified access to WPVulnerability.net (free, no key) and WPScan API
(key-required) with in-memory caching and automatic fallback.
"""

import time
from dataclasses import dataclass
from typing import Literal, Optional

import httpx

BASE_WPVULN = "https://www.wpvulnerability.net"
BASE_WPSCAN_API = "https://wpscan.com/api/v3"

FindingSeverity = Literal["info", "low", "medium", "high", "critical"]


def cvss_to_severity(score: Optional[float]) -> str:
    """Map a CVSS score (0-10) to a severity string."""
    if score is None:
        return "info"
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low"


@dataclass
class CveFinding:
    """A single CVE record returned from a vulnerability database query.

    Attributes:
        id: CVE identifier (e.g. CVE-2024-12345)
        title: Human-readable title
        description: Short description of the vulnerability
        cvss_score: CVSS base score (0-10)
        cvss_vector: CVSS vector string
        severity: Mapped severity string (info/low/medium/high/critical)
        fixed_in: Version where the vulnerability is fixed, if known
        published: Publication date string
        source: Source database name (wpvulnerability or wpscan)
    """
    id: str
    title: str
    description: str
    cvss_score: Optional[float] = None
    cvss_vector: str = ""
    severity: str = "info"
    fixed_in: Optional[str] = None
    published: str = ""
    source: str = ""
    min_version: Optional[str] = None


class CacheMixin:
    """Mixin providing TTL-based in-memory cache for vulnerability results."""

    def __init__(self, cache_ttl: int = 300):
        self._cache: dict[str, tuple[float, list[CveFinding]]] = {}
        self._cache_ttl = cache_ttl
        # Set when a lookup fails in a way that says nothing about the
        # target (network error / 5xx), so callers can distinguish "no
        # vulnerabilities" from "database unreachable".
        self.unavailable = False
        self.last_error: Optional[str] = None

    def _mark_unavailable(self, error: str) -> None:
        self.unavailable = True
        # Keep the first error; it is the most representative.
        if not self.last_error:
            self.last_error = error[:200]

    def _cache_get(self, key: str) -> Optional[list[CveFinding]]:
        """Get cached vulnerability results if within TTL."""
        entry = self._cache.get(key)
        if entry is None:
            return None
        ts, data = entry
        if time.monotonic() - ts > self._cache_ttl:
            del self._cache[key]
            return None
        return data

    def _cache_set(self, key: str, data: list[CveFinding]) -> None:
        """Cache vulnerability results with current timestamp."""
        self._cache[key] = (time.monotonic(), data)


class WPVulnerabilityClient(CacheMixin):
    """Client for the WPVulnerability.net API (free, no API key required)."""
    def __init__(self, cache_ttl: int = 300):
        """Initialize the WPVulnerability client.

        Args:
            cache_ttl: Cache TTL in seconds (default 300).
        """
        super().__init__(cache_ttl)
        self._http = httpx.AsyncClient(timeout=15)

    async def close(self) -> None:
        """Close the underlying HTTP client session."""
        await self._http.aclose()

    def _get_cve_id(self, vuln: dict) -> str:
        """Extract the CVE identifier from a vulnerability dict."""
        cve = vuln.get("cve") or {}
        if isinstance(cve, dict):
            return cve.get("id", "") or ""
        return vuln.get("id", "") or ""

    def _get_desc(self, vuln: dict) -> str:
        """Extract the description from a vulnerability dict."""
        cve = vuln.get("cve") or {}
        if not isinstance(cve, dict):
            return ""
        desc_data = cve.get("description") or {}
        if not isinstance(desc_data, dict):
            return ""
        val = desc_data.get("value", "")
        if val:
            return val
        items = desc_data.get("description_data") or []
        if items:
            return (items[0] or {}).get("value", "")
        return ""

    def _parse_vuln(self, vuln: dict, source: str) -> Optional[CveFinding]:
        """Parse a WPVulnerability API vuln dict into a CveFinding.

        The public API returns ``data.vulnerability`` entries shaped as
        ``{"operator": {...}, "source": [{"id": "CVE-...", ...}]}`` — the CVE
        id, description and date live inside ``source``. The legacy shape with
        a nested ``cve`` object is still accepted as a fallback.
        """
        cve_id = ""
        desc = ""
        published = ""
        sources = vuln.get("source")
        if isinstance(sources, list):
            cve_source = next(
                (
                    s
                    for s in sources
                    if isinstance(s, dict)
                    and str(s.get("id", "")).startswith("CVE-")
                ),
                None,
            )
            if cve_source:
                cve_id = str(cve_source.get("id", "") or "")
                desc = cve_source.get("description", "") or ""
                published = cve_source.get("date", "") or ""
        if not cve_id:
            cve_id = self._get_cve_id(vuln)
        if not cve_id:
            return None
        if not desc:
            desc = self._get_desc(vuln)
        if desc.startswith("[en] "):
            desc = desc[5:]

        metrics = {}
        if isinstance(vuln.get("cve"), dict):
            metrics = vuln["cve"].get("metrics", {})
        cvss_v31 = metrics.get("cvssMetricV31", [{}])[0] if metrics else {}
        cvss_data = cvss_v31.get("cvssData", {}) if cvss_v31 else {}
        cvss_score: Optional[float] = cvss_data.get("baseScore")
        if cvss_score is not None:
            cvss_score = float(cvss_score)
        cvss_vector = cvss_data.get("vectorString", "")

        fixed_in = vuln.get("fixed_in")
        min_version: Optional[str] = None
        operator = vuln.get("operator")
        if isinstance(operator, dict) and operator:
            if (
                str(operator.get("unfixed", "0")) != "1"
                and operator.get("max_operator") == "lt"
                and operator.get("max_version")
            ):
                fixed_in = operator["max_version"]
            if operator.get("min_version"):
                min_version = operator["min_version"]

        return CveFinding(
            id=cve_id,
            title=f"CVE-{cve_id}" if cve_id.startswith("CVE-") else cve_id,
            description=desc[:300] if desc else "",
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            severity=cvss_to_severity(cvss_score),
            fixed_in=fixed_in,
            published=published or vuln.get("published", ""),
            source=source,
            min_version=min_version,
        )

    async def _get_wpvuln(self, endpoint: str, cache_key: str) -> list[CveFinding]:
        """Fetch and parse vulnerabilities from a WPVulnerability endpoint."""
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached
        try:
            resp = await self._http.get(f"{BASE_WPVULN}/{endpoint}")
            if resp.status_code >= 500:
                self._mark_unavailable(f"HTTP {resp.status_code} from WPVulnerability")
                self._cache_set(cache_key, [])
                return []
            if resp.status_code != 200:
                self._cache_set(cache_key, [])
                return []
            data = resp.json()
        except Exception as e:
            self._mark_unavailable(f"{type(e).__name__}: {e}")
            return []
        raw = (data.get("data") or {}) if isinstance(data.get("data"), dict) else {}
        vulns_data = raw.get("vulnerability")
        if not isinstance(vulns_data, list):
            vulns_data = raw.get("vulnerabilities", [])
        results = []
        for v in vulns_data:
            parsed = self._parse_vuln(v, "wpvulnerability")
            if parsed:
                results.append(parsed)
        self._cache_set(cache_key, results)
        return results

    async def get_plugin_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a plugin by slug from WPVulnerability.net."""
        return await self._get_wpvuln(f"plugin/{slug}/", f"plugin:{slug}")

    async def get_theme_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a theme by slug from WPVulnerability.net."""
        return await self._get_wpvuln(f"theme/{slug}/", f"theme:{slug}")

    async def get_core_vulns(self, version: str) -> list[CveFinding]:
        """Get CVEs for a WordPress core version from WPVulnerability.net."""
        return await self._get_wpvuln(f"core/{version}/", f"core:{version}")


class WPScanClient(CacheMixin):
    """Client for the WPScan.com API (requires API token)."""

    def __init__(self, api_token: str, cache_ttl: int = 300):
        """Initialize the WPScan client.

        Args:
            api_token: WPScan API token.
            cache_ttl: Cache TTL in seconds (default 300).
        """
        super().__init__(cache_ttl)
        self._api_token = api_token
        self._headers = {"Authorization": f"Token token={api_token}"}
        self._http = httpx.AsyncClient(timeout=15, headers=self._headers)

    async def close(self) -> None:
        """Close the underlying HTTP client session."""
        await self._http.aclose()

    def _get_vulns_list(self, data) -> list[dict]:
        """Extract the vulnerabilities list from an API response."""
        if isinstance(data, dict):
            return data.get("vulnerabilities", [])
        if isinstance(data, list):
            return data
        return []

    def _parse_vuln(self, vuln: dict) -> Optional[CveFinding]:
        """Parse a WPScan API vuln dict into a CveFinding."""
        cve_id = (vuln.get("cve") or vuln.get("id") or "").strip()
        if not cve_id:
            return None
        cvss_score: Optional[float] = vuln.get("cvss", {}).get("score")
        if cvss_score is not None:
            cvss_score = float(cvss_score)
        return CveFinding(
            id=cve_id,
            title=vuln.get("title", cve_id),
            description=(vuln.get("description") or "")[:300],
            cvss_score=cvss_score,
            cvss_vector=vuln.get("cvss", {}).get("vector", ""),
            severity=cvss_to_severity(cvss_score),
            fixed_in=vuln.get("fixed_in"),
            published=vuln.get("published_date", ""),
            source="wpscan",
        )

    async def _fetch_and_parse(self, url: str, cache_key: str) -> list[CveFinding]:
        """Fetch and parse vulnerabilities from a WPScan endpoint.

        Args:
            url: Full WPScan API URL to fetch.
            cache_key: Cache key for storing/retrieving results.

        Returns:
            List of parsed CveFinding objects.
        """
        cached = self._cache_get(cache_key)
        if cached is not None:
            return cached
        try:
            resp = await self._http.get(url)
            if resp.status_code >= 500:
                self._mark_unavailable(f"HTTP {resp.status_code} from WPScan API")
                self._cache_set(cache_key, [])
                return []
            if resp.status_code != 200:
                self._cache_set(cache_key, [])
                return []
            data = resp.json()
        except Exception as e:
            self._mark_unavailable(f"{type(e).__name__}: {e}")
            return []
        vulns = self._get_vulns_list(data)
        results = []
        for v in vulns:
            parsed = self._parse_vuln(v)
            if parsed:
                results.append(parsed)
        self._cache_set(cache_key, results)
        return results

    async def get_plugin_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a plugin by slug from WPScan."""
        return await self._fetch_and_parse(
            f"{BASE_WPSCAN_API}/plugins/{slug}/", f"plugin:{slug}"
        )

    async def get_theme_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a theme by slug from WPScan."""
        return await self._fetch_and_parse(
            f"{BASE_WPSCAN_API}/themes/{slug}/", f"theme:{slug}"
        )

    async def get_core_vulns(self, version: str) -> list[CveFinding]:
        """Get CVEs for a WordPress core version from WPScan."""
        ver_flat = version.replace(".", "")
        return await self._fetch_and_parse(
            f"{BASE_WPSCAN_API}/wordpresses/{ver_flat}/", f"core:{ver_flat}"
        )


class VulnDB:
    """Facade over WPVulnerabilityClient and WPScanClient with dedup.

    Queries WPVulnerability.net first (free, no key), then falls back to
    WPScan API (if token configured) to supplement any missing results.
    Results are deduplicated by CVE ID.
    """

    def __init__(self, cache_ttl: int = 300, wpscan_token: str = ""):
        """Initialize vulnerability database clients.

        Args:
            cache_ttl: Cache TTL in seconds.
            wpscan_token: Optional WPScan API token for secondary source.
        """
        self._primary = WPVulnerabilityClient(cache_ttl=cache_ttl)
        self._secondary: Optional[WPScanClient] = None
        if wpscan_token:
            self._secondary = WPScanClient(wpscan_token, cache_ttl=cache_ttl)

    async def close(self) -> None:
        """Close both database client sessions."""
        await self._primary.close()
        if self._secondary:
            await self._secondary.close()

    @property
    def unavailable(self) -> bool:
        """True when a lookup failed for infrastructure reasons (network/5xx)."""
        if self._primary.unavailable:
            return True
        return self._secondary is not None and self._secondary.unavailable

    @property
    def error_message(self) -> str:
        """First recorded failure reason, if any."""
        return self._primary.last_error or (
            self._secondary.last_error if self._secondary else ""
        ) or ""

    async def _merge_results(
        self,
        primary_fn,
        secondary_fn,
        *args,
    ) -> list[CveFinding]:
        """Merge results from primary and optional secondary source, dedup by CVE ID.

        Args:
            primary_fn: Async method on self._primary to call.
            secondary_fn: Async method on self._secondary to call (or None).
            *args: Arguments forwarded to both functions.

        Returns:
            Deduplicated list of CveFinding objects.
        """
        seen: set[str] = set()
        results: list[CveFinding] = []
        primary = await primary_fn(*args)
        for v in primary:
            if v.id not in seen:
                seen.add(v.id)
                results.append(v)
        if self._secondary and secondary_fn:
            secondary = await secondary_fn(*args)
            for v in secondary:
                if v.id not in seen:
                    seen.add(v.id)
                    results.append(v)
        return results

    async def get_plugin_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a plugin, merging primary + secondary sources."""
        return await self._merge_results(
            self._primary.get_plugin_vulns,
            getattr(self._secondary, "get_plugin_vulns", None) if self._secondary else None,
            slug,
        )

    async def get_theme_vulns(self, slug: str) -> list[CveFinding]:
        """Get CVEs for a theme, merging primary + secondary sources."""
        return await self._merge_results(
            self._primary.get_theme_vulns,
            getattr(self._secondary, "get_theme_vulns", None) if self._secondary else None,
            slug,
        )

    async def get_core_vulns(self, version: str) -> list[CveFinding]:
        """Get CVEs for a WP core version, merging primary + secondary sources."""
        return await self._merge_results(
            self._primary.get_core_vulns,
            getattr(self._secondary, "get_core_vulns", None) if self._secondary else None,
            version,
        )


_SEVERITY_MAP: dict[str, FindingSeverity] = {
    "info": "info",
    "low": "low",
    "medium": "medium",
    "high": "high",
    "critical": "critical",
}


def to_finding_severity(severity: str) -> FindingSeverity:
    """Map an API severity string to a Finding severity literal."""
    return _SEVERITY_MAP.get(severity, "info")


# Ascending order, used to cap severities.
_SEVERITY_ORDER = ("info", "low", "medium", "high", "critical")


def _cap_severity(severity: str, cap: str) -> str:
    return severity if _SEVERITY_ORDER.index(severity) <= _SEVERITY_ORDER.index(cap) else cap


def cve_finding_severity(
    severity: str,
    installed: Optional[str] = None,
    fixed_in: Optional[str] = None,
    min_version: Optional[str] = None,
) -> tuple[Optional[str], str]:
    """Resolve a CVE to ``(severity, confidence)`` for the installed version.

    - Returns ``(None, ...)`` when the CVE is already patched (installed
      version is at or above ``fixed_in``), so the caller can skip it.
    - A real CVE is never reported below ``medium`` even when the upstream
      record carries no CVSS score (which would otherwise map to ``info``).
    - When applicability cannot be determined (unknown installed version or
      no published fix), the severity is capped at ``medium`` and confidence
      is reported as ``low`` — the finding is a lead, not a confirmed issue.
    """
    from utils.version import cve_applies, is_version_less

    if installed and min_version and is_version_less(installed, min_version):
        # The advisory only affects versions from ``min_version`` upwards.
        return None, "high"
    applies = cve_applies(installed, fixed_in)
    if applies is False:
        return None, "high"

    resolved = to_finding_severity(severity)
    # A real CVE is never `info`: a missing/low-confidence upstream score maps
    # to `info`, which would wrongly bury it. Genuine `low` scores stay `low`.
    if resolved == "info":
        resolved = "medium"

    if applies is None:
        return _cap_severity(resolved, "medium"), "low"
    return resolved, "high"
