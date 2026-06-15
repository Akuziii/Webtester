from __future__ import annotations

import socket
import time
from pathlib import Path
from urllib.parse import urljoin, urlparse

import httpx
from bs4 import BeautifulSoup


class WebTesterError(Exception):
    pass


def build_client(timeout: float, ssl_verify: bool = True) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=True, verify=ssl_verify)


def fetch_page(url: str, timeout: float, ssl_verify: bool) -> tuple[httpx.Response, float]:
    start = time.perf_counter()
    with build_client(timeout, ssl_verify) as client:
        response = client.get(url)
    elapsed = time.perf_counter() - start
    return response, elapsed


def load_urls(urls: list[str] | None) -> list[str]:
    if not urls:
        raise WebTesterError("No URLs provided. Enter at least one URL.")
    normalized = []
    for url in urls:
        if url:
            normalized.extend([part.strip() for part in url.splitlines() if part.strip()])
    if not normalized:
        raise WebTesterError("No URLs provided. Enter at least one URL.")
    return normalized


def check_page(url: str, timeout: float, ssl_verify: bool) -> tuple[httpx.Response, float]:
    return fetch_page(url, timeout, ssl_verify)


def validate_page(url: str, contains: str | None, timeout: float, ssl_verify: bool) -> httpx.Response:
    response, _ = fetch_page(url, timeout, ssl_verify)
    response.raise_for_status()
    if contains and contains not in response.text:
        raise WebTesterError(f"Text not found: {contains}")
    return response


def extract_links(url: str, timeout: float, ssl_verify: bool) -> list[tuple[str, str]]:
    response, _ = fetch_page(url, timeout, ssl_verify)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    return [(anchor.get_text(strip=True) or "(no text)", anchor["href"]) for anchor in soup.find_all("a", href=True)]


COMMON_ADMIN_PATHS = [
    "/admin/",
    "/administrator/",
    "/wp-admin/",
    "/wp-login.php",
    "/administrator/index.php",
    "/admin.php",
    "/admin/login.php",
    "/admin/login/",
    "/adminpanel/",
    "/admin_area/",
    "/admin-console/",
    "/manager/html",
    "/cpanel/",
    "/backend/",
    "/dashboard/",
    "/cms/",
    "/panel/",
    "/login/",
    "/auth/",
    "/user/",
    "/phpmyadmin/",
    "/secure/",
    "/systemadmin/",
]

COMMON_BYPASS_LOGIN_PATHS = [
    "/login",
    "/signin",
    "/authenticate",
    "/auth",
    "/user/login",
    "/member/login",
    "/wp-login.php",
    "/admin/login.php",
    "/admin.php",
    "/administrator/index.php",
    "/cpanel/login",
    "/panel/login",
    "/user/signin",
    "/signin.php",
    "/login.php",
    "/account/login",
    "/dashboard/login",
    "/auth/login",
    "/reset",
    "/password-reset",
    "/forgot-password",
    "/lostpassword",
    "/register",
    "/admin/signin",
    "/admin/auth",
    "/user/auth",
    "/system/login",
    "/accounts/login",
    "/wp-admin",
    "/admin-area/login",
    "/portal/login",
]


def _get_suspicious_discovery_urls(url: str, timeout: float, ssl_verify: bool) -> set[str]:
    suspicious_endpoints = set()
    try:
        discovered = discover_hidden_urls(url, timeout, ssl_verify)
    except Exception:
        return suspicious_endpoints

    keywords = ["login", "signin", "auth", "account", "admin", "user", "reset", "password", "register"]
    for candidate in discovered:
        parsed = urlparse(candidate)
        if parsed.netloc and parsed.netloc != urlparse(urlparse(url if urlparse(url).scheme else f"http://{url}").netloc).netloc:
            continue
        if any(keyword in parsed.path.lower() for keyword in keywords):
            suspicious_endpoints.add(candidate)
    return suspicious_endpoints


def _is_auth_page(response: httpx.Response) -> bool:
    payload = response.text.lower()
    soup = BeautifulSoup(response.text, "html.parser")
    if soup.find("input", {"type": "password"}):
        return True
    if any(keyword in payload for keyword in ["login", "signin", "username", "password", "auth", "forgot password", "register"]):
        return True
    return False


def find_login_bypass_pages(url: str, timeout: float, ssl_verify: bool) -> list[dict[str, str]]:
    parsed = urlparse(url if urlparse(url).scheme else f"http://{url}")
    base = f"{parsed.scheme}://{parsed.netloc}"
    candidates = {urljoin(base, path) for path in COMMON_BYPASS_LOGIN_PATHS}
    candidates.update(_get_suspicious_discovery_urls(base, timeout, ssl_verify))

    bypass_pages: list[dict[str, str]] = []
    with build_client(timeout, ssl_verify) as client:
        for target in sorted(candidates):
            try:
                response = client.get(target)
            except httpx.RequestError:
                continue
            status = response.status_code
            if status < 400 or status in {301, 302, 401, 403}:
                reason = "accessible auth endpoint"
                if _is_auth_page(response):
                    reason = "login/auth page detected"
                elif status in {401, 403}:
                    reason = "protected auth resource"
                elif response.history:
                    reason = "redirected auth-related endpoint"
                bypass_pages.append({"url": target, "status": str(status), "reason": reason})
    return bypass_pages


def audit_page(url: str, timeout: float, ssl_verify: bool) -> tuple[httpx.Response, dict[str, str]]:
    response, _ = fetch_page(url, timeout, ssl_verify)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    title = soup.title.string.strip() if soup.title else "n/a"
    description_tag = soup.find("meta", attrs={"name": "description"})
    description = description_tag["content"].strip() if description_tag and description_tag.get("content") else "n/a"
    return response, {
        "Title": title,
        "Meta Description": description,
        "Status Code": str(response.status_code),
        "Content-Type": response.headers.get("content-type", "n/a"),
    }


def detect_suspicious_paths(url: str, timeout: float, ssl_verify: bool) -> list[str]:
    discovered = discover_hidden_urls(url, timeout, ssl_verify)
    suspicious = []
    for candidate in discovered:
        path = urlparse(candidate).path.lower()
        if any(keyword in path for keyword in [
            "admin",
            "login",
            "wp-admin",
            "config",
            "backup",
            ".git",
            ".env",
            "dump",
            "sql",
            "adminer",
            "phpmyadmin",
        ]):
            suspicious.append(candidate)
    return suspicious


def detect_vulnerabilities(url: str, timeout: float, ssl_verify: bool) -> list[dict[str, str]]:
    """Produce a non-actionable vulnerability report.

    Returns a list of findings where each finding is a dict with keys:
    - issue: short description
    - severity: informational|low|medium|high
    - evidence: non-actionable evidence (headers, URL, etc.)
    - remediation: high-level remediation guidance
    """
    response, _ = fetch_page(url, timeout, ssl_verify)
    findings: list[dict[str, str]] = []

    headers = response.headers

    # HTTPS enforcement
    if response.url.scheme != "https":
        findings.append(
            {
                "issue": "Page not served over HTTPS",
                "severity": "high",
                "evidence": f"scheme={response.url.scheme}",
                "remediation": "Serve the site over HTTPS; obtain a valid TLS certificate and redirect HTTP to HTTPS.",
            }
        )

    # Server header disclosure
    if "server" in headers:
        findings.append(
            {
                "issue": "Server header disclosed",
                "severity": "low",
                "evidence": f"Server: {headers['server']}",
                "remediation": "Remove or minimize server version disclosure in HTTP headers.",
            }
        )

    # Missing security headers
    security_headers = [
        "strict-transport-security",
        "content-security-policy",
        "x-frame-options",
        "x-content-type-options",
        "referrer-policy",
        "permissions-policy",
        "x-xss-protection",
    ]
    for header in security_headers:
        if header not in headers:
            findings.append(
                {
                    "issue": f"Missing security header: {header}",
                    "severity": "medium",
                    "evidence": f"Header absent: {header}",
                    "remediation": "Add the recommended security header with appropriate directives for your site.",
                }
            )

    # Cookie flags
    set_cookie_headers = []
    if hasattr(headers, "get_list"):
        set_cookie_headers = headers.get_list("set-cookie")
    else:
        raw_set_cookie = headers.get("set-cookie")
        if raw_set_cookie:
            set_cookie_headers = [raw_set_cookie]
    for cookie in set_cookie_headers:
        lowered = cookie.lower()
        name = cookie.split("=", 1)[0]
        if "secure" not in lowered or "httponly" not in lowered:
            sev = "high" if "secure" not in lowered else "medium"
            missing = []
            if "secure" not in lowered:
                missing.append("Secure")
            if "httponly" not in lowered:
                missing.append("HttpOnly")
            findings.append(
                {
                    "issue": f"Cookie missing flags: {', '.join(missing)}",
                    "severity": sev,
                    "evidence": f"Cookie: {name}",
                    "remediation": "Set Secure and HttpOnly flags on session and sensitive cookies.",
                }
            )

    # Exposed framework headers
    if "x-powered-by" in headers:
        findings.append(
            {
                "issue": "Exposed X-Powered-By header",
                "severity": "low",
                "evidence": f"X-Powered-By: {headers['x-powered-by']}",
                "remediation": "Remove or disable X-Powered-By to avoid unnecessarily exposing platform details.",
            }
        )

    # Outdated libraries
    payload = response.text.lower()
    if "jquery-1." in payload or "jquery-2." in payload:
        findings.append(
            {
                "issue": "Outdated jQuery version detected",
                "severity": "medium",
                "evidence": "Old jQuery referenced in page source",
                "remediation": "Upgrade jQuery to a supported, patched version and test site functionality.",
            }
        )

    # Suspicious endpoints discovered on the site
    suspicious = detect_suspicious_paths(url, timeout, ssl_verify)
    for path in suspicious:
        findings.append(
            {
                "issue": "Suspicious endpoint found",
                "severity": "medium",
                "evidence": path,
                "remediation": "Review the endpoint; remove or restrict access to admin/configuration or backup files.",
            }
        )

    return findings


def detect_exploitable_conditions(url: str, timeout: float, ssl_verify: bool) -> list[dict[str, str]]:
    """Detect conditions that may be exploitable or indicate weak configuration.

    This function is defensive: it does NOT provide exploitation instructions.
    It returns structured findings with non-actionable evidence and remediation guidance.
    """
    findings: list[dict[str, str]] = []
    parsed = urlparse(url if urlparse(url).scheme else f"http://{url}")
    base = f"{parsed.scheme}://{parsed.netloc}"

    # Reuse the high-level vulnerability checks
    try:
        vuln_findings = detect_vulnerabilities(url, timeout, ssl_verify)
        findings.extend(vuln_findings)
    except Exception:
        pass

    # Check CORS header
    try:
        with build_client(timeout, ssl_verify) as client:
            resp = client.get(base)
            acao = resp.headers.get("access-control-allow-origin")
            if acao:
                if acao.strip() == "*":
                    findings.append(
                        {
                            "issue": "Permissive CORS policy (Access-Control-Allow-Origin: *)",
                            "severity": "medium",
                            "evidence": f"Access-Control-Allow-Origin: {acao}",
                            "remediation": "Restrict allowed origins to trusted domains and avoid wildcard origins.",
                        }
                    )
                else:
                    findings.append(
                        {
                            "issue": "Access-Control-Allow-Origin header present",
                            "severity": "informational",
                            "evidence": f"Access-Control-Allow-Origin: {acao}",
                            "remediation": "Verify that allowed origins are correct and limited to trusted domains.",
                        }
                    )

            # Check allowed HTTP methods via OPTIONS
            try:
                opts = client.options(base)
                allow = opts.headers.get("allow") or opts.headers.get("access-control-allow-methods")
                if allow:
                    allowed = [m.strip().upper() for m in allow.split(",")]
                    risky = [m for m in allowed if m in ("PUT", "DELETE", "TRACE", "CONNECT")]
                    if risky:
                        findings.append(
                            {
                                "issue": "Permissive HTTP methods exposed",
                                "severity": "high",
                                "evidence": f"Allowed methods: {', '.join(allowed)}",
                                "remediation": "Disable unsafe HTTP methods on the server unless explicitly required.",
                            }
                        )
            except Exception:
                pass

            # Look for directory listing indicator
            body = resp.text.lower()
            if "index of /" in body or "directory listing for" in body:
                findings.append(
                    {
                        "issue": "Directory listing exposed",
                        "severity": "medium",
                        "evidence": "Directory index content detected",
                        "remediation": "Disable directory listings on the web server and restrict access.",
                    }
                )

            # Look for debug traces or error disclosures
            debug_indicators = ["traceback", "exception in", "stack trace", "error on line", "fatal error"]
            if any(ind in body for ind in debug_indicators):
                findings.append(
                    {
                        "issue": "Potential debug/error disclosure",
                        "severity": "medium",
                        "evidence": "Error or stack trace content detected in page",
                        "remediation": "Disable debug/error output in production and ensure detailed errors are logged server-side only.",
                    }
                )
    except Exception:
        pass

    # Include suspicious paths from discovery as potential exploitable surfaces
    try:
        suspicious = detect_suspicious_paths(url, timeout, ssl_verify)
        for path in suspicious:
            findings.append(
                {
                    "issue": "Exposed sensitive path",
                    "severity": "medium",
                    "evidence": path,
                    "remediation": "Restrict or remove access to sensitive endpoints and ensure authentication/authorization is enforced.",
                }
            )
    except Exception:
        pass

    # Deduplicate by issue+evidence
    seen = set()
    deduped: list[dict[str, str]] = []
    for f in findings:
        key = (f.get("issue"), f.get("evidence"))
        if key in seen:
            continue
        seen.add(key)
        deduped.append(f)

    return deduped


def find_admin_panels(url: str, timeout: float, ssl_verify: bool) -> list[dict[str, str]]:
    parsed = urlparse(url if urlparse(url).scheme else f"http://{url}")
    base = f"{parsed.scheme}://{parsed.netloc}"
    open_panels: list[dict[str, str]] = []
    with build_client(timeout, ssl_verify) as client:
        for path in COMMON_ADMIN_PATHS:
            target = urljoin(base, path)
            try:
                response = client.get(target)
                status = response.status_code
                if status < 400 or status in {401, 403}:
                    notice = "reachable"
                    payload = response.text.lower()
                    if any(word in payload for word in ["login", "admin", "dashboard", "username", "password"]):
                        notice = "admin/login page"
                    elif status in {401, 403}:
                        notice = "protected/admin page"
                    open_panels.append({"url": target, "status": str(status), "reason": notice})
            except httpx.RequestError:
                continue
    return open_panels


def discover_hidden_urls(url: str, timeout: float, ssl_verify: bool) -> list[str]:
    response, _ = fetch_page(url, timeout, ssl_verify)
    response.raise_for_status()
    soup = BeautifulSoup(response.text, "html.parser")
    discovered = set()
    for tag in soup.find_all(["a", "link", "script", "img", "iframe"], src=True):
        link = tag.get("href") or tag.get("src")
        if link:
            cleaned = urljoin(url, link)
            if urlparse(cleaned).netloc == urlparse(url).netloc:
                discovered.add(cleaned)
    for form in soup.find_all("form", action=True):
        action = form["action"].strip()
        if action:
            cleaned = urljoin(url, action)
            if urlparse(cleaned).netloc == urlparse(url).netloc:
                discovered.add(cleaned)
    return sorted(discovered)


def scan_ports(host: str, ports: list[int], timeout: float = 1.0) -> dict[int, bool]:
    open_ports: dict[int, bool] = {}
    for port in ports:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.connect((host, port))
                open_ports[port] = True
            except (OSError, socket.timeout):
                open_ports[port] = False
    return open_ports


def screenshot_page(
    url: str,
    output: Path,
    timeout: float,
    browser: str = "chromium",
) -> Path:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError as exc:
        raise WebTesterError(
            "Playwright is required for screenshots. Install with: py -m pip install playwright and run: py -m playwright install chromium"
        ) from exc

    output.parent.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as playwright:
        browser_type = getattr(playwright, browser, None)
        if browser_type is None:
            raise WebTesterError(f"Unsupported browser: {browser}")
        browser_instance = browser_type.launch(headless=True)
        page = browser_instance.new_page()
        page.goto(url, timeout=int(timeout * 1000))
        page.screenshot(path=str(output), full_page=True)
        browser_instance.close()
    return output


def test_urls(
    urls: list[str],
    timeout: float,
    ssl_verify: bool,
    contains: str | None = None,
) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    for url in urls:
        record = {
            "URL": url,
            "Result": "PASS",
            "Status": "-",
            "Time": "-",
            "Final URL": "-",
            "Contains": "n/a",
        }
        try:
            response, elapsed = fetch_page(url, timeout, ssl_verify)
            record["Status"] = str(response.status_code)
            record["Time"] = f"{elapsed:.3f}s"
            record["Final URL"] = str(response.url)
            if response.status_code != 200:
                record["Result"] = "FAIL"
            if contains:
                record["Contains"] = "yes" if contains in response.text else "no"
                if record["Contains"] == "no":
                    record["Result"] = "FAIL"
        except httpx.RequestError as exc:
            record["Result"] = "ERROR"
            record["Status"] = "-"
            record["Time"] = "-"
            record["Final URL"] = "-"
            record["Contains"] = "-"
            record["Error"] = str(exc)
        results.append(record)
    return results
