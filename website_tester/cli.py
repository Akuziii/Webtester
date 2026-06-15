import time
from pathlib import Path
from urllib.parse import urlparse

import typer
import httpx
from bs4 import BeautifulSoup
from website_tester import core
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

app = typer.Typer(help="Website testing CLI")
console = Console()


def build_client(timeout: float, ssl_verify: bool = True) -> httpx.Client:
    return httpx.Client(timeout=timeout, follow_redirects=True, verify=ssl_verify)


def fetch_page(url: str, timeout: float, ssl_verify: bool) -> tuple[httpx.Response, float]:
    start = time.perf_counter()
    with build_client(timeout, ssl_verify) as client:
        response = client.get(url)
    elapsed = time.perf_counter() - start
    return response, elapsed


def load_urls(urls: list[str] | None, file: Path | None) -> list[str]:
    if file:
        if not file.exists():
            raise typer.BadParameter(f"File not found: {file}")
        urls = [line.strip() for line in file.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not urls:
        raise typer.BadParameter("No URLs provided. Specify URLs or use --file.")
    return urls


def print_response_table(response: httpx.Response, elapsed: float, url: str, ssl_verify: bool) -> None:
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("Property")
    table.add_column("Value")
    table.add_row("URL", url)
    table.add_row("Status", str(response.status_code))
    table.add_row("Final URL", str(response.url))
    table.add_row("Response Time", f"{elapsed:.3f} s")
    table.add_row("SSL Verified", "yes" if ssl_verify else "disabled")
    table.add_row("Content-Type", response.headers.get("content-type", "n/a"))
    table.add_row("Content Length", str(len(response.content)))
    console.print(table)


@app.command()
def check(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Check URL availability and response details."""
    try:
        response, elapsed = fetch_page(url, timeout, ssl_verify)
        console.print(Panel(f"[bold green]OK[/bold green] {url} returned {response.status_code}", title="Availability"))
        print_response_table(response, elapsed, url, ssl_verify)
    except httpx.RequestError as exc:
        console.print(Panel(f"[bold red]Request failed[/bold red] {exc}", title="Error"))


@app.command()
def validate(
    url: str,
    contains: str = typer.Option(None, "--contains", "Text that must appear in the page"),
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Validate the page content for required text."""
    try:
        response, _ = fetch_page(url, timeout, ssl_verify)
        response.raise_for_status()
        body = response.text
        if contains:
            found = contains in body
            status_text = "[bold green]found[/bold green]" if found else "[bold red]missing[/bold red]"
            console.print(Panel(f"Text {status_text}: {contains}", title="Content Validation"))
            if not found:
                raise typer.Exit(code=1)
        else:
            console.print(Panel("No validation text provided, page fetched successfully.", title="Content Validation"))
    except httpx.HTTPStatusError as exc:
        console.print(Panel(f"[bold red]HTTP error[/bold red] {exc.response.status_code}", title="Error"))
        raise typer.Exit(code=1)
    except httpx.RequestError as exc:
        console.print(Panel(f"[bold red]Request failed[/bold red] {exc}", title="Error"))
        raise typer.Exit(code=1)


@app.command()
def links(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Extract and list all links from a page."""
    try:
        response, _ = fetch_page(url, timeout, ssl_verify)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        anchors = soup.find_all("a", href=True)
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Link Text")
        table.add_column("Href")
        for anchor in anchors:
            table.add_row(anchor.get_text(strip=True) or "(no text)", anchor["href"])
        console.print(Panel(f"Found {len(anchors)} links", title="Links"))
        console.print(table)
    except httpx.RequestError as exc:
        console.print(Panel(f"[bold red]Request failed[/bold red] {exc}", title="Error"))


@app.command()
def audit(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Audit page response and simple HTML metadata."""
    try:
        response, _ = fetch_page(url, timeout, ssl_verify)
        response.raise_for_status()
        soup = BeautifulSoup(response.text, "html.parser")
        title = soup.title.string.strip() if soup.title else "n/a"
        description_tag = soup.find("meta", attrs={"name": "description"})
        description = description_tag["content"].strip() if description_tag and description_tag.get("content") else "n/a"
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Property")
        table.add_column("Value")
        table.add_row("Title", title)
        table.add_row("Meta Description", description)
        table.add_row("Status Code", str(response.status_code))
        table.add_row("Content-Type", response.headers.get("content-type", "n/a"))
        console.print(Panel(f"Audit for {url}", title="Page Audit"))
        console.print(table)
    except httpx.RequestError as exc:
        console.print(Panel(f"[bold red]Request failed[/bold red] {exc}", title="Error"))


@app.command()
def discover(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Discover hidden URLs and endpoints on the page."""
    try:
        discovered = core.discover_hidden_urls(url, timeout, ssl_verify)
        if not discovered:
            console.print(Panel("No hidden URLs found.", title="Discovery"))
            return
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Discovered URL")
        for item in discovered:
            table.add_row(item)
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Discovery failed[/bold red] {exc}", title="Error"))


@app.command()
def vuln(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Run a non-actionable vulnerability scan and show high-level remediation guidance."""
    try:
        findings = core.detect_vulnerabilities(url, timeout, ssl_verify)
        if not findings:
            console.print(Panel("No obvious issues detected.", title="Vulnerability Detection"))
            return
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Issue")
        table.add_column("Severity")
        table.add_column("Evidence")
        table.add_column("Remediation")
        for f in findings:
            table.add_row(f.get("issue", "-"), f.get("severity", "-"), f.get("evidence", "-"), f.get("remediation", "-"))
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Vulnerability scan failed[/bold red] {exc}", title="Error"))


@app.command()
def exploit(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Run a safe exploit-surface detector and present high-level remediation guidance."""
    try:
        findings = core.detect_exploitable_conditions(url, timeout, ssl_verify)
        if not findings:
            console.print(Panel("No exploitable conditions detected.", title="Exploit Detector"))
            return
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Issue")
        table.add_column("Severity")
        table.add_column("Evidence")
        table.add_column("Remediation")
        for f in findings:
            table.add_row(f.get("issue", "-"), f.get("severity", "-"), f.get("evidence", "-"), f.get("remediation", "-"))
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Exploit detection failed[/bold red] {exc}", title="Error"))


@app.command()
def admin(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Attempt to find admin panels and protected admin pages."""
    try:
        panels = core.find_admin_panels(url, timeout, ssl_verify)
        if not panels:
            console.print(Panel("No admin panels found among common paths.", title="Admin Discovery"))
            return
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("URL")
        table.add_column("Status")
        table.add_column("Reason")
        for panel in panels:
            table.add_row(panel["url"], panel["status"], panel["reason"])
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Admin discovery failed[/bold red] {exc}", title="Error"))


@app.command()
def bypass(
    url: str,
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
):
    """Search for login, auth, and bypass entry points."""
    try:
        pages = core.find_login_bypass_pages(url, timeout, ssl_verify)
        if not pages:
            console.print(Panel("No bypass/login pages found among common paths.", title="Login Bypass Finder"))
            return
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("URL")
        table.add_column("Status")
        table.add_column("Reason")
        for page in pages:
            table.add_row(page["url"], page["status"], page["reason"])
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Login bypass search failed[/bold red] {exc}", title="Error"))


@app.command()
def ports(
    target: str,
    ports: str = typer.Option("80,443", "--ports", help="Comma-separated ports or ranges to scan."),
    timeout: float = 1.0,
):
    """Scan open ports on a host or URL."""
    try:
        parsed = urlparse(target)
        host = parsed.hostname or target
        port_list: list[int] = []
        for part in ports.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-", 1)
                port_list.extend(range(int(start), int(end) + 1))
            else:
                port_list.append(int(part))
        results = core.scan_ports(host, port_list, timeout=timeout)
        table = Table(show_header=True, header_style="bold magenta")
        table.add_column("Port")
        table.add_column("Open")
        for port, open_state in results.items():
            table.add_row(str(port), "yes" if open_state else "no")
        console.print(table)
    except Exception as exc:
        console.print(Panel(f"[bold red]Port scan failed[/bold red] {exc}", title="Error"))


@app.command()
def screenshot(
    url: str,
    output: Path = typer.Option(Path("screenshot.png"), "--output", "-o", help="Output screenshot path."),
    timeout: float = 20.0,
    browser: str = typer.Option("chromium", "--browser", help="Browser engine to use."),
):
    """Capture a screenshot of the page using Playwright."""
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        console.print(
            Panel(
                "[bold red]Playwright is required for screenshots.[/bold red]\nInstall with: py -m pip install playwright\nRun: py -m playwright install chromium",
                title="Error",
            )
        )
        raise typer.Exit(code=1)

    output.parent.mkdir(parents=True, exist_ok=True)
    try:
        with sync_playwright() as playwright:
            browser_type = getattr(playwright, browser, None)
            if browser_type is None:
                raise typer.BadParameter(f"Unsupported browser: {browser}")
            browser_instance = browser_type.launch(headless=True)
            page = browser_instance.new_page()
            page.goto(url, timeout=int(timeout * 1000))
            page.screenshot(path=str(output), full_page=True)
            browser_instance.close()
        console.print(Panel(f"Screenshot saved to {output}", title="Screenshot"))
    except Exception as exc:
        console.print(Panel(f"[bold red]Screenshot failed[/bold red] {exc}", title="Error"))
        raise typer.Exit(code=1)


@app.command()
def test(
    urls: list[str] = typer.Argument(None),
    file: Path | None = typer.Option(None, "--file", "-f", help="Path to a file containing URLs, one per line."),
    timeout: float = 10.0,
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL certificate validation."),
    contains: str = typer.Option(None, "--contains", help="Optional text that must appear on each page."),
):
    """Run a test flow across multiple URLs."""
    urls = load_urls(urls, file)
    table = Table(show_header=True, header_style="bold magenta")
    table.add_column("URL")
    table.add_column("Result")
    table.add_column("Status")
    table.add_column("Time")
    table.add_column("Final URL")
    table.add_column("Contains")

    failed = False
    for url in urls:
        try:
            response, elapsed = fetch_page(url, timeout, ssl_verify)
            page_ok = response.status_code == 200
            contains_status = "n/a"
            if contains:
                found = contains in response.text
                contains_status = "yes" if found else "no"
                if not found:
                    page_ok = False
            result = "PASS" if page_ok else "FAIL"
            if not page_ok:
                failed = True
            table.add_row(url, result, str(response.status_code), f"{elapsed:.3f}s", str(response.url), contains_status)
        except httpx.RequestError as exc:
            table.add_row(url, "ERROR", "-", "-", "-", "-")
            failed = True

    console.print(table)
    if failed:
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
