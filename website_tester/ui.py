from __future__ import annotations

import time
import threading
from pathlib import Path
from urllib.parse import urlparse

import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel
from rich.live import Live
from rich.text import Text

from website_tester import core

app = typer.Typer(help="Akuzi WebTester GUI")
console = Console()


def render_result_panel(title: str, body: str) -> None:
    console.print(Panel(body, title=title, expand=False))


def render_banner() -> None:
    """Render an animated banner with color cycling."""
    colors = ["cyan", "magenta", "blue", "green", "yellow", "red", "bright_blue"]
    commands_text = "check, validate, links, audit, screenshot, test, discover, ports, vuln, admin, bypass, exploit"
    
    def generate_frame(frame_num):
        color_index = frame_num % len(colors)
        color = colors[color_index]
        title_text = Text("Akuzi WebTester", style=f"bold {color}")
        subtitle = Text("Pick a command and enter any website URL to run tests.", style="cyan")
        commands = Text(f"Commands:\n  {commands_text}", style="white")
        
        content = title_text + "\n" + subtitle + "\n\n" + commands
        return Panel(content, title="Akuzi WebTester", expand=False, border_style=color)
    
    # Animate for 3 seconds
    with Live(generate_frame(0), refresh_per_second=2, console=console) as live:
        start_time = time.time()
        frame = 0
        while time.time() - start_time < 3:
            live.update(generate_frame(frame))
            frame += 1
            time.sleep(0.5)


@app.callback(invoke_without_command=True)
def main(ctx: typer.Context):
    if ctx.invoked_subcommand is None:
        render_banner()
        typer.echo("Run `akuzi-webtester run --help` to see available options.")


@app.command("run")
def run(
    command: str | None = typer.Option(
        None,
        "--command",
        "-c",
        help="Command to execute: check, validate, links, audit, screenshot, test, discover, ports, vuln, admin, bypass.",
    ),
    url: str | None = typer.Option(
        None,
        "--url",
        "-u",
        help="Target website URL.",
    ),
    contains: str | None = typer.Option(None, "--contains", help="Text to validate on the page."),
    output: Path = typer.Option(Path("screenshot.png"), "--output", "-o", help="Screenshot output path."),
    timeout: float = typer.Option(10.0, "--timeout", help="Timeout in seconds."),
    ssl_verify: bool = typer.Option(True, "--ssl-verify/--no-ssl-verify", help="Enable or disable SSL verification."),
    ports: str = typer.Option("80,443", "--ports", help="Comma-separated ports or ranges for the ports command.",),
    urls: str | None = typer.Option(None, "--urls", help="Multiple URLs separated by new lines."),
):
    """Run the Akuzi WebTester GUI interface from the command line."""
    try:
        render_banner()
        if command is None:
            command = typer.prompt("Choose a command", type=str, default="check")
        if url is None:
            url = typer.prompt("Enter a website URL", default="https://example.com")

        if command == "check":
            response, elapsed = core.check_page(url, timeout, ssl_verify)
            render_result_panel(
                "Check Result",
                f"{url} returned {response.status_code}\nResponse time: {elapsed:.3f}s\nSSL verified: {ssl_verify}",
            )
        elif command == "validate":
            response = core.validate_page(url, contains, timeout, ssl_verify)
            render_result_panel(
                "Validate Result",
                f"{url} returned {response.status_code}\nContains '{contains}': {contains in response.text if contains else 'n/a'}",
            )
        elif command == "links":
            links = core.extract_links(url, timeout, ssl_verify)
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Text")
            table.add_column("Href")
            for text, href in links:
                table.add_row(text, href)
            console.print(table)
        elif command == "audit":
            response, metadata = core.audit_page(url, timeout, ssl_verify)
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("Property")
            table.add_column("Value")
            for key, value in metadata.items():
                table.add_row(key, value)
            console.print(table)
        elif command == "discover":
            discovered = core.discover_hidden_urls(url, timeout, ssl_verify)
            if not discovered:
                render_result_panel("Discovery", "No hidden URLs found.")
            else:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("Discovered URL")
                for item in discovered:
                    table.add_row(item)
                console.print(table)
        elif command == "vuln":
            findings = core.detect_vulnerabilities(url, timeout, ssl_verify)
            if not findings:
                render_result_panel("Vulnerability Detection", "No obvious issues detected.")
            else:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("Issue")
                table.add_column("Severity")
                table.add_column("Evidence")
                table.add_column("Remediation")
                for f in findings:
                    table.add_row(f.get("issue", "-"), f.get("severity", "-"), f.get("evidence", "-"), f.get("remediation", "-"))
                console.print(table)
        elif command == "exploit":
            findings = core.detect_exploitable_conditions(url, timeout, ssl_verify)
            if not findings:
                render_result_panel("Exploit Detector", "No exploitable conditions detected.")
            else:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("Issue")
                table.add_column("Severity")
                table.add_column("Evidence")
                table.add_column("Remediation")
                for f in findings:
                    table.add_row(f.get("issue", "-"), f.get("severity", "-"), f.get("evidence", "-"), f.get("remediation", "-"))
                console.print(table)
        elif command == "admin":
            panels = core.find_admin_panels(url, timeout, ssl_verify)
            if not panels:
                render_result_panel("Admin Discovery", "No admin panels found among common paths.")
            else:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("URL")
                table.add_column("Status")
                table.add_column("Reason")
                for panel in panels:
                    table.add_row(panel["url"], panel["status"], panel["reason"])
                console.print(table)
        elif command == "bypass":
            pages = core.find_login_bypass_pages(url, timeout, ssl_verify)
            if not pages:
                render_result_panel("Login Bypass Finder", "No bypass/login pages found among common paths.")
            else:
                table = Table(show_header=True, header_style="bold magenta")
                table.add_column("URL")
                table.add_column("Status")
                table.add_column("Reason")
                for page in pages:
                    table.add_row(page["url"], page["status"], page["reason"])
                console.print(table)
        elif command == "ports":
            target = url
            if not target:
                target = typer.prompt("Enter host or URL for port scan", default="localhost")
            parsed = urlparse(target)
            host = parsed.hostname or target
            port_list = []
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
        elif command == "screenshot":
            output_path = core.screenshot_page(url, output, timeout)
            render_result_panel("Screenshot", f"Saved to {output_path}")
        elif command == "test":
            url_list = core.load_urls(urls.splitlines() if urls else [url] if url else None)
            results = core.test_urls(url_list, timeout, ssl_verify, contains)
            table = Table(show_header=True, header_style="bold magenta")
            table.add_column("URL")
            table.add_column("Result")
            table.add_column("Status")
            table.add_column("Time")
            table.add_column("Final URL")
            table.add_column("Contains")
            for record in results:
                table.add_row(
                    record["URL"],
                    record["Result"],
                    record["Status"],
                    record["Time"],
                    record["Final URL"],
                    record["Contains"],
                )
            console.print(table)
        else:
            raise typer.BadParameter(f"Unsupported command: {command}")
    except Exception as exc:
        render_result_panel("Error", str(exc))
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
