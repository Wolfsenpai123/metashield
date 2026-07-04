from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table

from metashield.risk_engine import assess_risk
from metashield.sanitizers.image import sanitize_image
from metashield.scanner import scan_image

app = typer.Typer(
    help="Privacy-aware metadata risk scanner.",
    no_args_is_help=True,
)

console = Console()


@app.callback()
def main() -> None:
    """Scan, assess, sanitize, and verify file metadata."""


def _scan_with_risk(path: Path) -> tuple[dict, dict]:
    result = scan_image(path)
    risk = assess_risk(result)
    return result, risk


@app.command()
def scan(
    path: Path = typer.Argument(..., exists=True, readable=True),
    json_output: bool = typer.Option(False, "--json"),
) -> None:
    """Inspect JPEG or PNG metadata and explain privacy risks."""
    try:
        result, risk = _scan_with_risk(path)
        payload = {**result, "risk": risk}

        if json_output:
            console.print_json(json.dumps(payload, ensure_ascii=False))
            return

        console.print(f"\n[bold]File:[/bold] {result['file']}")
        console.print(
            f"[bold]Format:[/bold] {result['format']} | "
            f"[bold]Resolution:[/bold] "
            f"{result['technical']['width']}x{result['technical']['height']}"
        )

        colours = {
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "cyan",
            "NONE": "green",
        }

        console.print(
            f"[bold]Risk:[/bold] "
            f"[{colours[risk['risk_level']]}]{risk['risk_level']} "
            f"({risk['risk_score']}/100)[/]"
        )

        if not risk["findings"]:
            console.print(
                "[green]No supported privacy-sensitive metadata was found.[/green]"
            )
            return

        table = Table(title="Metadata Findings")
        table.add_column("Field", style="bold")
        table.add_column("Severity")
        table.add_column("Value", overflow="fold")
        table.add_column("Why it matters", overflow="fold")

        for finding in risk["findings"]:
            severity = finding["severity"]
            colour = {"high": "red", "medium": "yellow", "low": "cyan"}[severity]

            table.add_row(
                finding["field"],
                f"[{colour}]{severity.upper()}[/]",
                finding["value"],
                finding["reason"],
            )

        console.print(table)

    except (FileNotFoundError, ValueError, OSError) as error:
        console.print(f"[red]Error:[/red] {error}")
        raise typer.Exit(code=1)


@app.command()
def sanitize(
    path: Path = typer.Argument(..., exists=True, readable=True),
    output: Path | None = typer.Option(
        None,
        "--output",
        "-o",
        help="Path for the cleaned copy.",
    ),
    overwrite: bool = typer.Option(
        False,
        "--overwrite",
        help="Allow replacing an existing output file.",
    ),
) -> None:
    """Create a clean copy without supported image metadata."""
    try:
        _, original_risk = _scan_with_risk(path)
        clean_path = sanitize_image(path, output, overwrite=overwrite)
        _, clean_risk = _scan_with_risk(clean_path)

        console.print(f"[green]Created sanitized copy:[/green] {clean_path}")
        console.print(
            f"Risk before: [bold]{original_risk['risk_level']} "
            f"({original_risk['risk_score']}/100)[/bold]"
        )
        console.print(
            f"Risk after:  [bold]{clean_risk['risk_level']} "
            f"({clean_risk['risk_score']}/100)[/bold]"
        )

        if clean_risk["findings"]:
            console.print(
                "[yellow]Warning:[/yellow] Supported metadata still remains. "
                "Run `metashield verify` for details."
            )
        else:
            console.print(
                "[green]Verification passed: no supported sensitive metadata found.[/green]"
            )

    except (FileNotFoundError, FileExistsError, ValueError, OSError) as error:
        console.print(f"[red]Error:[/red] {error}")
        raise typer.Exit(code=1)


@app.command()
def verify(
    path: Path = typer.Argument(..., exists=True, readable=True),
) -> None:
    """Verify whether supported privacy-sensitive metadata remains."""
    try:
        _, risk = _scan_with_risk(path)

        if not risk["findings"]:
            console.print(
                "[green]PASS:[/green] No supported privacy-sensitive metadata was detected."
            )
            return

        console.print(
            f"[red]FAIL:[/red] Risk remains "
            f"{risk['risk_level']} ({risk['risk_score']}/100)."
        )

        for finding in risk["findings"]:
            console.print(
                f"- [{finding['severity']}]{finding['field']}[/]: "
                f"{finding['reason']}"
            )

        raise typer.Exit(code=2)

    except (FileNotFoundError, ValueError, OSError) as error:
        console.print(f"[red]Error:[/red] {error}")
        raise typer.Exit(code=1)


if __name__ == "__main__":
    app()
