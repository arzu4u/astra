"""ASTRA command-line interface."""

from __future__ import annotations

import json
from enum import Enum
from pathlib import Path
from typing import Any

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from astra.ai.local_llm import interpret
from astra.core.pipeline import analyze_file

console = Console()


def json_default(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    raise TypeError(f"Object of type {type(value).__name__} is not JSON serializable")


@click.command()
@click.argument("filepath", type=click.Path(exists=True, dir_okay=False, path_type=Path))
@click.option("--json", "output_json", is_flag=True, help="Emit machine-readable JSON.")
@click.option("--ai", is_flag=True, help="Ask a local Ollama model to interpret selected evidence.")
@click.option("--model", default="llama3.2:3b", show_default=True, help="Ollama model used with --ai.")
def analyze(filepath: Path, output_json: bool, ai: bool, model: str) -> None:
    """Statically analyze FILEPATH without executing it."""
    result = analyze_file(str(filepath))
    data = result.to_dict()

    ai_text = None
    ai_error = None
    if ai:
        try:
            ai_text = interpret(data, model=model)
        except RuntimeError as exc:
            ai_error = str(exc)

    if output_json:
        if ai_text is not None:
            data["ai_interpretation"] = ai_text
        if ai_error is not None:
            data["ai_error"] = ai_error
        click.echo(json.dumps(data, indent=2, default=json_default))
        return

    console.print(Panel.fit("[bold cyan]ASTRA[/bold cyan] — Deep Static Artifact Intelligence"))
    info = Table(title="Artifact")
    info.add_column("Property")
    info.add_column("Value")
    info.add_row("Name", result.artifact.name)
    info.add_row("Type", result.artifact.detected_type.value)
    info.add_row("Size", f"{result.artifact.size_bytes:,} bytes")
    info.add_row("SHA256", result.artifact.sha256)
    info.add_row("Status", result.status.value)
    console.print(info)

    findings = Table(title="Findings")
    findings.add_column("Severity")
    findings.add_column("Confidence")
    findings.add_column("Finding")
    for finding in result.findings:
        findings.add_row(finding.severity.value.upper(), finding.confidence.value.upper(), finding.description)
    if result.findings:
        console.print(findings)
    else:
        console.print("No static findings were produced by the checks that completed.")

    if result.capabilities:
        caps = Table(title="Inferred Capabilities")
        caps.add_column("Capability")
        caps.add_column("Confidence")
        caps.add_column("Evidence")
        for cap in result.capabilities:
            caps.add_row(cap.name, cap.confidence.value.upper(), ", ".join(cap.evidence))
        console.print(caps)

    ioc_count = sum(len(values) for values in result.iocs.values())
    console.print(f"IOCs extracted: {ioc_count}")
    console.print(f"Analysis duration: {result.analysis_duration_ms} ms")
    console.print("[dim]Static analysis does not establish runtime behavior or guarantee safety.[/dim]")

    if ai_text:
        console.print(Panel(ai_text, title=f"Local AI interpretation — {model}"))
    elif ai_error:
        console.print(f"[yellow]AI interpretation unavailable:[/yellow] {ai_error}")


if __name__ == "__main__":
    analyze()
