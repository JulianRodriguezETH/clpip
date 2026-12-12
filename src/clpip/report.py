"""Result formatting: a readable summary."""

from __future__ import annotations

from .runner import Result


def summarize(results: list[Result]) -> str:
    findings = [r for r in results if r.failed]
    lines: list[str] = []
    lines.append("")
    lines.append(f"  Cases tested  : {len(results)}")
    lines.append(f"  Rejected OK   : {len(results) - len(findings)}")
    lines.append(f"  FINDINGS      : {len(findings)}")
    lines.append("")

    if findings:
        lines.append("  Malicious tokens ACCEPTED by the verifier:")
        for r in findings:
            cve = f"  [{r.case.cve}]" if r.case.cve else ""
            lines.append(f"    x {r.case.name} - {r.case.description}{cve}")
        lines.append("")
    else:
        lines.append("  No findings: the verifier rejected every case.")
        lines.append("")
    return "\n".join(lines)


def exit_code(results: list[Result]) -> int:
    """0 if there are no findings; 1 if any malicious token was accepted."""
    return 1 if any(r.failed for r in results) else 0
