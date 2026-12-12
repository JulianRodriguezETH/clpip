"""Formato de resultados: resumen legible en español."""

from __future__ import annotations

from .runner import Result


def summarize(results: list[Result]) -> str:
    findings = [r for r in results if r.failed]
    lines: list[str] = []
    lines.append("")
    lines.append(f"  Casos probados : {len(results)}")
    lines.append(f"  Rechazados OK  : {len(results) - len(findings)}")
    lines.append(f"  HALLAZGOS      : {len(findings)}")
    lines.append("")

    if findings:
        lines.append("  Tokens maliciosos ACEPTADOS por el verificador:")
        for r in findings:
            cve = f"  [{r.case.cve}]" if r.case.cve else ""
            lines.append(f"    ✗ {r.case.name} — {r.case.description}{cve}")
        lines.append("")
    else:
        lines.append("  Sin hallazgos: el verificador rechazo todos los casos.")
        lines.append("")
    return "\n".join(lines)


def exit_code(results: list[Result]) -> int:
    """0 si no hay hallazgos; 1 si algun token malicioso fue aceptado."""
    return 1 if any(r.failed for r in results) else 0
