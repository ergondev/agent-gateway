#!/usr/bin/env python3
"""Verify every metric referenced in deploy/alerts/agent-gateway.yaml is emitted by the Rust server."""

from __future__ import annotations

import pathlib
import re
import sys
from typing import Dict, List, Set, Tuple

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
METRICS_RS = REPO_ROOT / "server" / "crates" / "gateway-core" / "src" / "metrics.rs"
ALERTS_YAML = REPO_ROOT / "deploy" / "alerts" / "agent-gateway.yaml"

# Standard scrape-time metrics injected by Prometheus / VictoriaMetrics itself.
SCRAPE_META_METRICS: Set[str] = {
    "up",
    "scrape_duration_seconds",
    "scrape_samples_scraped",
}

PROMQL_KEYWORDS: Set[str] = {
    "abs",
    "absent",
    "absent_over_time",
    "and",
    "avg",
    "avg_over_time",
    "bool",
    "bottomk",
    "by",
    "ceil",
    "changes",
    "clamp",
    "clamp_max",
    "clamp_min",
    "count",
    "count_over_time",
    "count_values",
    "delta",
    "deriv",
    "exp",
    "floor",
    "group",
    "group_left",
    "group_right",
    "histogram_quantile",
    "idelta",
    "ignoring",
    "increase",
    "irate",
    "label_join",
    "label_replace",
    "ln",
    "log10",
    "log2",
    "max",
    "max_over_time",
    "min",
    "min_over_time",
    "offset",
    "on",
    "or",
    "predict_linear",
    "quantile",
    "quantile_over_time",
    "rate",
    "resets",
    "round",
    "scalar",
    "sort",
    "sort_desc",
    "sqrt",
    "stddev",
    "stddev_over_time",
    "stdvar",
    "stdvar_over_time",
    "sum",
    "sum_over_time",
    "time",
    "timestamp",
    "topk",
    "unless",
    "vector",
    "without",
}

HISTOGRAM_SUFFIXES: Tuple[str, ...] = ("_bucket", "_sum", "_count")


def parse_emitted_metrics(metrics_rs: pathlib.Path) -> Tuple[Set[str], Set[str]]:
    """Extract emitted metric family names and histogram families from metrics.rs."""
    source = metrics_rs.read_text(encoding="utf-8")

    const_map: Dict[str, str] = {}
    for match in re.finditer(
        r'pub const (METRIC_[A-Z0-9_]+): &str = "([a-zA-Z_:][a-zA-Z0-9_:]*)";',
        source,
    ):
        const_map[match.group(1)] = match.group(2)

    names_block = re.search(
        r"pub const METRIC_NAMES: &\[&str\] = &\[(.*?)\];",
        source,
        re.DOTALL,
    )
    if not names_block:
        raise SystemExit(f"error: could not find METRIC_NAMES in {metrics_rs}")

    emitted: Set[str] = set()
    for ident in re.findall(r"\b(METRIC_[A-Z0-9_]+)\b", names_block.group(1)):
        if ident not in const_map:
            raise SystemExit(f"error: METRIC_NAMES references undefined const {ident}")
        emitted.add(const_map[ident])

    # Confirm each METRIC_* constant appears in a "# TYPE ... <kind>" line inside render_prometheus.
    render_match = re.search(r"pub fn render_prometheus\b.*", source, re.DOTALL)
    if not render_match:
        raise SystemExit(f"error: could not find render_prometheus in {metrics_rs}")
    render_body = render_match.group(0)

    rendered_types: Dict[str, str] = {}
    for match in re.finditer(
        r'"# TYPE \{?(METRIC_[A-Z0-9_]+)\}? ([a-z]+)"',
        render_body,
    ):
        const_name, metric_kind = match.group(1), match.group(2)
        if const_name in const_map:
            rendered_types[const_map[const_name]] = metric_kind

    missing_render = emitted - set(rendered_types.keys())
    if missing_render:
        raise SystemExit(
            f"error: metrics declared in METRIC_NAMES but not rendered with # TYPE: {sorted(missing_render)}"
        )

    histograms = {name for name, kind in rendered_types.items() if kind == "histogram"}
    return emitted, histograms


def parse_alert_rules(yaml_path: pathlib.Path) -> List[Dict[str, str]]:
    """Parse alert rules from Prometheus/VictoriaMetrics YAML using only the stdlib."""
    lines = yaml_path.read_text(encoding="utf-8").splitlines()
    rules: List[Dict[str, str]] = []
    current: Dict[str, str] | None = None
    i = 0
    n = len(lines)

    def indent_of(line: str) -> int:
        return len(line) - len(line.lstrip(" "))

    def flush() -> None:
        nonlocal current
        if current is not None:
            rules.append(current)
            current = None

    while i < n:
        raw = lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue

        m_alert = re.match(r"^(\s*)-\s+alert:\s*(.+?)\s*$", raw)
        if m_alert:
            flush()
            current = {"alert": m_alert.group(2).strip().strip("\"'")}
            i += 1
            continue

        if current is not None:
            m_expr = re.match(r"^(\s*)expr:\s*(.*)$", raw)
            if m_expr:
                base_indent = len(m_expr.group(1))
                value = m_expr.group(2).strip()
                if value in ("|", ">", "|-", ">-", "|+", ">+"):
                    parts: List[str] = []
                    i += 1
                    while i < n:
                        nxt = lines[i]
                        if not nxt.strip():
                            i += 1
                            continue
                        if indent_of(nxt) <= base_indent:
                            break
                        parts.append(nxt.strip())
                        i += 1
                    current["expr"] = " ".join(parts)
                    continue
                current["expr"] = value.strip("\"'")
                i += 1
                continue

            m_sev = re.match(r"^\s*severity:\s*(.+?)\s*$", raw)
            if m_sev:
                current["severity"] = m_sev.group(1).strip().strip("\"'")
                i += 1
                continue

            m_sum = re.match(r"^\s*summary:\s*(.+?)\s*$", raw)
            if m_sum:
                current["summary"] = m_sum.group(1).strip().strip("\"'")
                i += 1
                continue

        i += 1

    flush()
    return rules


def extract_promql_metrics(expr: str) -> Set[str]:
    """Extract candidate metric identifiers from a PromQL expression."""
    # Remove quoted strings first.
    cleaned = re.sub(r'"(?:\\.|[^"\\])*"', '""', expr)
    cleaned = re.sub(r"'(?:\\.|[^'\\])*'", "''", cleaned)
    # Remove label matcher blocks {...}.
    cleaned = re.sub(r"\{[^{}]*\}", "{}", cleaned)
    # Remove range durations like [5m], [1h30m].
    cleaned = re.sub(r"\[[^\]]+\]", "[]", cleaned)
    # Remove scientific notation literals (e.g. 1e-9).
    cleaned = re.sub(r"\b\d+(?:\.\d+)?[eE][+-]?\d+\b", "0", cleaned)

    # Identify grouping modifier clauses: by (a, b) / without (a, b) / on (a, b) / ignoring (a, b).
    def strip_label_list(match: re.Match[str]) -> str:
        return f"{match.group(1)} ()"

    cleaned = re.sub(
        r"\b(by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)",
        strip_label_list,
        cleaned,
    )

    metrics: Set[str] = set()
    for token in re.findall(r"\b([a-zA-Z_:][a-zA-Z0-9_:]*)\b", cleaned):
        if token in PROMQL_KEYWORDS:
            continue
        metrics.add(token)
    return metrics


def main() -> int:
    if not METRICS_RS.is_file():
        print(f"error: missing {METRICS_RS}", file=sys.stderr)
        return 1
    if not ALERTS_YAML.is_file():
        print(f"error: missing {ALERTS_YAML}", file=sys.stderr)
        return 1

    emitted, histograms = parse_emitted_metrics(METRICS_RS)
    rules = parse_alert_rules(ALERTS_YAML)

    if not rules:
        print(f"error: no alert rules found in {ALERTS_YAML}", file=sys.stderr)
        return 1

    errors: List[str] = []
    verified_refs: Set[str] = set()

    for rule in rules:
        name = rule.get("alert", "<unnamed>")
        expr = rule.get("expr", "").strip()
        if not expr:
            errors.append(f"{name}: missing expr")
            continue
        if not rule.get("severity"):
            errors.append(f"{name}: missing labels.severity")
        if not rule.get("summary"):
            errors.append(f"{name}: missing annotations.summary")

        refs = extract_promql_metrics(expr)
        if not refs:
            errors.append(f"{name}: expr references no metrics: {expr}")
            continue

        for metric in sorted(refs):
            if metric in SCRAPE_META_METRICS or metric in emitted:
                verified_refs.add(metric)
                continue

            matched_histogram = False
            for suffix in HISTOGRAM_SUFFIXES:
                if metric.endswith(suffix):
                    base = metric[: -len(suffix)]
                    if base in histograms:
                        verified_refs.add(metric)
                        matched_histogram = True
                        break
                    if base in emitted:
                        errors.append(
                            f"{name}: metric '{metric}' uses histogram suffix '{suffix}' on non-histogram '{base}'"
                        )
                        matched_histogram = True
                        break
            if matched_histogram:
                continue

            errors.append(
                f"{name}: references unknown/unemitted metric '{metric}'"
            )

    if errors:
        print("Alert metric parity check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Alert metric parity check PASSED: "
        f"{len(rules)} alerts checked, "
        f"{len(emitted)} emitted metric families ({len(histograms)} histogram), "
        f"{len(verified_refs)} distinct metric references verified."
    )
    print(f"Verified references: {', '.join(sorted(verified_refs))}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
