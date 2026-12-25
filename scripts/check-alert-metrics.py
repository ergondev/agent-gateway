#!/usr/bin/env python3
"""Verify every metric and label referenced in deploy/alerts/agent-gateway.yaml matches metrics.rs.

Also includes mutation self-tests (--self-test) so regressions in the parity check itself fail CI.
"""

from __future__ import annotations

import argparse
import pathlib
import re
import sys
import tempfile
from typing import Any, Dict, List, Set, Tuple

try:
    import yaml
except ImportError as exc:  # pragma: no cover
    raise SystemExit(
        "error: PyYAML is required for strict YAML parsing (pip install pyyaml)"
    ) from exc

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
METRICS_RS = REPO_ROOT / "server" / "crates" / "gateway-core" / "src" / "metrics.rs"
ALERTS_YAML = REPO_ROOT / "deploy" / "alerts" / "agent-gateway.yaml"

# Standard scrape-time metrics injected by Prometheus / VictoriaMetrics itself.
SCRAPE_META_METRICS: Set[str] = {
    "up",
    "scrape_duration_seconds",
    "scrape_samples_scraped",
}

# Standard labels attached by Prometheus / VictoriaMetrics at scrape time.
SCRAPE_META_LABELS: Set[str] = {
    "__name__",
    "job",
    "instance",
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


def parse_emitted_metrics(
    metrics_rs: pathlib.Path,
) -> Tuple[Set[str], Set[str], Dict[str, Set[str]]]:
    """Extract emitted metric families, histogram families, and emitted label sets from metrics.rs.

    Validates both '# TYPE' declarations AND emitted sample lines inside render_prometheus().
    """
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
        raise ValueError(f"could not find METRIC_NAMES in {metrics_rs}")

    emitted: Set[str] = set()
    for ident in re.findall(r"\b(METRIC_[A-Z0-9_]+)\b", names_block.group(1)):
        if ident not in const_map:
            raise ValueError(f"METRIC_NAMES references undefined const {ident}")
        emitted.add(const_map[ident])

    render_match = re.search(r"pub fn render_prometheus\b.*", source, re.DOTALL)
    if not render_match:
        raise ValueError(f"could not find render_prometheus in {metrics_rs}")
    render_body = render_match.group(0)

    # 1. Parse "# TYPE <const> <kind>" lines.
    rendered_types: Dict[str, str] = {}
    for match in re.finditer(
        r'"# TYPE \{?(METRIC_[A-Z0-9_]+)\}? ([a-z]+)"',
        render_body,
    ):
        const_name, metric_kind = match.group(1), match.group(2)
        if const_name in const_map:
            rendered_types[const_map[const_name]] = metric_kind

    missing_type = emitted - set(rendered_types.keys())
    if missing_type:
        raise ValueError(
            f"metrics declared in METRIC_NAMES but not rendered with # TYPE: {sorted(missing_type)}"
        )

    histograms = {name for name, kind in rendered_types.items() if kind == "histogram"}

    # 2. Parse actual emitted sample lines inside writeln!(...) strings (excluding # HELP / # TYPE).
    emitted_samples: Set[str] = set()
    emitted_labels: Dict[str, Set[str]] = {}
    histogram_parts: Dict[str, Set[str]] = {h: set() for h in histograms}

    # Match format strings in render_prometheus that start with {METRIC_...}
    sample_pattern = re.compile(
        r'"\{(METRIC_[A-Z0-9_]+)\}(_bucket|_sum|_count)?(?:\{\{((?:[^{}]|\{[^{}]*\})*)\}\})?\s'
    )
    for match in sample_pattern.finditer(render_body):
        const_name, suffix, label_block = (
            match.group(1),
            match.group(2) or "",
            match.group(3) or "",
        )
        if const_name not in const_map:
            continue
        base_name = const_map[const_name]
        full_name = f"{base_name}{suffix}"
        emitted_samples.add(full_name)

        if base_name in histograms and suffix in HISTOGRAM_SUFFIXES:
            histogram_parts[base_name].add(suffix)

        labels = set(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)=\\"', label_block))
        emitted_labels.setdefault(full_name, set()).update(labels)
        # Also aggregate base labels for convenience when checking bare family refs (non-histograms).
        if not suffix:
            emitted_labels.setdefault(base_name, set()).update(labels)

    # Every non-histogram must have a sample line for the base metric name.
    missing_samples: List[str] = []
    for name in sorted(emitted):
        if name in histograms:
            missing_suffixes = set(HISTOGRAM_SUFFIXES) - histogram_parts[name]
            if missing_suffixes:
                missing_samples.append(f"{name} (missing {sorted(missing_suffixes)})")
        else:
            if name not in emitted_samples:
                missing_samples.append(name)

    if missing_samples:
        raise ValueError(
            f"metrics declared in METRIC_NAMES but missing emitted sample lines: {missing_samples}"
        )

    return emitted, histograms, emitted_labels


def parse_alert_rules(yaml_path: pathlib.Path) -> List[Dict[str, Any]]:
    """Strictly parse Prometheus/VictoriaMetrics alert rule YAML via PyYAML safe_load."""
    raw_text = yaml_path.read_text(encoding="utf-8")
    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError(f"{yaml_path}: root YAML document must be a mapping")

    groups = data.get("groups")
    if not isinstance(groups, list) or not groups:
        raise ValueError(f"{yaml_path}: 'groups' must be a non-empty list")

    extra_top = set(data.keys()) - {"groups"}
    if extra_top:
        raise ValueError(f"{yaml_path}: unexpected top-level keys: {sorted(extra_top)}")

    rules: List[Dict[str, Any]] = []
    for g_idx, group in enumerate(groups):
        if not isinstance(group, dict):
            raise ValueError(f"{yaml_path}: groups[{g_idx}] must be a mapping")
        g_name = group.get("name")
        if not isinstance(g_name, str) or not g_name.strip():
            raise ValueError(f"{yaml_path}: groups[{g_idx}] missing non-empty 'name'")
        g_rules = group.get("rules")
        if not isinstance(g_rules, list) or not g_rules:
            raise ValueError(f"{yaml_path}: group '{g_name}' must have a non-empty 'rules' list")

        for r_idx, rule in enumerate(g_rules):
            if not isinstance(rule, dict):
                raise ValueError(f"{yaml_path}: {g_name}.rules[{r_idx}] must be a mapping")
            if "record" in rule:
                raise ValueError(
                    f"{yaml_path}: {g_name}.rules[{r_idx}] is a recording rule ('record: {rule['record']}'), "
                    "which is not supported in this alert-only rules file"
                )
            if "alert" not in rule:
                raise ValueError(
                    f"{yaml_path}: {g_name}.rules[{r_idx}] missing 'alert' key (got keys: {sorted(rule.keys())})"
                )
            allowed_keys = {"alert", "expr", "for", "keep_firing_for", "labels", "annotations"}
            unknown_keys = set(rule.keys()) - allowed_keys
            if unknown_keys:
                raise ValueError(
                    f"{yaml_path}: alert '{rule.get('alert')}' has unexpected keys: {sorted(unknown_keys)}"
                )
            rules.append(rule)

    return rules


def _strip_quoted(text: str) -> str:
    text = re.sub(r'"(?:\\.|[^"\\])*"', '""', text)
    text = re.sub(r"'(?:\\.|[^'\\])*'", "''", text)
    return text


def extract_metric_and_label_refs(
    expr: str,
) -> Tuple[List[Tuple[str, Set[str]]], Set[str]]:
    """Extract (metric_name, matcher_labels) pairs and grouping labels from PromQL.

    Also handles {__name__="..."} and {__name__=~"..."} selectors.
    """
    metric_refs: List[Tuple[str, Set[str]]] = []
    grouping_labels: Set[str] = set()

    # Extract explicit grouping labels from by/without/on/ignoring/group_left/group_right clauses.
    for clause_match in re.finditer(
        r"\b(?:by|without|on|ignoring|group_left|group_right)\s*\(([^)]*)\)",
        expr,
    ):
        for lbl in re.findall(r"\b([a-zA-Z_][a-zA-Z0-9_]*)\b", clause_match.group(1)):
            grouping_labels.add(lbl)

    # First pass: inspect vector selectors with label matchers, including {__name__="..."}.
    consumed_spans: List[Tuple[int, int]] = []
    selector_pattern = re.compile(r"([a-zA-Z_:][a-zA-Z0-9_:]*)?\s*\{([^{}]*)\}")
    for m in selector_pattern.finditer(expr):
        raw_metric = m.group(1)
        body = m.group(2)
        labels = set(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!=|!~|=)', body))

        if raw_metric and raw_metric not in PROMQL_KEYWORDS:
            metric_refs.append((raw_metric, labels))
            consumed_spans.append(m.span())
        else:
            # Handle {__name__="metric_name", ...}
            name_exact = re.findall(r'__name__\s*=\s*"([^"]+)"', body)
            name_exact += re.findall(r"__name__\s*=\s*'([^']+)'", body)
            name_regex = re.findall(r'__name__\s*=~\s*"([^"]+)"', body)
            name_regex += re.findall(r"__name__\s*=~\s*'([^']+)'", body)
            found_any = False
            for nm in name_exact:
                metric_refs.append((nm, labels - {"__name__"}))
                found_any = True
            for rgx in name_regex:
                # For simple anchored alternation like "a|b", validate each literal; otherwise fail closed.
                parts = rgx.strip("^$").split("|")
                if all(re.fullmatch(r"[a-zA-Z_:][a-zA-Z0-9_:]*", p) for p in parts):
                    for p in parts:
                        metric_refs.append((p, labels - {"__name__"}))
                else:
                    metric_refs.append((f"<regex:{rgx}>", labels - {"__name__"}))
                found_any = True
            if found_any:
                consumed_spans.append(m.span())

    # Replace consumed selector spans with spaces so we don't double-count.
    chars = list(expr)
    for start, end in consumed_spans:
        for idx in range(start, end):
            chars[idx] = " "
    remainder = "".join(chars)

    # Strip quoted strings, matcher blocks, range selectors, scientific notation, and grouping clauses.
    cleaned = _strip_quoted(remainder)
    cleaned = re.sub(r"\{[^{}]*\}", "{}", cleaned)
    cleaned = re.sub(r"\[[^\]]+\]", "[]", cleaned)
    cleaned = re.sub(r"\b\d+(?:\.\d+)?[eE][+-]?\d+\b", "0", cleaned)
    cleaned = re.sub(
        r"\b(by|without|on|ignoring|group_left|group_right)\s*\([^)]*\)",
        r"\1 ()",
        cleaned,
    )

    for token in re.findall(r"\b([a-zA-Z_:][a-zA-Z0-9_:]*)\b", cleaned):
        if token in PROMQL_KEYWORDS:
            continue
        metric_refs.append((token, set()))

    return metric_refs, grouping_labels


def validate_parity(
    metrics_rs: pathlib.Path, alerts_yaml: pathlib.Path
) -> Tuple[List[str], Dict[str, Any]]:
    """Run full parity validation and return (errors, stats)."""
    emitted, histograms, emitted_labels = parse_emitted_metrics(metrics_rs)
    rules = parse_alert_rules(alerts_yaml)

    if not rules:
        return [f"no alert rules found in {alerts_yaml}"], {}

    errors: List[str] = []
    verified_refs: Set[str] = set()

    for rule in rules:
        name = str(rule.get("alert", "<unnamed>")).strip()
        if not name:
            errors.append("encountered rule with empty alert name")
            continue

        expr = rule.get("expr")
        if not isinstance(expr, str) or not expr.strip():
            errors.append(f"{name}: missing or non-string expr")
            continue
        expr = expr.strip()

        labels = rule.get("labels")
        if not isinstance(labels, dict) or not labels.get("severity"):
            errors.append(f"{name}: missing labels.severity")

        annotations = rule.get("annotations")
        if not isinstance(annotations, dict) or not annotations.get("summary"):
            errors.append(f"{name}: missing annotations.summary")

        refs, grouping_labels = extract_metric_and_label_refs(expr)
        if not refs:
            errors.append(f"{name}: expr references no metrics: {expr}")
            continue

        rule_allowed_labels: Set[str] = set(SCRAPE_META_LABELS)
        for metric, matcher_labels in refs:
            if metric.startswith("<regex:"):
                errors.append(f"{name}: unsupported non-literal __name__ regex selector '{metric}'")
                continue

            if metric in SCRAPE_META_METRICS:
                verified_refs.add(metric)
                # Scrape meta metrics may carry arbitrary target/scrape labels.
                continue

            # Bare histogram family names are NOT emitted samples; require _bucket/_sum/_count.
            if metric in histograms:
                errors.append(
                    f"{name}: bare histogram metric '{metric}' is not valid in PromQL; "
                    f"use one of {[metric + s for s in HISTOGRAM_SUFFIXES]}"
                )
                continue

            if metric in emitted:
                verified_refs.add(metric)
                allowed = emitted_labels.get(metric, set()) | SCRAPE_META_LABELS
                rule_allowed_labels.update(allowed)
                unknown_labels = matcher_labels - allowed
                if unknown_labels:
                    errors.append(
                        f"{name}: metric '{metric}' matched unknown label(s) {sorted(unknown_labels)} "
                        f"(emitted: {sorted(emitted_labels.get(metric, set()))})"
                    )
                continue

            matched_histogram = False
            for suffix in HISTOGRAM_SUFFIXES:
                if metric.endswith(suffix):
                    base = metric[: -len(suffix)]
                    if base in histograms:
                        verified_refs.add(metric)
                        allowed = emitted_labels.get(metric, set()) | SCRAPE_META_LABELS
                        rule_allowed_labels.update(allowed)
                        unknown_labels = matcher_labels - allowed
                        if unknown_labels:
                            errors.append(
                                f"{name}: metric '{metric}' matched unknown label(s) {sorted(unknown_labels)} "
                                f"(emitted: {sorted(emitted_labels.get(metric, set()))})"
                            )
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

            errors.append(f"{name}: references unknown/unemitted metric '{metric}'")

        # Check grouping labels if the rule references only agent-gateway metrics (not scrape meta).
        if not any(m in SCRAPE_META_METRICS for m, _ in refs):
            unknown_group = grouping_labels - rule_allowed_labels
            if unknown_group:
                errors.append(
                    f"{name}: groups by unknown label(s) {sorted(unknown_group)} "
                    f"(allowed: {sorted(rule_allowed_labels - SCRAPE_META_LABELS)})"
                )

    stats = {
        "alerts": len(rules),
        "emitted": len(emitted),
        "histograms": len(histograms),
        "verified_refs": sorted(verified_refs),
    }
    return errors, stats


def run_self_tests() -> int:
    """Run mutation tests proving the parity script rejects known broken inputs."""
    base_metrics = METRICS_RS.read_text(encoding="utf-8")
    failures: List[str] = []

    def expect_rejected(case_name: str, metrics_text: str, alerts_text: str) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            m_path = pathlib.Path(tmp) / "metrics.rs"
            a_path = pathlib.Path(tmp) / "alerts.yaml"
            m_path.write_text(metrics_text, encoding="utf-8")
            a_path.write_text(alerts_text, encoding="utf-8")
            try:
                errs, _ = validate_parity(m_path, a_path)
            except ValueError:
                return
            if not errs:
                failures.append(f"self-test '{case_name}' unexpectedly PASSED")

    # 1. Unknown metric via {__name__="..."}
    expect_rejected(
        "__name__ selector unknown metric",
        base_metrics,
        """groups:
  - name: test
    rules:
      - alert: BadNameSelector
        expr: sum({__name__="agent_gateway_does_not_exist"}) > 0
        labels: { severity: warning }
        annotations: { summary: "bad" }
""",
    )

    # 2. Bare histogram name without _bucket/_sum/_count
    expect_rejected(
        "bare histogram name",
        base_metrics,
        """groups:
  - name: test
    rules:
      - alert: BareHistogram
        expr: rate(agent_gateway_request_duration_seconds[5m]) > 1
        labels: { severity: warning }
        annotations: { summary: "bad" }
""",
    )

    # 3. Unknown label matcher on emitted metric
    expect_rejected(
        "unknown label matcher",
        base_metrics,
        """groups:
  - name: test
    rules:
      - alert: BadLabel
        expr: sum(rate(agent_gateway_requests_total{nonexistent="foo"}[5m])) > 0
        labels: { severity: warning }
        annotations: { summary: "bad" }
""",
    )

    # 4. Recording rule rejected instead of overwriting alert expr
    expect_rejected(
        "recording rule rejected",
        base_metrics,
        """groups:
  - name: test
    rules:
      - record: job:req:rate5m
        expr: rate(agent_gateway_requests_total[5m])
""",
    )

    # 5. Flow mapping with expr before alert and bad metric
    expect_rejected(
        "flow mapping bad metric",
        base_metrics,
        """groups:
  - name: test
    rules:
      - { expr: "agent_gateway_fake_metric > 0", alert: FlowBad, labels: { severity: warning }, annotations: { summary: "bad" } }
""",
    )

    # 6. Metric declared with # TYPE but missing emitted sample line
    broken_metrics = base_metrics.replace(
        '"{METRIC_UPSTREAMS_CONFIGURED} {}",',
        '"// removed sample line",',
    )
    expect_rejected(
        "missing emitted sample line",
        broken_metrics,
        ALERTS_YAML.read_text(encoding="utf-8"),
    )

    # 7. Unknown grouping label
    expect_rejected(
        "unknown grouping label",
        base_metrics,
        """groups:
  - name: test
    rules:
      - alert: BadGroupLabel
        expr: sum by (bogus_label) (rate(agent_gateway_requests_total[5m])) > 0
        labels: { severity: warning }
        annotations: { summary: "bad" }
""",
    )

    if failures:
        print("Self-tests FAILED:", file=sys.stderr)
        for f in failures:
            print(f"  - {f}", file=sys.stderr)
        return 1

    print("Self-tests PASSED: 7/7 mutation cases rejected as expected.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run mutation self-tests against the parity validator",
    )
    args = parser.parse_args()

    if not METRICS_RS.is_file():
        print(f"error: missing {METRICS_RS}", file=sys.stderr)
        return 1
    if not ALERTS_YAML.is_file():
        print(f"error: missing {ALERTS_YAML}", file=sys.stderr)
        return 1

    try:
        errors, stats = validate_parity(METRICS_RS, ALERTS_YAML)
    except ValueError as exc:
        print(f"Alert metric parity check FAILED: {exc}", file=sys.stderr)
        return 1

    if errors:
        print("Alert metric parity check FAILED:", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        f"Alert metric parity check PASSED: "
        f"{stats['alerts']} alerts checked, "
        f"{stats['emitted']} emitted metric families ({stats['histograms']} histogram), "
        f"{len(stats['verified_refs'])} distinct metric references verified."
    )
    print(f"Verified references: {', '.join(stats['verified_refs'])}")

    if args.self_test:
        return run_self_tests()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
