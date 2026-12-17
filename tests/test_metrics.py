import json
import re
from pathlib import Path

import pytest
import yaml

from netpacapp.services.metrics import (METRICS, METRICS_TOKEN_PREFIX, escape_label, format_value, hash_metrics_token, labels_key,
                     metrics_token_valid, new_metrics_token, render)

MONITORING = Path(__file__).resolve().parent.parent / "monitoring"
DASHBOARD = MONITORING / "grafana" / "netpac-dashboard.json"
ALERTS = MONITORING / "prometheus" / "netpac-alerts.yml"
METRIC_NAME_RE = re.compile(r"\bnetpac_[a-z_]+\b")


def test_render_groups_samples_with_help_and_type():
    text = render([
        ("netpac_jobs_total", {"type": "ansible", "status": "failed"}, 3),
        ("netpac_build_info", {"version": "9.6.1"}, 1),
        ("netpac_jobs_total", {"type": "python", "status": "failed"}, 0),
        ("netpac_groups", {}, 4),
    ])
    assert text.endswith("\n")
    lines = text.splitlines()
    assert lines[:3] == ["# HELP netpac_build_info NetPAC version (always 1)", "# TYPE netpac_build_info gauge",
                         'netpac_build_info{version="9.6.1"} 1']
    assert "# TYPE netpac_jobs_total counter" in lines
    assert 'netpac_jobs_total{status="failed",type="ansible"} 3' in lines
    assert 'netpac_jobs_total{status="failed",type="python"} 0' in lines
    assert "netpac_groups 4" in lines
    assert lines.count("# TYPE netpac_jobs_total counter") == 1


def test_label_values_are_escaped():
    assert escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    text = render([("netpac_api_token_expiry_timestamp_seconds", {"user": "anna", "name": 'CI "prod"'}, 1)])
    assert 'name="CI \\"prod\\""' in text


@pytest.mark.parametrize("value, text", [(3, "3"), (2.5, "2.5"), (1765843200.0, "1765843200"), (float("nan"), "NaN"),
                                         (float("inf"), "+Inf")])
def test_values(value, text):
    assert format_value(value) == text


def test_unknown_metric_is_refused():
    with pytest.raises(ValueError):
        render([("netpac_unknown", {}, 1)])


def test_metric_names_follow_prometheus_conventions():
    for name, (metric_type, help_text) in METRICS.items():
        assert re.fullmatch(r"netpac_[a-z_]+", name) and help_text
        assert metric_type in ("counter", "gauge")
        assert name.endswith("_total") == (metric_type == "counter"), name


def test_token():
    token, token_hash = new_metrics_token()
    assert token.startswith(METRICS_TOKEN_PREFIX) and token_hash == hash_metrics_token(token)
    assert metrics_token_valid(f"Bearer {token}", token_hash)
    assert metrics_token_valid(f"bearer  {token} ", token_hash)
    assert not metrics_token_valid(f"Bearer {token}x", token_hash)
    assert not metrics_token_valid(f"Basic {token}", token_hash)
    assert not metrics_token_valid(None, token_hash)
    assert not metrics_token_valid(f"Bearer {token}", None)
    assert not metrics_token_valid("Bearer nppat-abc", token_hash)


def test_labels_key_is_stable():
    assert labels_key({"type": "python", "status": "failed"}) == labels_key({"status": "failed", "type": "python"})
    assert labels_key({}) == labels_key(None) == "{}"


def test_dashboard_uses_only_existing_metrics():
    dashboard = json.loads(DASHBOARD.read_text())
    expressions = [t["expr"] for panel in dashboard["panels"] for t in panel.get("targets", [])]
    assert expressions
    used = {name for expr in expressions for name in METRIC_NAME_RE.findall(expr)}
    assert used and used <= set(METRICS), f"unknown metrics in the dashboard: {used - set(METRICS)}"
    ids = [panel["id"] for panel in dashboard["panels"]]
    assert len(ids) == len(set(ids))


def test_alert_rules_use_only_existing_metrics():
    rules = yaml.safe_load(ALERTS.read_text())["groups"][0]["rules"]
    assert rules
    for rule in rules:
        assert rule["alert"] and rule["expr"] and rule["labels"]["severity"] in ("critical", "warning", "info")
        unknown = set(METRIC_NAME_RE.findall(rule["expr"])) - set(METRICS)
        assert not unknown, f"{rule['alert']}: unknown metrics {unknown}"
