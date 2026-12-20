"""Validation tests for deployment, observability, CI, and packaging artifacts."""

from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent

OWNED_FILES: tuple[str, ...] = (
    "deploy/Dockerfile",
    "deploy/docker-compose.yml",
    "deploy/otel-collector.yaml",
    "deploy/prometheus.yml",
    "deploy/grafana/minusgateway-dashboard.json",
    "deploy/systemd/minusgateway.service",
    "deploy/README.md",
    ".github/workflows/ci.yml",
    "pyproject.toml",
    "tests/test_deploy_artifacts.py",
)

YAML_FILES: tuple[str, ...] = (
    "deploy/docker-compose.yml",
    "deploy/otel-collector.yaml",
    "deploy/prometheus.yml",
    ".github/workflows/ci.yml",
)

_METRIC_NAME_RE = re.compile(r"\bminusgateway_[a-z0-9_]+\b")
_DASHBOARD_HISTOGRAM_SUFFIXES: tuple[str, ...] = ("_bucket", "_sum", "_count")
_EMOJI_RE = re.compile(
    "["
    "\U0001f300-\U0001faff"
    "\U00002700-\U000027bf"
    "\U00002600-\U000026ff"
    "\U0000fe0f"
    "]"
)


def _events_metric_names() -> set[str]:
    events_text = (REPO_ROOT / "minusgateway" / "events.py").read_text(encoding="utf-8")
    return set(re.findall(r'"(minusgateway_[a-z0-9_]+)"', events_text))


def _base_metric_name(name: str) -> str:
    for suffix in _DASHBOARD_HISTOGRAM_SUFFIXES:
        if name.endswith(suffix):
            return name[: -len(suffix)]
    return name


def test_all_yaml_artifacts_parse_cleanly() -> None:
    for rel_path in YAML_FILES:
        content = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        parsed = yaml.safe_load(content)
        assert isinstance(parsed, dict), f"{rel_path} must parse to a YAML mapping"
        assert parsed, f"{rel_path} must not be empty"


def test_docker_compose_services_and_security() -> None:
    compose = yaml.safe_load((REPO_ROOT / "deploy/docker-compose.yml").read_text(encoding="utf-8"))
    services = compose["services"]
    assert set(services.keys()) >= {"minusgateway", "otel-collector", "prometheus", "grafana"}

    gw = services["minusgateway"]
    assert "127.0.0.1:8000:8000" in gw["ports"]
    assert "healthcheck" in gw
    volumes = gw["volumes"]
    assert any(v.startswith("./data:") for v in volumes)
    assert any("gateway.yaml" in v and v.endswith(":ro") for v in volumes)
    env_files = gw.get("env_file", [])
    assert any(isinstance(entry, dict) and entry.get("path") == "../.env" and entry.get("required") is False for entry in env_files)

    grafana_password = str(services["grafana"]["environment"]["GF_SECURITY_ADMIN_PASSWORD"])
    assert grafana_password.startswith("${GF_SECURITY_ADMIN_PASSWORD")


def test_otel_collector_config() -> None:
    otel = yaml.safe_load((REPO_ROOT / "deploy/otel-collector.yaml").read_text(encoding="utf-8"))
    http_endpoint = otel["receivers"]["otlp"]["protocols"]["http"]["endpoint"]
    assert ":4318" in http_endpoint
    assert "batch" in otel["processors"]
    assert "debug" in otel["exporters"]
    assert otel["exporters"]["debug"]["verbosity"] == "basic"
    trace_pipeline = otel["service"]["pipelines"]["traces"]
    assert "otlp" in trace_pipeline["receivers"]
    assert "batch" in trace_pipeline["processors"]
    assert "debug" in trace_pipeline["exporters"]


def test_prometheus_scrape_config() -> None:
    prom = yaml.safe_load((REPO_ROOT / "deploy/prometheus.yml").read_text(encoding="utf-8"))
    assert prom["global"]["scrape_interval"] == "15s"
    jobs = {job["job_name"]: job for job in prom["scrape_configs"]}
    gw_job = jobs["minusgateway"]
    assert gw_job["metrics_path"] == "/metrics"
    assert gw_job["scrape_interval"] == "15s"
    targets = [t for sc in gw_job["static_configs"] for t in sc["targets"]]
    assert "minusgateway:8000" in targets


def test_grafana_dashboard_uses_real_event_metrics() -> None:
    dashboard_path = REPO_ROOT / "deploy/grafana/minusgateway-dashboard.json"
    dashboard = json.loads(dashboard_path.read_text(encoding="utf-8"))
    panels = dashboard.get("panels")
    assert isinstance(panels, list) and len(panels) >= 7

    real_metrics = _events_metric_names()
    assert real_metrics, "Expected Prometheus metric names in minusgateway/events.py"

    referenced_base_metrics: set[str] = set()
    panel_titles = " ".join(str(panel.get("title", "")).lower() for panel in panels)
    for expected_word in ("request rate", "error rate", "latency", "ttft", "active streams", "token rate", "failover"):
        assert expected_word in panel_titles, f"Missing dashboard panel for {expected_word}"

    for panel in panels:
        targets = panel.get("targets", [])
        assert targets, f"Panel {panel.get('title')!r} must define targets"
        for target in targets:
            expr = str(target.get("expr", ""))
            matches = _METRIC_NAME_RE.findall(expr)
            assert matches, f"Target expr in panel {panel.get('title')!r} references no minusgateway metric"
            for metric_name in matches:
                base_name = _base_metric_name(metric_name)
                assert base_name in real_metrics, f"Unknown metric {metric_name!r} (base {base_name!r})"
                referenced_base_metrics.add(base_name)

    required_base = {
        "minusgateway_requests_total",
        "minusgateway_request_duration_seconds",
        "minusgateway_ttft_seconds",
        "minusgateway_active_streams",
        "minusgateway_tokens_total",
        "minusgateway_failovers_total",
    }
    assert required_base <= referenced_base_metrics


def test_dockerfile_hardening_and_no_env_copy() -> None:
    text = (REPO_ROOT / "deploy/Dockerfile").read_text(encoding="utf-8")
    assert text.count("FROM python:3.13-slim") >= 2
    assert "groupadd --gid 10001 minusgateway" in text
    assert "useradd --uid 10001 --gid 10001" in text
    assert re.search(r"^USER\s+minusgateway\s*$", text, flags=re.MULTILINE)
    assert re.search(r"^EXPOSE\s+8000\s*$", text, flags=re.MULTILINE)
    assert "HEALTHCHECK" in text and "http://127.0.0.1:8000/readyz" in text
    assert 'CMD ["minusgateway", "serve", "--host", "0.0.0.0", "--port", "8000"]' in text

    for line in text.splitlines():
        stripped = line.strip()
        if stripped.upper().startswith(("COPY ", "ADD ")):
            assert ".env" not in stripped, f"Dockerfile must not copy .env: {stripped}"
            assert not re.match(r"^(COPY|ADD)\s+\.\s+\.", stripped, flags=re.IGNORECASE), (
                f"Dockerfile must not copy full build context: {stripped}"
            )


def test_systemd_unit_hardening() -> None:
    text = (REPO_ROOT / "deploy/systemd/minusgateway.service").read_text(encoding="utf-8")
    for directive in (
        "User=minusgateway",
        "NoNewPrivileges=true",
        "ProtectSystem=strict",
        "PrivateTmp=true",
        "ReadWritePaths=/var/lib/minusgateway/data",
        "EnvironmentFile=/etc/minusgateway/gateway.env",
        "Restart=on-failure",
    ):
        assert directive in text, f"Missing systemd directive: {directive}"


def test_pyproject_preserves_constraints_and_adds_lint_config() -> None:
    data = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    deps = data["project"]["dependencies"]
    assert "starlette>=1.0.1" in deps

    opt_deps = data["project"]["optional-dependencies"]
    assert "pytest>=8.0" in opt_deps["dev"]
    assert opt_deps["lint"] == ["ruff>=0.8.0", "mypy>=1.13.0", "pip-audit>=2.7.0"]

    assert data["tool"]["setuptools"]["package-data"]["minusgateway"]
    assert data["tool"]["pytest"]["ini_options"]["testpaths"] == ["tests"]

    ruff = data["tool"]["ruff"]
    assert ruff["line-length"] == 120
    assert ruff["target-version"] == "py311"
    assert ruff["lint"]["select"] == ["E", "F", "I"]
    assert ruff["lint"]["ignore"] == ["E501"]

    mypy = data["tool"]["mypy"]
    assert mypy["python_version"] == "3.11"
    assert mypy["ignore_missing_imports"] is True
    assert mypy["warn_unused_ignores"] is True
    assert mypy["check_untyped_defs"] is True


def test_ci_workflow_preserves_matrix_and_adds_lint_and_audit() -> None:
    ci = yaml.safe_load((REPO_ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    jobs = ci["jobs"]
    assert jobs["test"]["strategy"]["matrix"]["python-version"] == ["3.11", "3.12", "3.13"]
    assert any("starlette>=1.0.1" in str(step.get("name", "")) for step in jobs["test"]["steps"])
    assert "webui-smoke" in jobs

    lint_job = jobs["lint-and-audit"]
    commands = "\n".join(str(step.get("run", "")) for step in lint_job["steps"])
    assert ".[lint]" in commands
    assert "ruff check minusgateway tests" in commands
    assert "mypy minusgateway" in commands
    assert "pip-audit" in commands
    assert "cyclonedx-bom" in commands
    assert "sbom.json" in commands


def test_owned_files_have_no_emojis_or_typographic_dashes() -> None:
    for rel_path in OWNED_FILES:
        text = (REPO_ROOT / rel_path).read_text(encoding="utf-8")
        assert "\u2014" not in text, f"Found em-dash in {rel_path}"
        assert "\u2013" not in text, f"Found en-dash in {rel_path}"
        assert _EMOJI_RE.search(text) is None, f"Found emoji character in {rel_path}"
