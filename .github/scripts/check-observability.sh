#!/usr/bin/env bash
#
# Starts the collector this repo ships a config for, feeds it the telemetry the
# Gateway and the Agent emit (spans in each status, and the pushed gauges), and
# requires every series the alert rules select - and the span-metric series the
# Control Plane's SLO dashboard selects - to be one the collector produced, with
# every label the selector matches on. A rule that selects a series nothing
# produces is valid PromQL and never fires; promtool alone cannot see that.
#
# Usage: check-observability.sh [path/to/grafana-slo-dashboard.json]
set -euo pipefail

OBS="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../deploy/observability" && pwd)"
DASHBOARD="${1:-}"
COLLECTOR_IMAGE="ghcr.io/sessionlayer/mirror:otel-opentelemetry-collector-contrib-0.166.0-3e18fe04181d@sha256:3e18fe04181de50bdd72e23ad4a4d6214b54351e63d496f1c58127cc4541ad7f"
TELEMETRYGEN_IMAGE="ghcr.io/sessionlayer/mirror:open-telemetry-telemetrygen-v0.166.0-991d61b8cd49@sha256:991d61b8cd49382d912cbd9c58ba9759c6df8e7991ff8b5859ee5cc3cec433dc"
PROMETHEUS_IMAGE="ghcr.io/sessionlayer/mirror:prom-prometheus-v3.16.0-e04987641b57@sha256:e04987641b57704f408e31f6373ba4138ecf27cb4a165d24aabb6c38fddd0f06"
NET="sl-obs-check-$$"
COLLECTOR="sl-obs-collector-$$"
WORK="$(mktemp -d)"

cleanup() {
  docker logs "$COLLECTOR" > "$WORK/collector.log" 2>&1 || true
  [[ -n "${OBS_EVIDENCE_DIR:-}" ]] && { mkdir -p "$OBS_EVIDENCE_DIR"; cp "$WORK"/* "$OBS_EVIDENCE_DIR"/ 2>/dev/null || true; }
  docker rm -f "$COLLECTOR" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

log() { printf '[observability] %s\n' "$*"; }
die() { printf '[observability] FAIL: %s\n' "$*" >&2; exit 1; }

log "promtool check rules"
docker run --rm --entrypoint promtool -v "$OBS:/obs:ro" "$PROMETHEUS_IMAGE" \
  check rules /obs/prometheus-gateway-red-rules.yaml

log "the collector accepts the shipped config"
docker run --rm -v "$OBS/otel-collector-spanmetrics.yaml:/etc/otelcol/config.yaml:ro" \
  "$COLLECTOR_IMAGE" validate --config=/etc/otelcol/config.yaml

docker network create "$NET" >/dev/null
docker run -d --name "$COLLECTOR" --network "$NET" -p 127.0.0.1::9464 \
  -v "$OBS/otel-collector-spanmetrics.yaml:/etc/otelcol/config.yaml:ro" \
  "$COLLECTOR_IMAGE" --config=/etc/otelcol/config.yaml >/dev/null
PORT="$(docker port "$COLLECTOR" 9464/tcp | head -1 | sed 's/.*://')"
deadline=$((SECONDS + 60))
until curl -sf -o /dev/null "http://127.0.0.1:$PORT/metrics"; do
  [[ -n "$(docker ps -q --filter "name=$COLLECTOR")" ]] || { docker logs "$COLLECTOR" >&2; die "the collector exited"; }
  [[ $SECONDS -lt $deadline ]] || { docker logs "$COLLECTOR" >&2; die "the collector never served /metrics"; }
  sleep 1
done
log "collector up (metrics on :$PORT)"

gen() { docker run --rm --network "$NET" "$TELEMETRYGEN_IMAGE" "$@" --otlp-insecure --otlp-endpoint "$COLLECTOR:4317" >/dev/null 2>&1; }
for service in sessionlayer-gateway sessionlayer-agent; do
  for status in Unset Ok Error; do
    gen traces --service "$service" --traces 3 --child-spans 1 --status-code "$status"
  done
done
for gauge in sessionlayer.gateway.lock_feed_healthy sessionlayer.gateway.live_sessions; do
  gen metrics --service sessionlayer-gateway --otlp-metric-name "$gauge" --metric-type Gauge --metrics 3
done

# The span metrics appear on the connector's next flush (metrics_flush_interval).
deadline=$((SECONDS + 90))
until curl -sf "http://127.0.0.1:$PORT/metrics" > "$WORK/metrics.txt" \
  && grep -q '^calls_total{' "$WORK/metrics.txt" \
  && grep -q '^sessionlayer_gateway_lock_feed_healthy{' "$WORK/metrics.txt"; do
  [[ $SECONDS -lt $deadline ]] || {
    grep -v '^#' "$WORK/metrics.txt" | sed 's/{.*//' | sort -u >&2
    die "the collector never produced calls_total and the pushed gauges (names above)"
  }
  sleep 3
done
log "collector produced $(grep -vc '^#' "$WORK/metrics.txt") samples"

# The rules as JSON: yq where it is installed (GitHub's runners), else PyYAML.
yq -o=json '.' "$OBS/prometheus-gateway-red-rules.yaml" > "$WORK/rules.json" 2>/dev/null \
  || python3 -c 'import json, sys, yaml; json.dump(yaml.safe_load(open(sys.argv[1])), open(sys.argv[2], "w"))' \
       "$OBS/prometheus-gateway-red-rules.yaml" "$WORK/rules.json" \
  || die "neither yq nor PyYAML is available to read the rules"

python3 - "$WORK/metrics.txt" "$WORK/rules.json" "$DASHBOARD" <<'PY'
import json, re, sys

metrics_path, rules_path, dashboard_path = sys.argv[1:4]

produced = {}
for line in open(metrics_path):
    if not line.strip() or line.startswith("#"):
        continue
    m = re.match(r"([a-zA-Z_:][a-zA-Z0-9_:]*)(\{(.*?)\})?\s", line)
    if not m:
        continue
    keys = set(re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="', m.group(3) or ""))
    produced.setdefault(m.group(1), set()).update(keys)

# Every selector in these files carries a matcher, so `name{...}` finds them all; a
# bare name would be missed, so one is refused below rather than skipped.
SELECTOR = re.compile(r"([a-zA-Z_:][a-zA-Z0-9_:]*)\{([^}]*)\}")

def check(source, expr, only=None):
    failures = []
    found = SELECTOR.findall(expr)
    if not found:
        failures.append(f"{source}: no `name{{...}}` selector in {expr!r}")
    for name, matchers in found:
        if only and not only(name):
            continue
        if name not in produced:
            failures.append(f"{source}: selects {name}, which the collector never produces")
            continue
        for label in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)\s*(?:=~|!~|!=|=)', matchers):
            if label not in produced[name]:
                failures.append(f"{source}: matches {name} on label {label}, which it never carries "
                                f"(it carries {sorted(produced[name])})")
    return failures

failures, checked = [], 0
for group in json.load(open(rules_path))["groups"]:
    for rule in group["rules"]:
        name = rule.get("alert") or rule.get("record")
        failures += check(f"rule {name}", rule["expr"])
        checked += 1

if dashboard_path:
    span_metric = lambda n: re.match(r"(traces_span_metrics_)?(calls|duration)_", n) is not None
    exprs = []
    def walk(node):
        if isinstance(node, dict):
            for key, value in node.items():
                if key == "expr" and isinstance(value, str):
                    exprs.append(value)
                else:
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(json.load(open(dashboard_path)))
    for expr in exprs:
        if any(span_metric(n) for n, _ in SELECTOR.findall(expr)):
            failures += check("dashboard panel", expr, only=span_metric)
            checked += 1

for failure in failures:
    print("FAIL:", failure)
print(f"checked {checked} rule and panel expressions against {len(produced)} produced series names")
sys.exit(1 if failures else 0)
PY
log "every selected series is one the collector produces"
