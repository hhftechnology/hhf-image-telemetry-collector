#!/bin/sh
set -eu
test "$#" = 1
image=$1
client='golang@sha256:d545147393d9f53226bb60624f0f53a6173493c9d3eb456ec800e15b9152036e'
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = '10001:10001'
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" --version | grep -Fx 'otelcol version 0.167.0'
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" validate --config=/etc/otelcol/hhf-local.yaml
if docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" validate --config=/etc/otelcol/missing-hhf.yaml >/dev/null 2>&1; then
  echo 'missing config unexpectedly accepted' >&2; exit 1
fi
id=$(docker run -d --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image")
trap 'docker rm -fv "$id" >/dev/null' EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
send() {
  docker run --rm --network "container:$id" --read-only --cap-drop ALL --security-opt no-new-privileges --user 1000:1000 --entrypoint curl "$client" --noproxy '*' --silent --show-error --max-time 5 --output /dev/null --write-out '%{http_code}' -H 'Content-Type: application/json' -X POST --data-binary "$2" "http://127.0.0.1:4318/v1/$1"
}
ready=false
for try in 1 2 3 4 5; do
  if status=$(send logs '{oops' 2>/dev/null) && [ "$status" = 400 ]; then ready=true; break; fi
  sleep 1
done
test "$ready" = true
echo 'PASS: invalid OTLP JSON rejected HTTP400'
logs='{"resourceLogs":[{"resource":{"attributes":[{"key":"service.name","value":{"stringValue":"hhf-smoke-only"}}]},"scopeLogs":[{"logRecords":[{"timeUnixNano":"1000000000","severityNumber":9,"body":{"stringValue":"hhf-synthetic-body-must-not-be-logged"}}]}]}]}'
traces='{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"11111111111111111111111111111111","spanId":"2222222222222222","name":"hhf-synthetic-trace","kind":1,"startTimeUnixNano":"1000000000","endTimeUnixNano":"2000000000"}]}]}]}'
metrics='{"resourceMetrics":[{"scopeMetrics":[{"metrics":[{"name":"hhf_synthetic_gauge","gauge":{"dataPoints":[{"timeUnixNano":"1000000000","asInt":"42"}]}}]}]}]}'
test "$(send logs "$logs")" = 200
test "$(send traces "$traces")" = 200
test "$(send metrics "$metrics")" = 200
sleep 1
out=$(docker logs "$id" 2>&1)
printf '%s\n' "$out" | grep -E '"resource logs": 1, "log records": 1'
printf '%s\n' "$out" | grep -E '"resource spans": 1, "spans": 1'
printf '%s\n' "$out" | grep -E '"resource metrics": 1, "metrics": 1, "data points": 1'
if printf '%s\n' "$out" | grep -E 'hhf-synthetic-body-must-not-be-logged|hhf-synthetic-trace|hhf_synthetic_gauge'; then
  echo 'basic debug exporter leaked raw synthetic details' >&2; exit 1
fi
echo 'PASS: real OTLP HTTP logs, traces and gauge metric reached debug exporter; raw synthetic content absent'
docker stop -t 10 "$id" >/dev/null
test "$(docker inspect --format '{{.State.ExitCode}}' "$id")" = 0
