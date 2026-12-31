FROM otel/opentelemetry-collector@sha256:5aa3a4501ec3748a48ec7bc1558ce8803d8250f3f859cd8fbc789f3f771dac83
COPY --chmod=0444 hhf-local.yaml /etc/otelcol/hhf-local.yaml
COPY LICENSES/ /usr/share/licenses/hhf-upstream/
USER 10001:10001
ENTRYPOINT ["/otelcol"]
CMD ["--config=/etc/otelcol/hhf-local.yaml"]
LABEL org.opencontainers.image.vendor="HHF Technology" org.opencontainers.image.title="HHF Telemetry Collector"
