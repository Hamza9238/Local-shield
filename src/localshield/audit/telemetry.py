"""Optional OpenTelemetry / self-hosted Langfuse trace emitter (air-gapped safe)."""

from __future__ import annotations

import logging
from typing import Any

from localshield.config.schemas import TelemetryConfig

log = logging.getLogger("localshield.telemetry")


class TelemetryEmitter:
    """Emits trace metadata to an OTLP endpoint (e.g. self-hosted Langfuse).

    Gracefully becomes a no-op when disabled or when ``opentelemetry-sdk`` is not installed.
    Raw unmasked PII is NEVER attached to spans.
    """

    def __init__(self, cfg: TelemetryConfig) -> None:
        self.cfg = cfg
        self._tracer: Any = None
        if cfg.enabled and cfg.otlp_endpoint:
            self._init_otel(cfg)

    def _init_otel(self, cfg: TelemetryConfig) -> None:
        try:
            from opentelemetry import trace  # type: ignore[import-not-found]
            from opentelemetry.exporter.otlp.proto.http.trace_exporter import (  # type: ignore[import-not-found]
                OTLPSpanExporter,
            )
            from opentelemetry.sdk.resources import Resource  # type: ignore[import-not-found]
            from opentelemetry.sdk.trace import TracerProvider  # type: ignore[import-not-found]
            from opentelemetry.sdk.trace.export import BatchSpanProcessor  # type: ignore[import-not-found]

            provider = TracerProvider(resource=Resource.create({"service.name": cfg.service_name}))
            provider.add_span_processor(BatchSpanProcessor(OTLPSpanExporter(endpoint=cfg.otlp_endpoint)))
            trace.set_tracer_provider(provider)
            self._tracer = trace.get_tracer("localshield")
            log.info("OTLP telemetry enabled -> %s", cfg.otlp_endpoint)
        except ImportError:
            log.warning("telemetry.enabled=true but localshield[otel] is not installed; telemetry disabled")
        except Exception as e:  # noqa: BLE001
            log.warning("failed to initialize OTLP telemetry (%s); continuing without it", e)

    def emit_request(self, attributes: dict[str, Any]) -> None:
        if self._tracer is None:
            return
        with self._tracer.start_as_current_span("localshield.request") as span:
            for k, v in attributes.items():
                if v is None:
                    continue
                if isinstance(v, (str, int, float, bool)):
                    span.set_attribute(f"localshield.{k}", v)
                else:
                    span.set_attribute(f"localshield.{k}", str(v))
