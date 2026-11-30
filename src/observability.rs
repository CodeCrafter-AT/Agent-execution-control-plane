use metrics::{Key, KeyName, Label, Metadata, Recorder, SharedString, Unit};
use metrics_exporter_prometheus::{PrometheusBuilder, PrometheusHandle, PrometheusRecorder};

static METRIC_METADATA: Metadata<'static> =
    Metadata::new(module_path!(), metrics::Level::INFO, Some(module_path!()));

/// Prometheus-compatible metrics collector owned per `ControlPlaneService` instance.
pub struct ControlPlaneMetrics {
    recorder: PrometheusRecorder,
    handle: PrometheusHandle,
}

impl ControlPlaneMetrics {
    pub fn new() -> Self {
        let recorder = PrometheusBuilder::new().build_recorder();
        let handle = recorder.handle();

        recorder.describe_gauge(
            KeyName::from("aecp_active_executions"),
            Some(Unit::Count),
            SharedString::from("Currently active sandbox executions"),
        );
        recorder.describe_counter(
            KeyName::from("aecp_executions_total"),
            Some(Unit::Count),
            SharedString::from("Total execution requests by terminal outcome"),
        );
        recorder.describe_counter(
            KeyName::from("aecp_policy_decisions_total"),
            Some(Unit::Count),
            SharedString::from("Total policy decisions by verdict"),
        );
        recorder.describe_counter(
            KeyName::from("aecp_cleanup_failures_total"),
            Some(Unit::Count),
            SharedString::from("Total sandbox cleanup failures"),
        );
        recorder.describe_counter(
            KeyName::from("aecp_audit_write_errors_total"),
            Some(Unit::Count),
            SharedString::from("Total audit persistence write errors"),
        );
        recorder.describe_histogram(
            KeyName::from("aecp_execution_duration_seconds"),
            Some(Unit::Seconds),
            SharedString::from("Execution duration in seconds"),
        );

        // Pre-register zeroed base series so /metrics always exposes core counters/gauges.
        let active_key = Key::from_name("aecp_active_executions");
        recorder
            .register_gauge(&active_key, &METRIC_METADATA)
            .set(0.0);

        for outcome in [
            "completed",
            "rejected",
            "failed",
            "timed_out",
            "cancelled",
            "cleanup_failed",
        ] {
            let key = Key::from_parts(
                "aecp_executions_total",
                vec![Label::new("outcome", outcome)],
            );
            recorder
                .register_counter(&key, &METRIC_METADATA)
                .increment(0);
        }

        recorder
            .register_counter(
                &Key::from_name("aecp_cleanup_failures_total"),
                &METRIC_METADATA,
            )
            .increment(0);
        recorder
            .register_counter(
                &Key::from_name("aecp_audit_write_errors_total"),
                &METRIC_METADATA,
            )
            .increment(0);

        Self { recorder, handle }
    }

    pub fn inc_active(&self) {
        self.recorder
            .register_gauge(&Key::from_name("aecp_active_executions"), &METRIC_METADATA)
            .increment(1.0);
    }

    pub fn dec_active(&self) {
        self.recorder
            .register_gauge(&Key::from_name("aecp_active_executions"), &METRIC_METADATA)
            .decrement(1.0);
    }

    pub fn record_policy_decision(&self, verdict: &'static str) {
        let key = Key::from_parts(
            "aecp_policy_decisions_total",
            vec![Label::new("verdict", verdict)],
        );
        self.recorder
            .register_counter(&key, &METRIC_METADATA)
            .increment(1);
    }

    pub fn record_outcome(&self, outcome: &'static str, duration_secs: Option<f64>) {
        let key = Key::from_parts(
            "aecp_executions_total",
            vec![Label::new("outcome", outcome)],
        );
        self.recorder
            .register_counter(&key, &METRIC_METADATA)
            .increment(1);

        if let Some(secs) = duration_secs {
            let hist_key = Key::from_parts(
                "aecp_execution_duration_seconds",
                vec![Label::new("outcome", outcome)],
            );
            self.recorder
                .register_histogram(&hist_key, &METRIC_METADATA)
                .record(secs);
        }
    }

    pub fn record_cleanup_failure(&self) {
        self.recorder
            .register_counter(
                &Key::from_name("aecp_cleanup_failures_total"),
                &METRIC_METADATA,
            )
            .increment(1);
    }

    pub fn record_audit_write_error(&self) {
        self.recorder
            .register_counter(
                &Key::from_name("aecp_audit_write_errors_total"),
                &METRIC_METADATA,
            )
            .increment(1);
    }

    pub fn render_prometheus(&self) -> String {
        self.handle.run_upkeep();
        self.handle.render()
    }
}

impl Default for ControlPlaneMetrics {
    fn default() -> Self {
        Self::new()
    }
}
