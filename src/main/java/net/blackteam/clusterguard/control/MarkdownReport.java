package net.blackteam.clusterguard.control;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import net.blackteam.clusterguard.entity.HealthCategory;
import net.blackteam.clusterguard.entity.LogCollection;
import net.blackteam.clusterguard.entity.MinioHealth;
import net.blackteam.clusterguard.entity.ReportConfig;
import airhacks.zsmith.json.JSONObject;

public final class MarkdownReport {
    private MarkdownReport() {}

    public static String render(String snapshot, LogCollection logs, MinioHealth minio, String assessment,
                                ReportConfig config, Instant generatedAt) {
        var data = new JSONObject(snapshot);
        var observation = safeText(minio.detail(), config.sensitiveValues(), logs, config.reportMaxBytes(),
                "MinIO observation");
        var commentary = safeText(assessment, config.sensitiveValues(), logs, config.reportMaxBytes(),
                "Model commentary");
        boolean incomplete = data.getString("detailCoverage").equals("partial") || logs.partial()
                || minio.state() == MinioHealth.State.UNKNOWN;
        var report = new StringBuilder("# ClusterGuard Daily Report\n\n")
                .append("- Generated (UTC): ").append(generatedAt).append('\n')
                .append("- Health window: last ").append(config.reportWindowHours()).append(" hours\n")
                .append("- Overall evidence: ").append(incomplete ? "incomplete; no health guarantee" : "complete within collected scope")
                .append("\n- Snapshot detail coverage: ").append(data.getString("detailCoverage")).append("\n\n")
                .append("## Component summaries\n\n")
                .append("| Component | Collected | Detailed | Omitted | Problems | Unknown |\n")
                .append("| --- | ---: | ---: | ---: | ---: | ---: |\n");
        for (var resource : HealthCategory.values()) {
            var summary = data.getJSONObject(resource.key()).getJSONObject("summary");
            var signals = summary.getJSONObject("signals");
            report.append("| ").append(resource.key()).append(" | ")
                    .append(summary.getInt("collected")).append(" | ").append(summary.getInt("retained"))
                    .append(" | ").append(summary.getInt("omitted")).append(" | ")
                    .append(signals.getInt("problem")).append(" | ").append(signals.getInt("unknown"))
                    .append(" |\n");
        }
        report.append("\n## MinIO readiness\n\n")
                .append("- Status: **").append(minio.state().name()).append("**\n")
                .append("- Observation: ").append(escapeMarkdown(observation.text())).append("\n\n")
                .append("## Suspicious logs (last 24 hours)\n\n")
                .append(logs.markdownSummary()).append('\n');
        if (config.localLogRouteConfirmed()) {
            report.append("Only redacted suspicious excerpts within the configured byte and record limits were eligible for model analysis.\n\n");
        } else {
            report.append("Suspicious excerpts were not sent to LiteLLM because local model routing is not confirmed.\n\n");
        }
        report.append("## Model commentary\n\n");
        if (commentary.maskedOpaqueSpans() > 0) {
            report.append("Ambiguous identifier/token spans masked: ")
                    .append(commentary.maskedOpaqueSpans()).append(".\n\n");
        }
        report.append(escapeMarkdown(commentary.text()))
                .append("\n\n---\n\n")
                .append("Read-only assessment. Incomplete collection, omitted details, unknown signals, or model commentary must be independently verified.");
        String result = report.toString();
        if (result.getBytes(StandardCharsets.UTF_8).length > config.reportMaxBytes())
            throw new IllegalStateException("Markdown report exceeds REPORT_MAX_BYTES; no email sent");
        return result;
    }

    record SafeText(String text, int maskedOpaqueSpans) {}

    static SafeText safeText(String text, List<String> secrets, LogCollection logs, int maxCharacters,
                             String source) {
        if (text.length() > maxCharacters)
            throw new IllegalStateException(source + " exceeds the safe report text limit; no report sent");
        String withoutExcerpts = logs.excerpts().isEmpty() ? text : text.replace(logs.modelEvidence(), "[log evidence omitted]");
        for (var log : logs.excerpts()) {
            if (!log.excerpt().isEmpty()) withoutExcerpts = withoutExcerpts.replace(log.excerpt(), "[log excerpt omitted]");
        }
        var result = LogRedactor.redactCommentary(withoutExcerpts, secrets, maxCharacters);
        if (result.rejection() != null) {
            String category = switch (result.rejection()) {
                case PRIVATE_KEY -> "private-key material";
                case URL_USERINFO -> "URL userinfo";
                case OPAQUE -> "opaque content";
                case EMPTY -> "empty content";
            };
            throw new IllegalStateException(source + " rejected by local safety filter (" + category + "); no report sent");
        }
        var safe = result.value();
        if (safe.truncated())
            throw new IllegalStateException(source + " exceeds the safe report text limit; no report sent");
        return new SafeText(safe.text(), result.maskedOpaqueSpans());
    }

    private static String escapeMarkdown(String text) {
        StringBuilder escaped = new StringBuilder();
        for (int i = 0; i < text.length(); i++) {
            char character = text.charAt(i);
            switch (character) {
                case '&' -> escaped.append("&amp;");
                case '<' -> escaped.append("&lt;");
                case '>' -> escaped.append("&gt;");
                case '\\', '`', '*', '_', '{', '}', '[', ']', '(', ')', '#', '+', '-', '.', '!', '|'
                    -> escaped.append('\\').append(character);
                default -> escaped.append(character);
            }
        }
        return escaped.toString();
    }
}
