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
                .append("- Observation: ").append(escapeMarkdown(minio.detail(), config.sensitiveValues(), logs, config.reportMaxBytes())).append("\n\n")
                .append("## Suspicious logs (last 24 hours)\n\n")
                .append(logs.markdownSummary()).append('\n');
        if (config.localLogRouteConfirmed()) {
            report.append("Only redacted suspicious excerpts within the configured byte and record limits were eligible for model analysis.\n\n");
        } else {
            report.append("Suspicious excerpts were not sent to LiteLLM because local model routing is not confirmed.\n\n");
        }
        report.append("## Model commentary\n\n")
                .append(escapeMarkdown(assessment, config.sensitiveValues(), logs, config.reportMaxBytes()))
                .append("\n\n---\n\n")
                .append("Read-only assessment. Incomplete collection, omitted details, unknown signals, or model commentary must be independently verified.");
        String result = report.toString();
        if (result.getBytes(StandardCharsets.UTF_8).length > config.reportMaxBytes())
            throw new IllegalStateException("Markdown report exceeds REPORT_MAX_BYTES; no email sent");
        return result;
    }

    private static String escapeMarkdown(String text, List<String> secrets, LogCollection logs, int maxCharacters) {
        String withoutExcerpts = text.replace(logs.modelEvidence(), "[log evidence omitted]");
        for (var log : logs.excerpts()) {
            if (!log.excerpt().isEmpty()) withoutExcerpts = withoutExcerpts.replace(log.excerpt(), "[log excerpt omitted]");
        }
        var safe = LogRedactor.redact(withoutExcerpts, secrets, maxCharacters);
        if (safe.isEmpty()) throw new IllegalStateException("Model commentary rejected by safety filter; no report sent");
        if (safe.get().truncated())
            throw new IllegalStateException("Model commentary exceeds the safe report text limit; no report sent");
        StringBuilder escaped = new StringBuilder();
        for (int i = 0; i < safe.get().text().length(); i++) {
            char character = safe.get().text().charAt(i);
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
