package net.blackteam.clusterguard.control;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.regex.Pattern;
import airhacks.zsmith.json.JSONObject;
import net.blackteam.clusterguard.entity.HealthCategory;
import net.blackteam.clusterguard.entity.LogCollection;
import net.blackteam.clusterguard.entity.MinioHealth;
import net.blackteam.clusterguard.entity.ReportConfig;

public final class HtmlReport {
    private static final String CELL = "padding:8px;border-bottom:1px solid #e2e8f0;text-align:left;overflow-wrap:anywhere;";
    private static final String TABLE = "border-collapse:collapse;width:100%;font-size:13px;";
    private static final Pattern URL = Pattern.compile("(?i)\\b(?:https?://|www\\.)[^\\s<>\"']+");

    private HtmlReport() {}

    public static String render(String snapshot, LogCollection logs, MinioHealth minio, String assessment,
                                ReportConfig config, Instant generatedAt) {
        var data = new JSONObject(snapshot);
        var observation = MarkdownReport.safeText(minio.detail(), config.sensitiveValues(), logs,
                config.reportMaxBytes(), "MinIO observation");
        var commentary = MarkdownReport.safeText(assessment, config.sensitiveValues(), logs,
                config.reportMaxBytes(), "Model commentary");
        boolean incomplete = data.getString("detailCoverage").equals("partial") || logs.partial();
        int unknownSignals = minio.state() == MinioHealth.State.UNKNOWN ? 1 : 0;
        for (var resource : HealthCategory.values())
            unknownSignals += data.getJSONObject(resource.key()).getJSONObject("summary")
                    .getJSONObject("signals").getInt("unknown");
        boolean needsReview = incomplete || unknownSignals > 0;
        var html = start("ClusterGuard Daily Report", generatedAt);
        html.append("<p style=\"padding:12px;background:")
                .append(needsReview ? "#fff7e6;color:#854d0e" : "#ecfdf3;color:#166534")
                .append(";border-radius:6px;\"><strong>Collection coverage: ")
                .append(incomplete ? "Partial" : "Complete within collected scope")
                .append("</strong><br>Unknown health signals: ").append(unknownSignals)
                .append("<br>Snapshot detail coverage: ").append(escape(data.getString("detailCoverage")))
                .append("<br>Health window: last ").append(config.reportWindowHours()).append(" hours</p>");
        heading(html, "Component summaries");
        html.append("<table role=\"table\" style=\"").append(TABLE)
                .append("\"><thead><tr>");
        for (String column : new String[] {"Component", "Collected", "Detailed", "Omitted", "Problems", "Unknown"})
            html.append("<th scope=\"col\" style=\"").append(CELL).append("\">").append(column).append("</th>");
        html.append("</tr></thead><tbody>");
        for (var resource : HealthCategory.values()) {
            var summary = data.getJSONObject(resource.key()).getJSONObject("summary");
            var signals = summary.getJSONObject("signals");
            html.append("<tr>");
            cell(html, resource.key());
            cell(html, summary.getInt("collected"));
            cell(html, summary.getInt("retained"));
            cell(html, summary.getInt("omitted"));
            signalCell(html, signals.getInt("problem"), "#b91c1c");
            signalCell(html, signals.getInt("unknown"), "#a16207");
            html.append("</tr>");
        }
        html.append("</tbody></table>");
        heading(html, "MinIO readiness");
        html.append("<p><strong>Status: ").append(escape(minio.state().name()))
                .append("</strong><br>Observation: ").append(displayText(observation.text())).append("</p>");
        heading(html, "Suspicious logs (last 24 hours)");
        html.append("<table role=\"table\" style=\"").append(TABLE).append("\"><tbody>");
        metric(html, "Pods in configured namespaces", logs.scopedPods());
        metric(html, "Pods inspected", logs.inspectedPods());
        metric(html, "Containers inspected", logs.inspectedContainers());
        metric(html, "Suspicious timestamped records", logs.suspiciousRecords());
        metric(html, "Redacted excerpts selected", logs.includedRecords());
        metric(html, "Suspicious records omitted", logs.omittedRecords());
        metric(html, "Excerpts truncated to line limit", logs.truncatedRecords());
        metric(html, "Unparseable records discarded", logs.unparseableRecords());
        metric(html, "Sensitive/opaque records discarded", logs.redactionDrops());
        metric(html, "Records with redactions applied", logs.redactedRecords());
        metric(html, "Pods without readable container status", logs.podsWithoutContainers());
        metric(html, "Failed container reads", logs.failedContainers());
        metric(html, "Oversized log responses discarded", logs.oversizedResponses());
        metric(html, "Pods omitted by configured limit", logs.omittedPods());
        metric(html, "Containers omitted by per-pod limit", logs.omittedContainers());
        html.append("<tr><th scope=\"row\" style=\"").append(CELL).append("\">Collection timed out</th>");
        cell(html, Boolean.toString(logs.timedOut()));
        html.append("</tr></tbody></table><p style=\"color:#475569;font-size:13px;\">")
                .append(config.localLogRouteConfirmed()
                        ? "Only redacted suspicious excerpts within the configured byte and record limits were eligible for model analysis."
                        : "Suspicious excerpts were not sent to LiteLLM because local model routing is not confirmed.")
                .append("</p>");
        heading(html, "Model commentary");
        if (commentary.maskedOpaqueSpans() > 0)
            html.append("<p>Ambiguous identifier/token spans masked: ").append(commentary.maskedOpaqueSpans()).append(".</p>");
        html.append(CommentaryHtml.render(commentary.text()))
                .append("<p style=\"border-top:1px solid #e2e8f0;padding-top:16px;color:#64748b;font-size:12px;\">")
                .append("Read-only assessment. Incomplete collection, omitted details, unknown signals, or model commentary must be independently verified.</p>");
        String result = end(html);
        if (result.getBytes(StandardCharsets.UTF_8).length > config.reportMaxBytes())
            throw new IllegalStateException("HTML report exceeds REPORT_MAX_BYTES; no email sent");
        return result;
    }

    public static String minioAlert(MinioHealth minio, Instant generatedAt, int maxBytes) throws IOException {
        var html = start("MinIO Readiness Alert", generatedAt);
        html.append("<p style=\"padding:12px;background:#fff7e6;color:#854d0e;border-radius:6px;\">")
                .append("<strong>Status: ").append(escape(minio.state().name())).append("</strong><br>HTTP status: ")
                .append(minio.httpStatus() == null ? "unavailable" : minio.httpStatus().toString())
                .append("</p><p>This alert uses the configured endpoint's HTTP status. Unknown is not treated as healthy.</p>");
        String result = end(html);
        if (result.getBytes(StandardCharsets.UTF_8).length > maxBytes)
            throw new IOException("Report exceeds configured email size limit");
        return result;
    }

    private static StringBuilder start(String title, Instant generatedAt) {
        return new StringBuilder("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">")
                .append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">")
                .append("<title>").append(escape(title)).append("</title></head>")
                .append("<body style=\"margin:0;padding:24px;background:#f1f5f9;font-family:Arial,sans-serif;color:#1e293b;\">")
                .append("<main style=\"max-width:760px;margin:0 auto;padding:24px;background:#ffffff;border-radius:8px;\">")
                .append("<p style=\"margin:0;color:#2563eb;font-size:12px;font-weight:bold;letter-spacing:1px;\">CLUSTERGUARD</p>")
                .append("<h1 style=\"margin:8px 0;font-size:24px;\">").append(escape(title)).append("</h1>")
                .append("<p style=\"color:#64748b;font-size:13px;\">Generated (UTC): ").append(escape(generatedAt.toString())).append("</p>");
    }

    private static void heading(StringBuilder html, String title) {
        html.append("<h2 style=\"margin:28px 0 12px;font-size:18px;color:#0f172a;\">").append(escape(title)).append("</h2>");
    }

    private static void metric(StringBuilder html, String label, int value) {
        html.append("<tr><th scope=\"row\" style=\"").append(CELL).append("\">").append(escape(label)).append("</th>");
        cell(html, value);
        html.append("</tr>");
    }

    private static void cell(StringBuilder html, int value) {
        cell(html, Integer.toString(value));
    }

    private static void cell(StringBuilder html, String value) {
        html.append("<td style=\"").append(CELL).append("\">").append(escape(value)).append("</td>");
    }

    private static void signalCell(StringBuilder html, int value, String color) {
        html.append("<td style=\"").append(CELL);
        if (value > 0) html.append("font-weight:bold;color:").append(color).append(";");
        html.append("\">").append(value).append("</td>");
    }

    private static String escape(String text) {
        return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
                .replace("\"", "&quot;").replace("'", "&#39;");
    }

    private static String displayText(String text) {
        return escape(URL.matcher(text).replaceAll("[URL omitted]"));
    }

    private static String end(StringBuilder html) {
        return html.append("</main></body></html>").toString();
    }
}
