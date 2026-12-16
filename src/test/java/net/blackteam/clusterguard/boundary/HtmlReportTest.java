package net.blackteam.clusterguard.boundary;

import java.time.Instant;
import java.util.List;
import airhacks.zsmith.json.JSONObject;
import net.blackteam.clusterguard.control.HtmlReport;
import net.blackteam.clusterguard.entity.HealthCategory;
import net.blackteam.clusterguard.entity.LogCollection;
import net.blackteam.clusterguard.entity.MinioHealth;

public final class HtmlReportTest {
    private static final Instant TIME = Instant.parse("2026-01-02T06:00:00Z");

    static void run() throws Exception {
        String html = render("Probe unavailable <img src=x onerror=alert(1)>",
                "Review storage capacity. <script>alert(1)</script> password=fake-password "
                        + "a".repeat(27) + " https://example.test/status");
        check(html.contains("<!doctype html>") && html.endsWith("</main></body></html>"), "incomplete HTML");
        check(html.contains("Incomplete; no health guarantee") && html.contains("Status: UNKNOWN")
                && html.contains("Model commentary") && html.contains("Pods inspected"), "missing sections or warning");
        check(html.contains("&lt;script&gt;") && html.contains("&lt;img src=x onerror=alert(1)&gt;")
                && !html.contains("<script>") && !html.contains("<img") && !html.contains("href=")
                && !html.contains("https://example.test") && html.contains("[URL omitted]"),
                "untrusted HTML or URL interpreted");
        check(html.contains("a".repeat(27)) && html.contains("overflow-wrap:anywhere"), "long text was clipped");
        check(!html.contains("fake-password"), "sensitive commentary leaked");
        var env = ReportTest.environment(9000, false);
        env.put("REPORT_MAX_BYTES", "1024");
        try {
            HtmlReport.render(snapshot("partial"), logs(), MinioHealth.unknown("unavailable"), "Review required",
                    EnvironmentConfig.fromEnvironment(env), TIME);
            throw new AssertionError("oversized HTML accepted");
        } catch (IllegalStateException expected) {
            check(expected.getMessage().contains("HTML report exceeds"), "wrong HTML size error");
        }
        String escapedCoverage = HtmlReport.render(snapshot("<script>"), logs(), MinioHealth.unknown("unavailable"),
                "Review required", ReportTest.config(9000, false), TIME);
        check(escapedCoverage.contains("&lt;script&gt;") && !escapedCoverage.contains("<script>"),
                "snapshot data was interpreted as HTML");
        String alert = HtmlReport.minioAlert(MinioHealth.unknown("ignored"), TIME, 100000);
        check(alert.contains("MinIO Readiness Alert") && alert.contains("UNKNOWN")
                && alert.contains("Unknown is not treated as healthy") && alert.endsWith("</main></body></html>"),
                "MinIO HTML alert incomplete");
    }

    private static void check(boolean value, String message) {
        if (!value) throw new AssertionError(message);
    }

    private static String snapshot(String coverage) {
        var snapshot = new JSONObject().put("detailCoverage", coverage);
        for (var category : HealthCategory.values()) {
            int problems = category == HealthCategory.VOLUMES ? 1 : 0;
            var summary = new JSONObject().put("collected", category == HealthCategory.NODES ? 3 : 2)
                    .put("retained", 2).put("omitted", category == HealthCategory.NODES ? 1 : 0)
                    .put("signals", new JSONObject().put("problem", problems).put("unknown", 0));
            snapshot.put(category.key(), new JSONObject().put("summary", summary));
        }
        return snapshot.toString();
    }

    private static LogCollection logs() {
        return new LogCollection(8, 7, 9, 3, 2, 1, 0, 1, 0, 0, 1, 2, 0, 0, 0, false, List.of());
    }

    static String sample() {
        return render("Readiness probe unavailable",
                "One storage volume needs attention. Verify its capacity and investigate the readiness probe. "
                        + "Collection was incomplete, so confirm findings before taking action.");
    }

    private static String render(String observation, String commentary) {
        return HtmlReport.render(snapshot("partial"), logs(), MinioHealth.unknown(observation),
                commentary, ReportTest.config(9000, false), TIME);
    }

    public static void main(String[] args) {
        System.out.println(sample());
    }
}
