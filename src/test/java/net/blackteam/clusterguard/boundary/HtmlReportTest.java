package net.blackteam.clusterguard.boundary;

import java.time.Instant;
import java.util.List;
import airhacks.zsmith.json.JSONObject;
import net.blackteam.clusterguard.control.HtmlReport;
import net.blackteam.clusterguard.control.MarkdownReport;
import net.blackteam.clusterguard.control.LogRedactor;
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
        check(html.contains("Collection coverage: Partial") && html.contains("Unknown health signals: 1")
                && html.contains("Status: UNKNOWN")
                && html.contains("Model commentary") && html.contains("Pods inspected"), "missing sections or warning");
        check(html.contains("&lt;script&gt;") && html.contains("&lt;img src=x onerror=alert(1)&gt;")
                && !html.contains("<script>") && !html.contains("<img") && !html.contains("href=")
                && !html.contains("https://example.test") && html.contains("[URL omitted]"),
                "untrusted HTML or URL interpreted");
        check(html.contains("a".repeat(27)) && html.contains("overflow-wrap:anywhere"), "long text was clipped");
        check(!html.contains("fake-password"), "sensitive commentary leaked");
        String commentary = "## Status: **Degraded**\n\n"
                + "### Observations\n- *First* issue at `sample-pod`\n- Second issue\n\n"
                + "### Next steps\n1. Inspect **storage**\n2. Check `controller`\n\n"
                + "One paragraph.\nContinued line.\n\nAnother paragraph.";
        String formatted = render("unavailable", commentary);
        check(formatted.contains("<h3 style=") && formatted.contains("Status: <strong>Degraded</strong></h3>")
                        && formatted.contains("Observations</h4>") && formatted.contains("<ul style=")
                        && formatted.contains("<li><em>First</em> issue at <code>sample-pod</code></li>")
                        && formatted.contains("<ol start=\"1\"") && formatted.contains("<strong>storage</strong>")
                        && formatted.contains("<code>controller</code>") && formatted.contains("paragraph.<br>Continued"),
                "commentary Markdown structure was not rendered");
        String attack = render("unavailable",
                "## <img src=x onerror=alert(1)>\n- **<script>alert(1)</script>**\n"
                        + "1. `</code><svg onload=alert(1)>` [link](https://example.test/evil)\n"
                        + "<a href=\"javascript:alert(1)\">click</a>");
        check(!attack.contains("<img") && !attack.contains("<script>") && !attack.contains("<svg")
                        && !attack.contains("<a ") && !attack.contains("href=\"javascript:")
                        && !attack.contains("https://example.test")
                        && attack.contains("&lt;script&gt;") && attack.contains("&lt;svg"),
                "commentary introduced executable HTML");
        String safe = LogRedactor.redactCommentary("Time 2026-03-04T06:42:35Z and 2026-03-04T06:42:35.123Z\n"
                        + "peer 192.0.2.9 ipv6 2001:db8::1 phone +1 (202) 555-0143 "
                        + "password=fake-password", List.of(), 10000).value().text();
        check(safe.contains("2026-03-04T06:42:35Z") && safe.contains("2026-03-04T06:42:35.123Z")
                        && safe.contains("\n") && !safe.contains("192.0.2.9") && !safe.contains("2001:db8::1")
                        && !safe.contains("202) 555-0143") && !safe.contains("fake-password"),
                "timestamp exception or sensitive data filtering failed");
        String invalidDate = LogRedactor.redactCommentary("2026-02-30T06:42:35Z", List.of(), 1000).value().text();
        check(!invalidDate.equals("2026-02-30T06:42:35Z"), "invalid date bypassed PII filtering");
        check(!LogRedactor.redact("2026-03-04T06:42:35Z", List.of()).orElseThrow().text()
                .equals("2026-03-04T06:42:35Z"), "log filtering unexpectedly changed");
        String adjacent = LogRedactor.redactCommentary("token=abcdefghijklmnop1234567890ABCDEF "
                        + "2026-03-04T06:42:35Z 198.51.100.5 +1 202 555 0199",
                List.of(), 1000).value().text();
        check(adjacent.contains("2026-03-04T06:42:35Z") && !adjacent.contains("abcdefghijklmnop")
                        && !adjacent.contains("198.51.100.5") && !adjacent.contains("202 555 0199"),
                "nearby credentials, IP or phone leaked");
        check(!LogRedactor.redactCommentary("2026-03-04T06:42:35Z", List.of("2026-03-04T06:42:35Z"),
                1000).value().text().contains("2026-03-04"), "configured secret bypassed timestamp filtering");
        check(!LogRedactor.redactCommentary("Version 192.0.2.9", List.of(), 1000).value().text()
                .contains("192.0.2.9"), "ambiguous version bypassed IP filtering");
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
        var unknownSnapshot = new JSONObject(snapshot("complete"));
        unknownSnapshot.getJSONObject("applications").getJSONObject("summary")
                .getJSONObject("signals").put("unknown", 1);
        var unknownMarkdown = MarkdownReport.render(unknownSnapshot.toString(), emptyLogs(),
                new MinioHealth(MinioHealth.State.HEALTHY, 200, "HTTP status: 200"),
                "Review required", ReportTest.config(9000, false), TIME);
        var unknownHtml = HtmlReport.render(unknownSnapshot.toString(), emptyLogs(),
                new MinioHealth(MinioHealth.State.HEALTHY, 200, "HTTP status: 200"),
                "Review required", ReportTest.config(9000, false), TIME);
        check(unknownMarkdown.contains("Collection coverage: complete within collected scope")
                        && unknownMarkdown.contains("Unknown health signals: 1")
                        && unknownHtml.contains("Collection coverage: Complete within collected scope")
                        && unknownHtml.contains("Unknown health signals: 1")
                        && unknownHtml.contains("#fff7e6;color:#854d0e"),
                "complete collection hid unknown health signals");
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

    private static LogCollection emptyLogs() {
        return new LogCollection(0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, false, List.of());
    }

    static String sample() {
        return render("Readiness probe unavailable",
                "## Status: **Needs attention**\n\n"
                        + "### Observations\n- One storage volume is nearing capacity.\n"
                        + "- The readiness probe returned an unknown result at `2026-03-04T06:42:35Z`.\n\n"
                        + "### Suggested checks\n1. Review **storage utilization**.\n"
                        + "2. Verify the readiness probe.\n\n"
                        + "Collection was incomplete; confirm findings before taking action.");
    }

    private static String render(String observation, String commentary) {
        return HtmlReport.render(snapshot("partial"), logs(), MinioHealth.unknown(observation),
                commentary, ReportTest.config(9000, false), TIME);
    }

    public static void main(String[] args) {
        System.out.println(sample());
    }
}
