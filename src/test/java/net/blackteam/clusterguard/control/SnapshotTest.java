package net.blackteam.clusterguard.control;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import net.blackteam.clusterguard.boundary.Kubernetes;
import net.blackteam.clusterguard.entity.HealthCategory;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

public final class SnapshotTest {
    public static void run() {
        oversizedInventory();
        criticalOverflow();
        textBounds();
        healthSignals();
    }

    static Map<String, JSONObject> inventory() {
        var resources = new LinkedHashMap<String, JSONObject>();
        for (var category : HealthCategory.values()) resources.put(category.key(), new JSONObject().put("items", new JSONArray()));
        return resources;
    }

    static void add(Map<String, JSONObject> resources, String category, JSONObject raw) {
        resources.get(category).getJSONArray("items").put(Kubernetes.project(category, raw));
    }

    public static JSONObject object(String name) {
        return new JSONObject().put("metadata", new JSONObject().put("name", name).put("namespace", "synthetic"));
    }

    public static JSONObject pod(String name, boolean ready) {
        return object(name).put("status", new JSONObject().put("phase", "Running")
                .put("conditions", new JSONArray().put(new JSONObject().put("type", "Ready").put("status", ready ? "True" : "False")))
                .put("containerStatuses", new JSONArray().put(new JSONObject().put("name", "app")
                        .put("ready", ready).put("restartCount", 0).put("started", true))));
    }

    static JSONObject metrics(String name, String memory, String cpu) {
        return object(name).put("containers", new JSONArray().put(new JSONObject().put("name", "app")
                .put("usage", new JSONObject().put("memory", memory).put("cpu", cpu))));
    }

    public static JSONObject routine(String kind, String name) {
        return switch (kind) {
            case "pods" -> pod(name, true);
            case "podMetrics" -> metrics(name, "1Mi", "50m");
            case "nodeMetrics" -> object(name).put("usage", new JSONObject().put("cpu", "100m").put("memory", "1Gi"));
            case "nodes" -> object(name).put("status", new JSONObject().put("conditions", new JSONArray()
                    .put(new JSONObject().put("type", "Ready").put("status", "True"))
                    .put(new JSONObject().put("type", "MemoryPressure").put("status", "False"))
                    .put(new JSONObject().put("type", "DiskPressure").put("status", "False"))
                    .put(new JSONObject().put("type", "PIDPressure").put("status", "False"))));
            case "applications" -> object(name).put("status", new JSONObject()
                    .put("sync", new JSONObject().put("status", "Synced"))
                    .put("health", new JSONObject().put("status", "Healthy")));
            case "volumes" -> object(name).put("spec", new JSONObject().put("size", "1000"))
                    .put("status", new JSONObject().put("state", "attached").put("robustness", "healthy")
                            .put("actualSize", "500"));
            case "snapshots" -> object(name).put("status", new JSONObject().put("readyToUse", true));
            case "backups" -> object(name).put("status", new JSONObject().put("phase", "completed"));
            case "warningEvents" -> object(name).put("type", "Warning").put("reason", "SyntheticWarning");
            default -> throw new AssertionError("unknown fixture category");
        };
    }

    static void oversizedInventory() {
        var resources = inventory();
        int unsummarized = 0;
        for (int i = 0; i < 600; i++) {
            String name = "workload-" + "%04d".formatted(i);
            add(resources, "pods", pod(name, i != 599));
            add(resources, "podMetrics", metrics(name, i == 599 ? "1Ki" : i == 598 ? "4Gi" : "1Mi", "50m"));
            add(resources, "snapshots", object("snapshot-" + i).put("status",
                    new JSONObject().put("readyToUse", i != 599).put("size", "123456").put("creationTime", "2026-01-01T00:00:00Z")));
        }
        add(resources, "warningEvents", object("synthetic-warning")
                .put("type", "Warning").put("reason", "SyntheticFailure").put("message", "DO_NOT_SEND"));
        var node = routine("nodes", "affected-node");
        node.getJSONObject("status").getJSONArray("conditions").getJSONObject(0).put("status", "False");
        add(resources, "nodes", node);
        add(resources, "nodeMetrics", routine("nodeMetrics", "affected-node"));
        var application = routine("applications", "affected-app");
        application.getJSONObject("status").getJSONObject("health").put("status", "Degraded");
        add(resources, "applications", application);
        add(resources, "volumes", object("affected-volume").put("spec", new JSONObject().put("size", "1000"))
                .put("status", new JSONObject().put("state", "attached").put("robustness", "degraded")
                        .put("actualSize", "500")));
        add(resources, "backups", object("affected-backup").put("status", new JSONObject().put("phase", "failed")));
        for (var resource : resources.values()) unsummarized += resource.toString().length();
        check(unsummarized > HealthSnapshot.MAX_BYTES * 2, "fixture does not reproduce original oversize");
        String text = HealthSnapshot.build(resources, "fixed-time");
        check(text.getBytes(StandardCharsets.UTF_8).length <= HealthSnapshot.MAX_BYTES, "snapshot exceeds byte budget");
        var result = new JSONObject(text);
        check(result.getString("detailCoverage").equals("partial"), "missing coverage warning");
        for (String category : new String[] {"pods", "podMetrics", "snapshots"}) {
            var data = result.getJSONObject(category);
            var summary = data.getJSONObject("summary");
            check(summary.getInt("collected") == 600, "wrong collection count");
            check(summary.getInt("retained") + summary.getInt("omitted") == 600, "inexact omission count");
            check(summary.getInt("omitted") > 0, "oversized category not summarized");
        }
        var pods = result.getJSONObject("pods");
        check(pods.getJSONArray("items").getJSONObject(0).getJSONObject("metadata").getString("name")
                .equals("workload-0599"), "last unhealthy pod was omitted or not prioritized");
        check(pods.getJSONObject("summary").getJSONObject("signals").getInt("problem") == 1, "wrong unhealthy count");
        var metrics = result.getJSONObject("podMetrics").getJSONArray("items");
        check(metrics.getJSONObject(0).getJSONObject("metadata").getString("name").equals("workload-0599"),
                "affected pod metrics not retained first");
        check(metrics.getJSONObject(1).getJSONObject("metadata").getString("name").equals("workload-0598"),
                "largest routine memory consumer not prioritized");
        check(result.getJSONObject("warningEvents").getJSONObject("summary").getInt("omitted") == 0,
                "warning omitted");
        for (String category : new String[] {"nodes", "nodeMetrics", "applications", "volumes", "snapshots", "backups"})
            check(result.getJSONObject(category).getJSONObject("summary").getInt("required") == 1,
                    "problem resource not required: " + category);
        check(!text.contains("DO_NOT_SEND"), "private message leaked");
        for (var resource : resources.values()) {
            var items = resource.getJSONArray("items");
            var reversed = new ArrayList<JSONObject>();
            for (int i = 0; i < items.length(); i++) reversed.add(items.getJSONObject(i));
            Collections.reverse(reversed);
            resource.put("items", new JSONArray(reversed));
        }
        check(text.equals(HealthSnapshot.build(resources, "fixed-time")), "selection depends on API order");
    }

    static void criticalOverflow() {
        var resources = inventory();
        for (int i = 0; i < 600; i++) add(resources, "pods", pod("failed-" + i, false));
        try {
            HealthSnapshot.build(resources, "fixed-time");
            throw new AssertionError("all-critical overflow accepted");
        } catch (IllegalStateException expected) {
            check(expected.getMessage().contains("No assessment performed")
                    && expected.getMessage().contains("\"pods\":600")
                    && expected.getMessage().contains("partition monitoring scope"), "non-actionable critical failure");
            check(!expected.getMessage().contains("failed-"), "failure exposes resource names");
        }
        var unknown = inventory();
        for (int i = 0; i < 600; i++) add(unknown, "pods", object("unknown-" + i + "x".repeat(230)));
        try {
            HealthSnapshot.build(unknown, "fixed-time");
            throw new AssertionError("unknown findings silently omitted");
        } catch (IllegalStateException expected) {
            check(expected.getMessage().contains("No assessment performed"), "wrong unknown overflow failure");
        }
    }

    static void textBounds() {
        var resources = inventory();
        String longName = "\uD83D\uDE80".repeat(300);
        var completed = object(longName).put("status", new JSONObject().put("phase", "Succeeded")
                .put("reason", "quoted\\\"\n".repeat(100)));
        add(resources, "pods", completed);
        var data = new JSONObject(HealthSnapshot.build(resources, "fixed-time"));
        var summary = data.getJSONObject("pods").getJSONObject("summary");
        check(data.getString("detailCoverage").equals("partial"), "text truncation not reflected in coverage");
        var truncated = summary.getJSONObject("truncatedFields");
        check(truncated.getJSONObject("metadata.name").getInt("values") == 1
                && truncated.getJSONObject("metadata.name").getInt("omittedCharacters") == 344,
                "inexact field truncation counts");
        check(truncated.has("status.reason"), "omitted reason characters not disclosed");
        var problem = inventory();
        add(problem, "pods", pod("synthetic", false).put("metadata", object(longName).getJSONObject("metadata")));
        try {
            HealthSnapshot.build(problem, "fixed-time");
            throw new AssertionError("truncated critical identity accepted");
        } catch (IllegalStateException expected) {
            check(expected.getMessage().contains("truncated problem/unknown detail"), "wrong critical truncation failure");
        }
        var boundary = Kubernetes.project("pods", object("x".repeat(255) + "\uD83D\uDE80")
                .put("status", new JSONObject().put("phase", "Succeeded")));
        check(boundary.getJSONObject("metadata").getString("name").length() == 255
                && boundary.getJSONObject("truncatedFields").getJSONObject("metadata.name").getInt("omittedCharacters") == 2,
                "surrogate pair split at field boundary");
        var escaped = inventory();
        for (int i = 0; i < 600; i++) add(escaped, "pods", object("routine-" + i).put("status",
                new JSONObject().put("phase", "Succeeded").put("reason", (i % 2 == 0 ? "\u0001" : "\u20ac").repeat(300))));
        String text = HealthSnapshot.build(escaped, "fixed-time");
        check(text.getBytes(StandardCharsets.UTF_8).length <= HealthSnapshot.MAX_BYTES,
                "escaped JSON exceeds serialized byte budget");
        var aggregated = new JSONObject(text).getJSONObject("pods").getJSONObject("summary");
        check(aggregated.getInt("omitted") > 0
                && aggregated.getJSONObject("truncatedFields").getJSONObject("status.reason").getInt("values") == 600
                && aggregated.getJSONObject("truncatedFields").getJSONObject("status.reason").getInt("omittedCharacters") == 26_400,
                "truncation totals excluded omitted objects");
    }

    static void healthSignals() {
        var voter = routine("nodes", "server").put("status", new JSONObject().put("conditions",
                new JSONArray()
                        .put(new JSONObject().put("type", "Ready").put("status", "True"))
                        .put(new JSONObject().put("type", "MemoryPressure").put("status", "False"))
                        .put(new JSONObject().put("type", "DiskPressure").put("status", "False"))
                        .put(new JSONObject().put("type", "PIDPressure").put("status", "False"))
                        .put(new JSONObject().put("type", "EtcdIsVoter").put("status", "True"))));
        check(HealthSnapshot.signal("nodes", Kubernetes.project("nodes", voter)).equals("routine"),
                "healthy K3s etcd voter treated as pressure");
        voter.getJSONObject("status").getJSONArray("conditions").getJSONObject(4).put("status", "False");
        check(HealthSnapshot.signal("nodes", Kubernetes.project("nodes", voter)).equals("problem"),
                "K3s etcd learner not reported");
        var missingPressure = routine("nodes", "incomplete").put("status", new JSONObject().put("conditions",
                new JSONArray().put(new JSONObject().put("type", "Ready").put("status", "True"))));
        check(HealthSnapshot.signal("nodes", Kubernetes.project("nodes", missingPressure)).equals("unknown"),
                "missing required pressure conditions treated as healthy");
        var pressure = routine("nodes", "pressure");
        pressure.getJSONObject("status").getJSONArray("conditions").getJSONObject(1).put("status", "True");
        check(HealthSnapshot.signal("nodes", Kubernetes.project("nodes", pressure)).equals("problem"),
                "node pressure treated as healthy");
        check(HealthSnapshot.signal("pods", Kubernetes.project("pods", pod("x", true))).equals("routine"), "ready pod");
        var completed = pod("x", false).put("status", new JSONObject().put("phase", "Succeeded"));
        check(HealthSnapshot.signal("pods", Kubernetes.project("pods", completed)).equals("routine"), "completed pod");
        check(HealthSnapshot.signal("pods", Kubernetes.project("pods", object("x"))).equals("unknown"), "missing status");
        var restarted = pod("x", true);
        restarted.getJSONObject("status").getJSONArray("containerStatuses").getJSONObject(0).put("restartCount", 1);
        check(HealthSnapshot.signal("pods", Kubernetes.project("pods", restarted)).equals("problem"), "restarts hidden");
        for (String quantity : new String[] {"1Ki", "2Mi", "3Gi", "1e3", "2E+4", "1E", "1Ei", "0", "100n", "2u"}) {
            check(HealthSnapshot.signal("podMetrics", Kubernetes.project("podMetrics",
                    metrics("x", quantity, "0.5"))).equals("observed"), "valid quantity rejected");
        }
        check(HealthSnapshot.signal("podMetrics", Kubernetes.project("podMetrics",
                metrics("x", "not-a-quantity", "1"))).equals("unknown"), "invalid metrics hidden");
        var volume = object("volume").put("spec", new JSONObject().put("size", "1000"))
                .put("status", new JSONObject().put("state", "attached").put("robustness", "healthy")
                        .put("actualSize", "800"));
        var projectedVolume = Kubernetes.project("volumes", volume);
        check(HealthSnapshot.signal("volumes", projectedVolume, 80).equals("problem"),
                "volume at utilization threshold not reported");
        projectedVolume.getJSONObject("status").put("actualSize", "799");
        check(HealthSnapshot.signal("volumes", projectedVolume, 80).equals("routine"),
                "volume below utilization threshold reported");
        check(HealthSnapshot.signal("volumes", projectedVolume, 79).equals("problem"),
                "configured Longhorn threshold ignored");
        projectedVolume.getJSONObject("status").remove("actualSize");
        check(HealthSnapshot.signal("volumes", projectedVolume, 80).equals("unknown"),
                "missing Longhorn usage reported healthy");
    }

    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
