package net.blackteam.clusterguard.control;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Pattern;
import net.blackteam.clusterguard.entity.HealthCategory;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

public final class HealthSnapshot {
    public static final int MAX_BYTES = 128_000;
    private static final Pattern QUANTITY = Pattern.compile(
            "([+]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+))([eE][+-]?[0-9]{1,2}|[numkKMGTPE]|[KMGTPE]i)?");
    private static final Set<String> NODE_PRESSURE_CONDITIONS =
            Set.of("MemoryPressure", "DiskPressure", "PIDPressure");

    private record Entry(JSONObject data, int bytes) {}

    private static final class Category {
        final List<Entry> required = new ArrayList<>();
        final List<Entry> routine = new ArrayList<>();
        final JSONArray selected = new JSONArray();
        final JSONObject summary = new JSONObject();
        int next;
    }

    public static String build(Map<String, JSONObject> resources, String collectedAt) {
        return build(resources, collectedAt, 80);
    }

    public static String build(Map<String, JSONObject> resources, String collectedAt, int longhornUtilizationThresholdPercent) {
        var root = new JSONObject().put("collectedAt", collectedAt).put("detailCoverage", "complete");
        var categories = new LinkedHashMap<String, Category>();
        int omitted = 0;
        boolean truncatedText = false;
        Set<String> affectedPods = affected(resources.get("pods"), "pods", longhornUtilizationThresholdPercent);
        Set<String> affectedNodes = affected(resources.get("nodes"), "nodes", longhornUtilizationThresholdPercent);
        for (var resource : HealthCategory.values()) {
            String name = resource.key();
            var category = new Category();
            categories.put(name, category);
            var items = resources.get(name).getJSONArray("items");
            var ordered = new ArrayList<JSONObject>();
            for (int i = 0; i < items.length(); i++) ordered.add(items.getJSONObject(i));
            Comparator<JSONObject> order = Comparator.comparing(HealthSnapshot::identity)
                    .thenComparing(item -> item.toString());
            if (name.endsWith("Metrics")) {
                order = Comparator.<JSONObject, BigDecimal>comparing(item -> usage(item, "memory"),
                        Comparator.nullsFirst(Comparator.reverseOrder()))
                        .thenComparing(item -> usage(item, "cpu"), Comparator.nullsFirst(Comparator.reverseOrder()))
                        .thenComparing(order);
            } else if (name.equals("snapshots")) {
                order = Comparator.<JSONObject, BigDecimal>comparing(
                        item -> quantity(value(item, "status", "restoreSize")),
                        Comparator.nullsFirst(Comparator.reverseOrder())).thenComparing(order);
            }
            ordered.sort(order);
            var counts = new JSONObject().put("routine", 0).put("problem", 0).put("unknown", 0).put("observed", 0);
            var truncations = new JSONObject();
            int requiredCount = 0;
            for (var item : ordered) {
                String signal = signal(name, item, longhornUtilizationThresholdPercent);
                boolean required = signal.equals("problem") || signal.equals("unknown")
                        || (name.equals("podMetrics") && affectedPods.contains(identity(item)))
                        || (name.equals("nodeMetrics") && affectedNodes.contains(identity(item)));
                counts.put(signal, counts.getInt(signal) + 1);
                var truncated = item.optJSONObject("truncatedFields");
                if (required && truncated != null) {
                    throw new IllegalStateException(name + " has truncated problem/unknown detail; field counts="
                            + truncated + "; no assessment "
                            + "performed. Inspect oversized status fields via an authorized read-only client");
                }
                if (truncated != null) mergeTruncations(truncations, truncated);
                item.put("healthSignal", signal);
                var entry = new Entry(item, bytes(item.toString()));
                if (required) {
                    requiredCount++;
                    category.required.add(entry);
                } else {
                    category.routine.add(entry);
                }
            }
            int routineCount = category.routine.size();
            omitted += routineCount;
            truncatedText |= truncations.length() > 0;
            category.summary.put("collected", items.length()).put("retained", requiredCount)
                    .put("omitted", routineCount).put("required", requiredCount)
                    .put("signals", counts).put("truncatedFields", truncations);
            root.put(name, new JSONObject().put("summary", category.summary).put("items", category.selected));
        }
        root.put("detailCoverage", omitted > 0 || truncatedText ? "partial" : "complete");
        int used = bytes(root.toString());
        int requiredBytes = used;
        for (var category : categories.values()) {
            for (int i = 0; i < category.required.size(); i++)
                requiredBytes += category.required.get(i).bytes() + (i == 0 ? 0 : 1);
        }
        if (requiredBytes > MAX_BYTES) {
            var counts = new JSONObject();
            categories.forEach((name, category) -> counts.put(name, category.required.size()));
            throw new IllegalStateException("Problem/unknown findings require " + requiredBytes
                    + " snapshot bytes; limit is " + MAX_BYTES + "; required counts=" + counts
                    + ". No assessment performed. Inspect these categories with an authorized read-only "
                    + "client and reduce event/history retention or partition monitoring scope");
        }
        for (var category : categories.values()) {
            for (var entry : category.required) used = include(category, entry, used);
        }
        boolean remaining;
        do {
            remaining = false;
            for (var category : categories.values()) {
                if (category.next < category.routine.size()) {
                    remaining = true;
                    var entry = category.routine.get(category.next++);
                    int retained = category.selected.length();
                    int categoryOmitted = category.summary.getInt("omitted");
                    boolean completesCoverage = omitted == 1 && !truncatedText;
                    int counters = digits(retained + 1) - digits(retained)
                            + digits(categoryOmitted - 1) - digits(categoryOmitted);
                    int cost = entry.bytes() + (retained == 0 ? 0 : 1) + counters + (completesCoverage ? 1 : 0);
                    if (used + cost <= MAX_BYTES) {
                        category.selected.put(entry.data());
                        used += cost;
                        omitted--;
                        category.summary.put("retained", retained + 1).put("omitted", categoryOmitted - 1);
                        if (completesCoverage) root.put("detailCoverage", "complete");
                    }
                }
            }
        } while (remaining);
        String result = root.toString();
        if (bytes(result) != used || used > MAX_BYTES)
            throw new IllegalStateException("Snapshot byte accounting failed; no assessment performed");
        return result;
    }

    private static int include(Category category, Entry entry, int used) {
        int cost = entry.bytes() + (category.selected.length() == 0 ? 0 : 1);
        category.selected.put(entry.data());
        return used + cost;
    }

    private static void mergeTruncations(JSONObject total, JSONObject fields) {
        for (String path : fields.keySet()) {
            var value = fields.getJSONObject(path);
            var count = total.optJSONObject(path);
            if (count == null) count = new JSONObject().put("values", 0).put("omittedCharacters", 0);
            count.put("values", count.getLong("values") + value.getLong("values"));
            count.put("omittedCharacters", count.getLong("omittedCharacters") + value.getLong("omittedCharacters"));
            total.put(path, count);
        }
    }

    private static Set<String> affected(JSONObject resource, String name, int longhornUtilizationThresholdPercent) {
        var result = new HashSet<String>();
        var items = resource.getJSONArray("items");
        for (int i = 0; i < items.length(); i++) {
            var item = items.getJSONObject(i);
            if (!signal(name, item, longhornUtilizationThresholdPercent).equals("routine")) result.add(identity(item));
        }
        return result;
    }

    private static String identity(JSONObject item) {
        var metadata = item.getJSONObject("metadata");
        return metadata.optString("namespace", "") + "/" + metadata.optString("name", "");
    }

    private static String value(JSONObject item, String group, String field) {
        var object = item.optJSONObject(group);
        return object == null ? "" : object.optString(field, "");
    }

    static String signal(String name, JSONObject item) {
        return signal(name, item, 80);
    }

    static String signal(String name, JSONObject item, int longhornUtilizationThresholdPercent) {
        if (value(item, "metadata", "name").isBlank()) return "unknown";
        return switch (name) {
            case "warningEvents" -> "problem";
            case "nodes" -> {
                boolean ready = false;
                boolean problem = false;
                boolean unknown = false;
                var observedPressureConditions = new HashSet<String>();
                var conditions = item.getJSONArray("conditions");
                for (int i = 0; i < conditions.length(); i++) {
                    var condition = conditions.getJSONObject(i);
                    String type = condition.optString("type", "");
                    String status = condition.optString("status", "");
                    if (type.equals("Ready")) {
                        if (status.equals("True")) ready = true;
                        else if (status.equals("False")) problem = true;
                        else unknown = true;
                    } else if (NODE_PRESSURE_CONDITIONS.contains(type)) {
                        observedPressureConditions.add(type);
                        if (status.equals("True")) problem = true;
                        else if (!status.equals("False")) unknown = true;
                    } else if (type.equals("EtcdIsVoter")) {
                        if (status.equals("False")) problem = true;
                        else if (!status.equals("True")) unknown = true;
                    } else if (type.equals("NetworkUnavailable")) {
                        if (status.equals("True")) problem = true;
                        else if (!status.equals("False")) unknown = true;
                    }
                }
                if (!ready || !observedPressureConditions.containsAll(NODE_PRESSURE_CONDITIONS)) unknown = true;
                yield problem ? "problem" : unknown ? "unknown" : "routine";
            }
            case "pods" -> {
                String phase = value(item, "status", "phase");
                if (phase.equals("Succeeded")) yield "routine";
                if (phase.isEmpty()) yield "unknown";
                if (!phase.equals("Running")) yield "problem";
                boolean ready = false;
                var conditions = item.getJSONArray("conditions");
                for (int i = 0; i < conditions.length(); i++) {
                    var condition = conditions.getJSONObject(i);
                    if (condition.optString("type", "").equals("Ready")) {
                        if (!condition.optString("status", "").equals("True")) yield "problem";
                        ready = true;
                    }
                }
                var containers = item.getJSONArray("containers");
                for (int i = 0; i < containers.length(); i++) {
                    var container = containers.getJSONObject(i);
                    if (!Boolean.TRUE.equals(container.opt("ready")) || container.optLong("restartCount", -1) != 0)
                        yield "problem";
                }
                yield ready && containers.length() > 0 ? "routine" : "unknown";
            }
            case "applications" -> {
                String sync = value(item, "sync", "status");
                String health = value(item, "health", "status");
                yield sync.isEmpty() || health.isEmpty() ? "unknown"
                        : sync.equals("Synced") && health.equals("Healthy") ? "routine" : "problem";
            }
            case "volumes" -> {
                String robustness = value(item, "status", "robustness");
                String state = value(item, "status", "state");
                BigDecimal capacity = quantity(value(item, "spec", "size"));
                BigDecimal used = quantity(value(item, "status", "actualSize"));
                if (robustness.isEmpty() || state.isEmpty() || capacity == null || used == null || capacity.signum() <= 0)
                    yield "unknown";
                if (!robustness.equals("healthy") || !(state.equals("attached") || state.equals("detached"))
                        || used.multiply(BigDecimal.valueOf(100))
                        .compareTo(capacity.multiply(BigDecimal.valueOf(longhornUtilizationThresholdPercent))) >= 0)
                    yield "problem";
                yield "routine";
            }
            case "snapshots" -> {
                var status = item.getJSONObject("status");
                yield !status.has("readyToUse") ? "unknown"
                        : Boolean.TRUE.equals(status.opt("readyToUse")) ? "routine" : "problem";
            }
            case "backups" -> {
                String phase = value(item, "status", "phase");
                yield phase.isEmpty() ? "unknown" : phase.equals("completed") ? "routine" : "problem";
            }
            case "podMetrics", "nodeMetrics" ->
                usage(item, "memory") == null || usage(item, "cpu") == null ? "unknown" : "observed";
            default -> throw new IllegalArgumentException("Unknown resource type");
        };
    }

    private static BigDecimal usage(JSONObject item, String field) {
        var containers = item.optJSONArray("containers");
        if (containers == null) return quantity(value(item, "usage", field));
        if (containers.length() == 0) return null;
        BigDecimal sum = BigDecimal.ZERO;
        for (int i = 0; i < containers.length(); i++) {
            var quantity = quantity(value(containers.getJSONObject(i), "usage", field));
            if (quantity == null) return null;
            sum = sum.add(quantity);
        }
        return sum;
    }

    private static BigDecimal quantity(String text) {
        if (text.length() > 64) return null;
        var matcher = QUANTITY.matcher(text);
        if (!matcher.matches()) return null;
        var number = new BigDecimal(matcher.group(1));
        String suffix = matcher.group(2);
        if (suffix == null) return number;
        if (suffix.startsWith("e") || (suffix.startsWith("E") && suffix.length() > 1 && !suffix.equals("Ei")))
            return number.scaleByPowerOfTen(Integer.parseInt(suffix.substring(1)));
        int binary = List.of("Ki", "Mi", "Gi", "Ti", "Pi", "Ei").indexOf(suffix);
        if (binary >= 0) return number.multiply(BigDecimal.valueOf(1024).pow(binary + 1));
        int exponent = switch (suffix) {
            case "n" -> -9;
            case "u" -> -6;
            case "m" -> -3;
            case "k", "K" -> 3;
            case "M" -> 6;
            case "G" -> 9;
            case "T" -> 12;
            case "P" -> 15;
            case "E" -> 18;
            default -> throw new IllegalStateException("Unsupported quantity suffix");
        };
        return number.scaleByPowerOfTen(exponent);
    }

    private static int bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8).length;
    }

    private static int digits(int value) {
        return Integer.toString(value).length();
    }
}
