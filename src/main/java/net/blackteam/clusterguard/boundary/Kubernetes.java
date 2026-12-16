package net.blackteam.clusterguard.boundary;

import java.io.InputStream;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.LinkedHashMap;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import net.blackteam.clusterguard.control.HealthSnapshot;
import net.blackteam.clusterguard.control.LogRedactor;
import net.blackteam.clusterguard.entity.HealthCategory;
import net.blackteam.clusterguard.entity.LogCollection;
import net.blackteam.clusterguard.entity.ReportConfig;
import net.blackteam.clusterguard.entity.SuspiciousLog;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

public final class Kubernetes implements ClusterReadPort {
    static final int MAX_BYTES = 2_000_000;
    static final int MAX_ITEMS = 200;
    private static final Path ACCOUNT = Path.of("/var/run/secrets/kubernetes.io/serviceaccount");
    private final HttpClient client;
    private final URI base;
    private final String token;
    private JSONArray latestPods;
    private static final Pattern TIMESTAMPED_LINE = Pattern.compile(
            "^(\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?(?:Z|[+-]\\d{2}:\\d{2}))\\s+(.*)$");
    private static final Pattern SUSPICIOUS = Pattern.compile(
            "(?i)\\b(error|fatal|panic|exception|traceback|failed|failure|denied|unauthori[sz]ed|timeout|timed out|connection refused|reset by peer|unhealthy|oomkilled|outofmemory|certificate verify|tls handshake)\\b");
    private static final Pattern SAFE_NAME = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._-]{0,252}");

    public record Resource(String name, String path) {}
    public static final List<Resource> RESOURCES = List.of(
            new Resource(HealthCategory.NODES.key(), "/api/v1/nodes"),
            new Resource(HealthCategory.PODS.key(), "/api/v1/pods"),
            new Resource(HealthCategory.WARNING_EVENTS.key(), "/api/v1/events?fieldSelector=type%3DWarning"),
            new Resource(HealthCategory.NODE_METRICS.key(), "/apis/metrics.k8s.io/v1beta1/nodes"),
            new Resource(HealthCategory.POD_METRICS.key(), "/apis/metrics.k8s.io/v1beta1/pods"),
            new Resource(HealthCategory.APPLICATIONS.key(), "/apis/argoproj.io/v1alpha1/applications"),
            new Resource(HealthCategory.VOLUMES.key(), "/apis/longhorn.io/v1beta2/volumes"),
            new Resource(HealthCategory.SNAPSHOTS.key(), "/apis/longhorn.io/v1beta2/snapshots"),
            new Resource(HealthCategory.BACKUPS.key(), "/apis/postgresql.cnpg.io/v1/backups"));

    Kubernetes(HttpClient client, URI base, String token) {
        this.client = client;
        this.base = base;
        this.token = token;
    }

    static Kubernetes inCluster() throws Exception {
        String host = System.getenv("KUBERNETES_SERVICE_HOST");
        String port = System.getenv("KUBERNETES_SERVICE_PORT");
        if (host == null || port == null) throw new IllegalStateException("Kubernetes service environment missing");
        var ca = CertificateFactory.getInstance("X.509");
        var store = KeyStore.getInstance(KeyStore.getDefaultType());
        store.load(null);
        try (InputStream input = Files.newInputStream(ACCOUNT.resolve("ca.crt"))) {
            int i = 0;
            for (var certificate : ca.generateCertificates(input)) store.setCertificateEntry("ca-" + i++, certificate);
            if (i == 0) throw new IllegalStateException("Kubernetes CA is empty");
        }
        var trust = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
        trust.init(store);
        var ssl = SSLContext.getInstance("TLS");
        ssl.init(null, trust.getTrustManagers(), null);
        var client = HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        return new Kubernetes(client, URI.create("https://" + host + ":" + port),
                Files.readString(ACCOUNT.resolve("token")).trim());
    }

    public String snapshot() throws Exception {
        return snapshot(80);
    }

    @Override
    public String snapshot(ReportConfig config) throws Exception {
        return snapshot(config.longhornUtilizationThresholdPercent());
    }

    private String snapshot(int longhornUtilizationThresholdPercent) throws Exception {
        var resources = new LinkedHashMap<String, JSONObject>();
        for (var resource : RESOURCES) resources.put(resource.name(), fetch(resource));
        latestPods = resources.get("pods").getJSONArray("items");
        return HealthSnapshot.build(resources, Instant.now().toString(), longhornUtilizationThresholdPercent);
    }

    @Override
    public LogCollection suspiciousLogs(ReportConfig config) throws Exception {
        if (latestPods == null) throw new IllegalStateException("Collect the health snapshot before pod logs");
        Instant end = Instant.now();
        Instant start = end.minus(config.reportWindowHours(), ChronoUnit.HOURS);
        var candidates = new ArrayList<PodLogs>();
        for (int i = 0; i < latestPods.length(); i++) {
            var pod = latestPods.getJSONObject(i);
            var metadata = pod.getJSONObject("metadata");
            String namespace = metadata.optString("namespace", "");
            if (!config.logsInNamespace(namespace)) continue;
            String name = metadata.optString("name", "");
            if (!SAFE_NAME.matcher(namespace).matches() || !SAFE_NAME.matcher(name).matches()) continue;
            String phase = pod.getJSONObject("status").optString("phase", "");
            String created = metadata.optString("creationTimestamp", "");
            if (phase.equals("Succeeded") && parseInstant(created).map(time -> time.isBefore(start)).orElse(false)) continue;
            var containers = new HashSet<String>();
            addContainerNames(pod.optJSONArray("containers"), containers);
            addContainerNames(pod.optJSONArray("initContainers"), containers);
            candidates.add(new PodLogs(namespace, name, containers.stream().sorted().toList()));
        }
        candidates.sort(Comparator.comparing(PodLogs::namespace).thenComparing(PodLogs::name));
        int scopedPods = candidates.size();
        int omittedPods = Math.max(0, scopedPods - config.maxLogPods());
        var selectedPods = candidates.subList(0, Math.min(candidates.size(), config.maxLogPods()));
        int omittedContainers = 0;
        int inspectedContainers = 0;
        int suspiciousRecords = 0;
        int omittedRecords = 0;
        int truncatedRecords = 0;
        int unparseableRecords = 0;
        int redactionDrops = 0;
        int redactedRecords = 0;
        int podsWithoutContainers = 0;
        int failedContainers = 0;
        int oversizedResponses = 0;
        boolean timedOut = false;
        long deadline = System.nanoTime() + java.util.concurrent.TimeUnit.SECONDS.toNanos(config.logCollectionTimeoutSeconds());
        var excerpts = new ArrayList<SuspiciousLog>();
        int usedBytes = 2;
        outer:
        for (var pod : selectedPods) {
            if (pod.containers().isEmpty()) {
                podsWithoutContainers++;
                continue;
            }
            int allowed = Math.min(pod.containers().size(), config.maxContainersPerPod());
            omittedContainers += pod.containers().size() - allowed;
            for (String container : pod.containers().subList(0, allowed)) {
                long remaining = deadline - System.nanoTime();
                if (remaining <= 0) {
                    timedOut = true;
                    break outer;
                }
                inspectedContainers++;
                try {
                    Duration timeout = Duration.ofNanos(Math.min(remaining, java.util.concurrent.TimeUnit.SECONDS.toNanos(10)));
                    String content = readLog(pod, container, start, config, timeout);
                    for (String line : content.split("\\R", -1)) {
                        if (line.isBlank()) continue;
                        Matcher matcher = TIMESTAMPED_LINE.matcher(line);
                        if (!matcher.matches()) {
                            unparseableRecords++;
                            continue;
                        }
                        var timestamp = parseInstant(matcher.group(1));
                        if (timestamp.isEmpty()) {
                            unparseableRecords++;
                            continue;
                        }
                        if (timestamp.get().isBefore(start) || timestamp.get().isAfter(end)) continue;
                        String raw = matcher.group(2);
                        if (!SUSPICIOUS.matcher(raw).find()) continue;
                        suspiciousRecords++;
                        var redacted = LogRedactor.redact(raw, config.sensitiveValues());
                        if (redacted.isEmpty()) {
                            redactionDrops++;
                            omittedRecords++;
                            continue;
                        }
                        if (redacted.get().truncated()) truncatedRecords++;
                        if (redacted.get().redacted()) redactedRecords++;
                        var record = new SuspiciousLog(timestamp.get(), pod.namespace(), pod.name(), container,
                                redacted.get().text(), redacted.get().redacted(), redacted.get().truncated());
                        int size = recordJson(record).toString().getBytes(StandardCharsets.UTF_8).length + 1;
                        if (excerpts.size() >= config.maxSuspiciousRecords()
                                || usedBytes + size > config.maxSuspiciousBytes()) {
                            omittedRecords++;
                            continue;
                        }
                        excerpts.add(record);
                        usedBytes += size;
                    }
                } catch (HttpStatusException e) {
                    failedContainers++;
                } catch (java.net.http.HttpTimeoutException e) {
                    failedContainers++;
                    timedOut = true;
                    break outer;
                } catch (LogCappedException e) {
                    oversizedResponses++;
                } catch (IllegalStateException e) {
                    if (e.getMessage() != null && e.getMessage().contains("size limit")) oversizedResponses++;
                    else if (e.getMessage() != null && e.getMessage().contains("timed out")) {
                        failedContainers++;
                        timedOut = true;
                        break outer;
                    }
                    else failedContainers++;
                } catch (IOException e) {
                    failedContainers++;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    timedOut = true;
                    break outer;
                }
            }
        }
        return new LogCollection(scopedPods, selectedPods.size(), inspectedContainers, suspiciousRecords,
                excerpts.size(), omittedPods, omittedContainers, omittedRecords, truncatedRecords,
                unparseableRecords, redactionDrops, redactedRecords, podsWithoutContainers,
                failedContainers, oversizedResponses, timedOut, excerpts);
    }

    private record PodLogs(String namespace, String name, List<String> containers) {}

    private static void addContainerNames(JSONArray containers, Set<String> names) {
        if (containers == null) return;
        for (int i = 0; i < containers.length(); i++) {
            String name = containers.getJSONObject(i).optString("name", "");
            if (!name.isBlank() && SAFE_NAME.matcher(name).matches()) names.add(name);
        }
    }

    private String readLog(PodLogs pod, String container, Instant start, ReportConfig config, Duration timeout)
            throws IOException, InterruptedException {
        String path = "/api/v1/namespaces/" + encodePath(pod.namespace()) + "/pods/" + encodePath(pod.name())
                + "/log?container=" + encodeQuery(container) + "&sinceTime=" + encodeQuery(start.toString())
                + "&timestamps=true&limitBytes=" + (config.maxBytesPerContainer() + 1);
        var request = HttpRequest.newBuilder(base.resolve(path)).timeout(timeout)
                .header("Authorization", "Bearer " + token).header("Accept", "text/plain").GET().build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        try (var body = response.body()) {
            if (response.statusCode() != 200) throw new HttpStatusException();
            byte[] bytes = BoundedBody.read(body, config.maxBytesPerContainer() + 1, timeout);
            if (bytes.length > config.maxBytesPerContainer()) throw new LogCappedException();
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }

    private static final class LogCappedException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    private static String encodePath(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String encodeQuery(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static java.util.Optional<Instant> parseInstant(String value) {
        try {
            return java.util.Optional.of(Instant.parse(value));
        } catch (java.time.format.DateTimeParseException e) {
            return java.util.Optional.empty();
        }
    }

    private static JSONObject recordJson(SuspiciousLog log) {
        return new JSONObject().put("timestamp", log.timestamp().toString()).put("namespace", log.namespace())
                .put("pod", log.pod()).put("container", log.container()).put("excerpt", log.excerpt())
                .put("redacted", log.redacted()).put("excerptTruncated", log.excerptTruncated());
    }

    private static final class HttpStatusException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    JSONObject fetch(Resource resource) throws Exception {
        String separator = resource.path().contains("?") ? "&" : "?";
        var result = new JSONArray();
        String continuation = "";
        for (int page = 0; page < 5; page++) {
            String path = resource.path() + separator + "limit=" + MAX_ITEMS;
            if (!continuation.isEmpty()) path += "&continue=" + URLEncoder.encode(continuation, StandardCharsets.UTF_8);
            var request = HttpRequest.newBuilder(base.resolve(path))
                    .timeout(Duration.ofSeconds(20)).header("Authorization", "Bearer " + token)
                    .header("Accept", "application/json").GET().build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (var body = response.body()) {
                if (response.statusCode() != 200) {
                    throw new IllegalStateException(resource.name() + " collection failed (HTTP " + response.statusCode() + ")");
                }
                byte[] bytes = BoundedBody.read(body, MAX_BYTES, Duration.ofSeconds(20));
                var data = new JSONObject(new String(bytes, StandardCharsets.UTF_8));
                var items = data.getJSONArray("items");
                if (items.length() > MAX_ITEMS) throw new IllegalStateException(resource.name() + " response exceeds item limit");
                for (int i = 0; i < items.length(); i++) result.put(project(resource.name(), items.getJSONObject(i)));
                var metadata = data.optJSONObject("metadata");
                continuation = metadata == null ? "" : metadata.optString("continue", "");
                if (continuation.isBlank()) return new JSONObject().put("items", result);
            }
        }
        throw new IllegalStateException(resource.name() + " exceeds five-page collection limit (at least "
                + result.length() + " objects); no assessment performed. Reduce retained resource history "
                + "or partition monitoring scope before retrying");
    }

    private static JSONObject fields(JSONObject source, String... names) {
        var result = new JSONObject();
        if (source == null) return result;
        for (String name : names) {
            Object value = source.opt(name);
            if (value instanceof String || value instanceof Number || value instanceof Boolean) result.put(name, value);
        }
        return result;
    }

    private static JSONArray selectArray(JSONObject source, String name, String... names) {
        var result = new JSONArray();
        if (source == null) return result;
        var array = source.optJSONArray(name);
        if (array == null) return result;
        if (array.length() > 100) throw new IllegalStateException(name + " exceeds nested item limit");
        for (int i = 0; i < array.length(); i++) {
            var item = array.optJSONObject(i);
            if (item == null) throw new IllegalStateException(name + " contains a non-object item");
            result.put(fields(item, names));
        }
        return result;
    }

    public static JSONObject project(String kind, JSONObject item) {
        var out = new JSONObject().put("metadata", fields(item.optJSONObject("metadata"),
                "name", "namespace", "creationTimestamp"));
        var status = item.optJSONObject("status");
        switch (kind) {
            case "nodes" -> out.put("conditions", selectArray(status, "conditions", "type", "status", "reason"));
            case "pods" -> {
                out.put("status", fields(status, "phase", "reason"));
                out.put("conditions", selectArray(status, "conditions", "type", "status", "reason"));
                out.put("containers", selectArray(status, "containerStatuses", "name", "ready", "restartCount", "started"));
                out.put("initContainers", selectArray(status, "initContainerStatuses", "name", "ready", "restartCount", "started"));
            }
            case "warningEvents" -> {
                out.put("event", fields(item, "type", "reason", "count", "firstTimestamp", "lastTimestamp", "eventTime"));
                out.put("involvedObject", fields(item.optJSONObject("involvedObject"), "kind", "namespace", "name"));
            }
            case "nodeMetrics" -> out.put("usage", fields(item.optJSONObject("usage"), "cpu", "memory"));
            case "podMetrics" -> {
                var containers = new JSONArray();
                var raw = item.optJSONArray("containers");
                if (raw != null && raw.length() > 100) throw new IllegalStateException("containers exceeds nested item limit");
                if (raw != null) for (int i = 0; i < raw.length(); i++) {
                    var c = raw.getJSONObject(i);
                    containers.put(fields(c, "name").put("usage", fields(c.optJSONObject("usage"), "cpu", "memory")));
                }
                out.put("containers", containers);
            }
            case "applications" -> {
                out.put("sync", fields(status == null ? null : status.optJSONObject("sync"), "status"));
                out.put("health", fields(status == null ? null : status.optJSONObject("health"), "status"));
            }
            case "volumes" -> out.put("spec", fields(item.optJSONObject("spec"), "size"))
                    .put("status", fields(status, "state", "robustness", "currentNodeID", "actualSize"))
                    .put("pvc", fields(status == null ? null : status.optJSONObject("kubernetesStatus"), "namespace", "pvcName"));
            case "snapshots" -> out.put("spec", fields(item.optJSONObject("spec"), "volume"))
                    .put("status", fields(status, "readyToUse", "creationTime", "size", "restoreSize"));
            case "backups" -> out.put("status", fields(status, "phase", "startedAt", "stoppedAt"));
            default -> throw new IllegalArgumentException("Unknown resource type");
        }
        var truncated = new JSONObject();
        boundText(out, "", truncated);
        if (truncated.length() > 0) out.put("truncatedFields", truncated);
        return out;
    }

    private static void boundText(JSONObject object, String prefix, JSONObject truncated) {
        for (String key : object.keySet()) {
            String path = prefix + key;
            Object value = object.get(key);
            if (value instanceof String text && text.length() > 256) {
                int end = 256;
                if (Character.isHighSurrogate(text.charAt(end - 1))) end--;
                object.put(key, text.substring(0, end));
                var count = truncated.optJSONObject(path);
                if (count == null) count = new JSONObject().put("values", 0).put("omittedCharacters", 0);
                count.put("values", count.getInt("values") + 1);
                count.put("omittedCharacters", count.getInt("omittedCharacters") + text.length() - end);
                truncated.put(path, count);
            } else if (value instanceof JSONObject nested) {
                boundText(nested, path + ".", truncated);
            } else if (value instanceof JSONArray array) {
                for (int i = 0; i < array.length(); i++) boundText(array.getJSONObject(i), path + "[].", truncated);
            } else if (value instanceof Number number && number.toString().length() > 256) {
                throw new IllegalStateException("Oversized numeric status field; no assessment performed");
            }
        }
    }
}
