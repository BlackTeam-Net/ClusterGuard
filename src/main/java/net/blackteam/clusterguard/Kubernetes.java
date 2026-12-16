package net.blackteam.clusterguard;

import java.io.InputStream;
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
import java.util.List;
import java.util.LinkedHashMap;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

final class Kubernetes {
    static final int MAX_BYTES = 2_000_000;
    static final int MAX_ITEMS = 200;
    private static final Path ACCOUNT = Path.of("/var/run/secrets/kubernetes.io/serviceaccount");
    private final HttpClient client;
    private final URI base;
    private final String token;

    record Resource(String name, String path) {}
    static final List<Resource> RESOURCES = List.of(
            new Resource("nodes", "/api/v1/nodes"),
            new Resource("pods", "/api/v1/pods"),
            new Resource("warningEvents", "/api/v1/events?fieldSelector=type%3DWarning"),
            new Resource("nodeMetrics", "/apis/metrics.k8s.io/v1beta1/nodes"),
            new Resource("podMetrics", "/apis/metrics.k8s.io/v1beta1/pods"),
            new Resource("applications", "/apis/argoproj.io/v1alpha1/applications"),
            new Resource("volumes", "/apis/longhorn.io/v1beta2/volumes"),
            new Resource("snapshots", "/apis/longhorn.io/v1beta2/snapshots"),
            new Resource("backups", "/apis/postgresql.cnpg.io/v1/backups"));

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

    String snapshot() throws Exception {
        var resources = new LinkedHashMap<String, JSONObject>();
        for (var resource : RESOURCES) resources.put(resource.name(), fetch(resource));
        return HealthSnapshot.build(resources, Instant.now().toString());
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

    static JSONObject project(String kind, JSONObject item) {
        var out = new JSONObject().put("metadata", fields(item.optJSONObject("metadata"),
                "name", "namespace", "creationTimestamp"));
        var status = item.optJSONObject("status");
        switch (kind) {
            case "nodes" -> out.put("conditions", selectArray(status, "conditions", "type", "status", "reason"));
            case "pods" -> {
                out.put("status", fields(status, "phase", "reason"));
                out.put("conditions", selectArray(status, "conditions", "type", "status", "reason"));
                out.put("containers", selectArray(status, "containerStatuses", "name", "ready", "restartCount", "started"));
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
            case "volumes" -> out.put("status", fields(status, "state", "robustness", "currentNodeID", "actualSize"));
            case "snapshots" -> out.put("status", fields(status, "readyToUse", "creationTime", "size"));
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
