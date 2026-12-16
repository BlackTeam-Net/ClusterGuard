package net.blackteam.clusterguard.boundary;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.nio.file.Files;
import java.security.KeyStore;
import java.time.Duration;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;
import net.blackteam.clusterguard.control.SnapshotTest;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

public class IntegrationTest {
    public static void main(String[] args) throws Exception {
        SnapshotTest.run();
        ReportTest.run();
        LiteLlmTest.run();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var modelPayload = new AtomicReference<String>();
        var pages = new AtomicInteger();
        var incomplete = new AtomicInteger();
        var inventoryMode = new AtomicInteger();
        var inventoryPages = new AtomicInteger();
        var modelCalls = new AtomicInteger();
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            String response;
            int status = 200;
            if (path.equals("/v1/chat/completions")) {
                modelCalls.incrementAndGet();
                modelPayload.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
                if (!"Bearer inference-key".equals(exchange.getRequestHeaders().getFirst("Authorization")))
                    throw new AssertionError("Missing inference auth");
                response = "{\"choices\":[{\"message\":{\"content\":\"Status: healthy\"},\"finish_reason\":\""
                        + (incomplete.get() == 0 ? "stop" : "length") + "\"}]}";
            } else if (path.equals("/denied")) {
                response = "sensitive server error";
                status = 403;
            } else if (path.equals("/pages")) {
                pages.incrementAndGet();
                response = query.contains("continue=")
                        ? "{\"metadata\":{},\"items\":[{\"metadata\":{\"name\":\"node-b\"}}]}"
                        : "{\"metadata\":{\"continue\":\"next page\"},\"items\":[{\"metadata\":{\"name\":\"node-a\"}}]}";
            } else {
                if (!"Bearer cluster-token".equals(exchange.getRequestHeaders().getFirst("Authorization")))
                    throw new AssertionError("Missing Kubernetes auth");
                String kind = Kubernetes.RESOURCES.stream()
                        .filter(resource -> resource.path().split("\\?")[0].equals(path)).findFirst().orElseThrow().name();
                var items = new JSONArray();
                var metadata = new JSONObject();
                if (inventoryMode.get() == 0) {
                    var item = SnapshotTest.routine(kind, "resource");
                    item.getJSONObject("metadata").put("annotations", new JSONObject().put("private", "DO_NOT_SEND"));
                    item.put("message", "DO_NOT_SEND");
                    if (kind.equals("volumes")) item.getJSONObject("spec").put("env", "DO_NOT_SEND");
                    else item.put("spec", new JSONObject().put("env", "DO_NOT_SEND"));
                    items.put(item);
                } else if (inventoryMode.get() == 4) {
                    if (kind.equals("pods")) items.put(SnapshotTest.object("missing-health-fields"));
                } else if (kind.equals("pods") || kind.equals("podMetrics") || kind.equals("snapshots")) {
                    inventoryPages.incrementAndGet();
                    int offset = 0;
                    if (query.contains("continue=")) offset = Integer.parseInt(query.substring(query.indexOf("continue=") + 9));
                    for (int i = offset; i < offset + 200; i++) {
                        items.put(kind.equals("pods") ? SnapshotTest.pod("synthetic-" + i, inventoryMode.get() == 1)
                                : SnapshotTest.routine(kind, "synthetic-" + i));
                    }
                    if (offset < (inventoryMode.get() == 3 ? 1000 : 400)) metadata.put("continue", Integer.toString(offset + 200));
                }
                response = new JSONObject().put("metadata", metadata).put("items", items).toString();
            }
            byte[] bytes = response.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            int port = server.getAddress().getPort();
            var client = new Kubernetes(HttpClient.newHttpClient(), URI.create("http://127.0.0.1:" + port), "cluster-token");
            String result = Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                    "inference-key", Path.of("skills"));
            check(result.equals("Status: healthy"), "assessment not returned: " + result);
            String payload = modelPayload.get();
            check(payload.contains("local-model") && payload.contains("restartCount"), "snapshot or model absent");
            check(payload.contains("read-only") && payload.contains("untrusted data"), "safety guidance absent");
            check(!payload.contains("DO_NOT_SEND") && !payload.contains("cluster-token"), "sensitive data leaked");
            incomplete.set(1);
            try {
                Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                        "inference-key", Path.of("skills"));
                throw new AssertionError("Truncated model response accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("incomplete"), "wrong model failure");
            }
            incomplete.set(0);
            inventoryMode.set(1);
            int callsBefore = modelCalls.get();
            String partial = Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                    "inference-key", Path.of("skills"));
            check(inventoryPages.get() == 9, "oversized inventory pagination incomplete");
            check(modelCalls.get() == callsBefore + 1, "oversized routine inventory did not reach model exactly once");
            check(partial.startsWith("Coverage: partial or unknown; overall health is not established."),
                    "healthy model output masked incomplete coverage");
            var request = new JSONObject(modelPayload.get());
            String userMessage = request.getJSONArray("messages").getJSONObject(1).getString("content");
            var snapshot = new JSONObject(userMessage.substring(userMessage.indexOf('\n') + 1));
            check(snapshot.getJSONObject("pods").getJSONObject("summary").getInt("collected") == 600,
                    "paginated collection count lost");
            check(snapshot.getJSONObject("pods").getJSONObject("summary").getInt("omitted") > 0,
                    "omission counts missing from model input");
            inventoryMode.set(2);
            callsBefore = modelCalls.get();
            try {
                Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                        "inference-key", Path.of("skills"));
                throw new AssertionError("all-critical inventory accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("Problem/unknown findings require"), "wrong critical overflow failure");
                check(modelCalls.get() == callsBefore, "model called after critical detail overflow");
            }
            inventoryMode.set(3);
            callsBefore = modelCalls.get();
            try {
                Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                        "inference-key", Path.of("skills"));
                throw new AssertionError("unfinished collection accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("five-page collection limit"), "wrong pagination failure");
                check(modelCalls.get() == callsBefore, "model called after unfinished collection");
            }
            inventoryMode.set(4);
            String unknown = Main.assess(client, "http", "127.0.0.1", Integer.toString(port), "local-model",
                    "inference-key", Path.of("skills"));
            check(unknown.startsWith("Coverage: partial or unknown") && unknown.contains("\"unknown\":1"),
                    "model hid unknown health signals");
            callsBefore = modelCalls.get();
            try {
                LiteLlm.assess(URI.create("http://127.0.0.1:" + port), "local-model", "inference-key",
                        "x".repeat(512_000), "{}");
                throw new AssertionError("oversized full request accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("Model request exceeds"), "wrong request limit failure");
                check(modelCalls.get() == callsBefore, "oversized request reached model");
            }
            inventoryMode.set(0);
            check(client.fetch(new Kubernetes.Resource("nodes", "/pages")).getJSONArray("items").length() == 2
                    && pages.get() == 2, "pagination failed");
            try {
                client.fetch(new Kubernetes.Resource("nodes", "/denied"));
                throw new AssertionError("HTTP failure ignored");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("403") && !expected.getMessage().contains("sensitive"), "unsafe failure");
            }
            try {
                BoundedBody.read(new ByteArrayInputStream(new byte[11]), 10, Duration.ofSeconds(1));
                throw new AssertionError("Oversized body accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("size limit"), "wrong size failure");
            }
            var closed = new CountDownLatch(1);
            InputStream stalled = new InputStream() {
                public int read() {
                    try {
                        closed.await();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                    return -1;
                }
                public void close() { closed.countDown(); }
            };
            try {
                BoundedBody.read(stalled, 10, Duration.ofMillis(50));
                throw new AssertionError("Stalled body accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("timed out") && closed.getCount() == 0, "wrong timeout failure");
            }
            testTls(client);
            System.out.println("Integration tests passed");
        } finally {
            server.stop(0);
        }
    }

    static void testTls(Kubernetes client) throws Exception {
        var tls = tlsServer("build/test-tls.p12");
        var untrusted = tlsServer("build/test-untrusted.p12");
        tls.start();
        untrusted.start();
        try {
            String port = Integer.toString(tls.getAddress().getPort());
            check(Main.assess(client, "https", "localhost", port, "openai/gpt-6-luna", "inference-key",
                    Path.of("skills")).equals("TLS works"), "trusted HTTPS request failed");
            try {
                Main.assess(client, "https", "127.0.0.1", port, "local-model", "inference-key", Path.of("skills"));
                throw new AssertionError("Mismatched TLS hostname accepted");
            } catch (SSLHandshakeException expected) {
                // The certificate is valid only for localhost.
            }
            try {
                Main.assess(client, "https", "localhost", Integer.toString(untrusted.getAddress().getPort()),
                        "local-model", "inference-key", Path.of("skills"));
                throw new AssertionError("Untrusted TLS certificate accepted");
            } catch (SSLHandshakeException expected) {
                // This certificate is not in the test trust store.
            }
            try {
                Main.assess(client, "httpsx", "localhost", port, "local-model", "", Path.of("skills"));
                throw new AssertionError("Unsupported scheme accepted");
            } catch (IllegalArgumentException expected) {
                check(expected.getMessage().contains("LITELLM_SCHEME"), "wrong scheme failure");
            }
        } finally {
            tls.stop(0);
            untrusted.stop(0);
        }
    }

    static HttpsServer tlsServer(String path) throws Exception {
        var store = KeyStore.getInstance("PKCS12");
        try (var input = Files.newInputStream(Path.of(path))) {
            store.load(input, "testonly".toCharArray());
        }
        var keys = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        keys.init(store, "testonly".toCharArray());
        var context = SSLContext.getInstance("TLS");
        context.init(keys.getKeyManagers(), null, null);
        var tls = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        tls.setHttpsConfigurator(new HttpsConfigurator(context));
        tls.createContext("/v1/chat/completions", exchange -> {
            byte[] data = "{\"choices\":[{\"message\":{\"content\":\"TLS works\"},\"finish_reason\":\"stop\"}]}"
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, data.length);
            exchange.getResponseBody().write(data);
            exchange.close();
        });
        return tls;
    }

    static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
