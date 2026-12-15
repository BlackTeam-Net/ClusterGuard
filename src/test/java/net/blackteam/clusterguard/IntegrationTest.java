package net.blackteam.clusterguard;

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

public class IntegrationTest {
    public static void main(String[] args) throws Exception {
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        var modelPayload = new AtomicReference<String>();
        var pages = new AtomicInteger();
        var incomplete = new AtomicInteger();
        server.createContext("/", exchange -> {
            String path = exchange.getRequestURI().getPath();
            String query = exchange.getRequestURI().getRawQuery();
            String response;
            int status = 200;
            if (path.equals("/v1/chat/completions")) {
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
                response = """
                        {"metadata":{},"items":[{"metadata":{"name":"resource","namespace":"default",
                        "annotations":{"private":"DO_NOT_SEND"}},"status":{"phase":"Running",
                        "containerStatuses":[{"name":"app","ready":true,"restartCount":2}]},
                        "message":"DO_NOT_SEND","spec":{"env":"DO_NOT_SEND"}}]}
                        """;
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
            check(result.equals("Status: healthy"), "assessment not returned");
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
