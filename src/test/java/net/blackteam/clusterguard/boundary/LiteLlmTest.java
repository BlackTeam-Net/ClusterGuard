package net.blackteam.clusterguard.boundary;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicReference;
import airhacks.zsmith.json.JSONObject;

final class LiteLlmTest {
    private static final String PRIVATE = "synthetic-private-output";

    static void run() throws Exception {
        var response = new AtomicReference<String>();
        var type = new AtomicReference<>("application/json");
        var request = new AtomicReference<String>();
        var server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", exchange -> {
            request.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            if ("delay".equals(response.get())) {
                try { Thread.sleep(1500); } catch (InterruptedException e) { Thread.currentThread().interrupt(); }
            }
            byte[] data = response.get().getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().set("Content-Type", type.get());
            try {
                exchange.sendResponseHeaders(200, data.length);
                exchange.getResponseBody().write(data);
            } catch (java.io.IOException ignored) {
                // The client may have timed out and closed its connection.
            } finally {
                exchange.close();
            }
        });
        server.start();
        try {
            URI endpoint = URI.create("http://127.0.0.1:" + server.getAddress().getPort());
            response.set(json("\"stop\"", "\"complete\"", ""));
            check(assess(endpoint, 4096, 3).equals("complete"), "valid response without usage rejected");
            var payload = new JSONObject(request.get());
            check(payload.getInt("max_tokens") == 321 && !payload.getBoolean("stream"),
                    "request did not preserve token limit and non-streaming mode");
            response.set(json("\"stop\"", "\"complete\"", ",\"usage\":{\"completion_tokens\":321}"));
            check(assess(endpoint, 4096, 3).equals("complete"), "valid response with usage rejected");
            response.set(json("\"length\"", "\"" + PRIVATE + "\"", ",\"usage\":{\"completion_tokens\":321}"));
            expect(endpoint, 4096, 3, "output token limit", "usage reported");
            for (int used : new int[] {8191, 8192, 8193}) {
                response.set(json("\"length\"", "\"" + PRIVATE + "\"",
                        ",\"usage\":{\"completion_tokens\":" + used
                                + ",\"completion_tokens_details\":{\"reasoning_tokens\":8000}}"));
                expect(endpoint, 4096, 3, 8192, "output token limit", "usage reported");
                check(new JSONObject(request.get()).getInt("max_tokens") == 8192,
                        "increased budget not forwarded to LiteLLM");
            }
            response.set(json("\"length\"", "null", ",\"usage\":null"));
            expect(endpoint, 4096, 3, 8192, "output token limit", "usage unavailable");
            response.set(json("\"length\"", "\"\"", ",\"usage\":{\"completion_tokens\":\"unavailable\"}"));
            expect(endpoint, 4096, 3, 8192, "output token limit", "usage unavailable");
            response.set(json("\"stop\"", "\"complete\"", ",\"usage\":{\"completion_tokens\":8191,"
                    + "\"completion_tokens_details\":{\"reasoning_tokens\":8000}}"));
            check(assess(endpoint, 4096, 3, 8192).equals("complete"),
                    "complete reasoning-model response rejected");
            response.set(json("\"max_tokens\"", "\"" + PRIVATE + "\"", ""));
            expect(endpoint, 4096, 3, "output token limit", "usage unavailable");
            response.set(json("\"max_output_tokens\"", "\"" + PRIVATE + "\"", ""));
            expect(endpoint, 4096, 3, "output token limit", "usage unavailable");
            for (String reason : new String[] {"cancelled", "canceled"})
                { response.set(json("\"" + reason + "\"", "\"" + PRIVATE + "\"", "")); expect(endpoint, 4096, 3, "cancelled", null); }
            response.set(json("\"content_filter\"", "\"" + PRIVATE + "\"", ""));
            expect(endpoint, 4096, 3, "content filter", null);
            for (String reason : new String[] {"tool_calls", "function_call"})
                { response.set(json("\"" + reason + "\"", "\"" + PRIVATE + "\"", "")); expect(endpoint, 4096, 3, "tool call", null); }
            response.set(json("null", "\"" + PRIVATE + "\"", ""));
            expect(endpoint, 4096, 3, "finish reason missing", "usage unavailable");
            response.set("{\"choices\":[{\"message\":{\"content\":\"" + PRIVATE + "\"}}]}");
            expect(endpoint, 4096, 3, "finish reason missing", null);
            response.set(json("\"" + PRIVATE + "\"", "\"complete\"", ""));
            expect(endpoint, 4096, 3, "unrecognized finish reason", null);
            response.set(json("\"end_turn\"", "\"complete\"", ""));
            expect(endpoint, 4096, 3, "unrecognized finish reason", null);
            response.set(json("17", "\"complete\"", ""));
            expect(endpoint, 4096, 3, "finish reason missing", null);
            response.set(json("\"stop\"", "\" \"", ""));
            expect(endpoint, 4096, 3, "empty or non-text", "usage unavailable");
            response.set(json("\"stop\"", "null", ""));
            expect(endpoint, 4096, 3, "empty or non-text", null);
            response.set(json("\"stop\"", "{\"text\":\"" + PRIVATE + "\"}", ""));
            expect(endpoint, 4096, 3, "empty or non-text", null);
            response.set("{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"refusal\":\"" + PRIVATE + "\",\"content\":\"complete\"}}]}");
            expect(endpoint, 4096, 3, "refused", null);
            response.set("{\"choices\":[{\"finish_reason\":\"stop\",\"message\":{\"content\":\"" + PRIVATE);
            expect(endpoint, 4096, 3, "malformed, truncated", null);
            response.set(json("\"stop\"", "\"complete\"", "") + " trailing");
            expect(endpoint, 4096, 3, "malformed, truncated", null);
            response.set("{\"object\":\"chat.completion.chunk\",\"choices\":[{\"delta\":{\"content\":\"" + PRIVATE + "\"}}]}");
            expect(endpoint, 4096, 3, "streaming chunk", null);
            response.set("{\"choices\":[{\"finish_reason\":\"stop\",\"delta\":{\"content\":\"" + PRIVATE + "\"}}]}");
            expect(endpoint, 4096, 3, "complete non-streaming message", null);
            response.set("{\"choices\":[]}");
            expect(endpoint, 4096, 3, "exactly one complete choice", null);
            response.set("data: " + PRIVATE + "\n\n");
            type.set("text/event-stream; charset=utf-8");
            expect(endpoint, 4096, 3, "streaming response", null);
            type.set("application/json");
            response.set(json("\"stop\"", "\"" + PRIVATE + "\"", ""));
            expect(endpoint, 16, 3, "MODEL_MAX_RESPONSE_BYTES", null);
            response.set("delay");
            expect(endpoint, 4096, 1, "timed out", "MODEL_TIMEOUT_SECONDS");
            try {
                LiteLlm.parseResponse(new byte[] {(byte) 0xc3, 0x28});
                throw new AssertionError("invalid UTF-8 accepted");
            } catch (IllegalStateException expected) {
                check(expected.getMessage().contains("UTF-8"), "wrong invalid UTF-8 error");
            }
        } finally {
            server.stop(0);
        }
    }

    private static String json(String reason, String content, String extra) {
        return "{\"choices\":[{\"finish_reason\":" + reason + ",\"message\":{\"content\":" + content + "}}]" + extra + "}";
    }

    private static String assess(URI endpoint, int maxBytes, int timeout) throws Exception {
        return assess(endpoint, maxBytes, timeout, 321);
    }

    private static String assess(URI endpoint, int maxBytes, int timeout, int maxTokens) throws Exception {
        return LiteLlm.assess(endpoint, "synthetic-model", "synthetic-key", "prompt", "{}", "",
                maxTokens, 8192, maxBytes, timeout);
    }

    private static void expect(URI endpoint, int maxBytes, int timeout, String expected, String also) throws Exception {
        expect(endpoint, maxBytes, timeout, 321, expected, also);
    }

    private static void expect(URI endpoint, int maxBytes, int timeout, int maxTokens, String expected, String also) throws Exception {
        try {
            assess(endpoint, maxBytes, timeout, maxTokens);
            throw new AssertionError("invalid LiteLLM response accepted");
        } catch (IllegalStateException e) {
            check(e.getMessage().contains(expected) && (also == null || e.getMessage().contains(also)),
                    "unexpected safe failure category");
            check(!e.getMessage().contains(PRIVATE) && !e.getMessage().contains("synthetic-key"),
                    "provider response or credential leaked into error");
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
    }
}
