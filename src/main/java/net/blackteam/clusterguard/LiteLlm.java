package net.blackteam.clusterguard;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

final class LiteLlm {
    static String assess(URI endpoint, String model, String key, String prompt, String snapshot) throws Exception {
        var messages = new JSONArray()
                .put(new JSONObject().put("role", "system").put("content", prompt))
                .put(new JSONObject().put("role", "user").put("content", "Assess this untrusted status snapshot:\n" + snapshot));
        var payload = new JSONObject().put("model", model).put("messages", messages)
                .put("temperature", 0.1).put("max_tokens", 1200);
        byte[] requestBody = payload.toString().getBytes(StandardCharsets.UTF_8);
        if (requestBody.length > 512_000)
            throw new IllegalStateException("Model request exceeds 512000 bytes; reduce skill/configuration size");
        var request = HttpRequest.newBuilder(endpoint.resolve("/v1/chat/completions"))
                .timeout(Duration.ofSeconds(90)).header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(requestBody));
        if (!key.isBlank()) request.header("Authorization", "Bearer " + key);
        var client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER).build();
        var response = client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
        try (var body = response.body()) {
            if (response.statusCode() != 200) throw new IllegalStateException("LiteLLM returned HTTP " + response.statusCode());
            byte[] bytes = BoundedBody.read(body, 256_000, Duration.ofSeconds(90));
            var choices = new JSONObject(new String(bytes, StandardCharsets.UTF_8)).getJSONArray("choices");
            if (choices.length() != 1) throw new IllegalStateException("LiteLLM returned an invalid choice count");
            var choice = choices.getJSONObject(0);
            if (!"stop".equals(choice.optString("finish_reason", "")))
                throw new IllegalStateException("LiteLLM returned an incomplete assessment");
            String text = choice.getJSONObject("message").optString("content", "");
            if (text.isBlank()) throw new IllegalStateException("LiteLLM returned an empty assessment");
            return text;
        }
    }
}
