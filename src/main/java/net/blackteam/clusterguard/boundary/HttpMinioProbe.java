package net.blackteam.clusterguard.boundary;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.io.InputStream;
import net.blackteam.clusterguard.entity.MinioHealth;

public final class HttpMinioProbe implements MinioProbePort {
    private final HttpClient client;

    public HttpMinioProbe() {
        this(HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5))
                .followRedirects(HttpClient.Redirect.NEVER).build());
    }

    HttpMinioProbe(HttpClient client) {
        this.client = client;
    }

    @Override
    public MinioHealth probe(URI endpoint, Duration timeout) {
        try {
            var request = HttpRequest.newBuilder(endpoint).timeout(timeout).GET().build();
            var response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
            try (InputStream ignored = response.body()) {
                return MinioHealth.fromStatus(response.statusCode());
            }
        } catch (java.net.http.HttpTimeoutException e) {
            return MinioHealth.unknown("Health probe timed out");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return MinioHealth.unknown("Health probe interrupted");
        } catch (java.io.IOException e) {
            return MinioHealth.unknown("Health endpoint unavailable");
        }
    }
}
