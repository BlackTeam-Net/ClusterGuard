package net.blackteam.clusterguard.entity;

import java.net.URI;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public record ReportConfig(
        URI litellmEndpoint, String model, String apiKey,
        int modelMaxOutputTokens, int modelMaxRequestBytes, int modelMaxResponseBytes, int modelTimeoutSeconds,
        Set<String> logNamespaces, int reportWindowHours, int longhornUtilizationThresholdPercent,
        int maxLogPods, int maxContainersPerPod,
        int maxBytesPerContainer, int maxSuspiciousRecords, int maxSuspiciousBytes,
        int logCollectionTimeoutSeconds, boolean localLogRouteConfirmed,
        URI minioHealthUrl, int minioTimeoutSeconds,
        String smtpHost, int smtpPort, String smtpTlsMode, String smtpUsername, String smtpPassword,
        String smtpFrom, List<String> reportRecipients, List<String> minioRecipients, int smtpTimeoutSeconds,
        int reportMaxBytes, String reportSubjectPrefix, String minioSubjectPrefix) {

    private static final Pattern NAMESPACE = Pattern.compile("[a-z0-9](?:[-a-z0-9]{0,61}[a-z0-9])?");
    private static final Pattern EMAIL = Pattern.compile("[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,63}");
    private static final Pattern HOST = Pattern.compile("[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?");

    public static ReportConfig fromEnvironment(Map<String, String> env) {
        String scheme = required(env, "LITELLM_SCHEME");
        if (!scheme.equals("https") && !scheme.equals("http"))
            throw invalid("LITELLM_SCHEME must be https or http");
        String host = required(env, "LITELLM_HOST");
        if (!HOST.matcher(host).matches()) throw invalid("Invalid LITELLM_HOST");
        int llmPort = integer(env, "LITELLM_PORT", 1, 65535);
        URI endpoint = URI.create(scheme + "://" + host + ":" + llmPort);

        String minioRaw = required(env, "MINIO_HEALTH_URL");
        URI minio;
        try {
            minio = URI.create(minioRaw);
        } catch (IllegalArgumentException e) {
            throw invalid("Invalid MINIO_HEALTH_URL");
        }
        if ((! "http".equals(minio.getScheme()) && !"https".equals(minio.getScheme()))
                || minio.getHost() == null || minio.getUserInfo() != null
                || minio.getQuery() != null || minio.getFragment() != null)
            throw invalid("MINIO_HEALTH_URL must be an HTTP(S) URL without credentials, query, or fragment");

        String smtpHost = required(env, "SMTP_HOST");
        if (!HOST.matcher(smtpHost).matches()) throw invalid("Invalid SMTP_HOST");
        String security = required(env, "SMTP_TLS_MODE");
        if (!security.equals("starttls") && !security.equals("implicit"))
            throw invalid("SMTP_TLS_MODE must be starttls or implicit");
        int smtpPort = integer(env, "SMTP_PORT", 1, 65535);
        if (smtpPort == 465 && !security.equals("implicit"))
            throw invalid("SMTP_TLS_MODE must be implicit for SMTP_PORT 465");
        String username = required(env, "SMTP_USERNAME");
        String password = required(env, "SMTP_PASSWORD");
        if (hasLineBreak(username) || hasLineBreak(password) || username.length() > 256 || password.length() > 256)
            throw invalid("SMTP credentials contain invalid length or control characters");
        String from = address(required(env, "SMTP_FROM"), "SMTP_FROM");
        return new ReportConfig(endpoint, required(env, "LITELLM_MODEL"), required(env, "LITELLM_API_KEY"),
                integer(env, "MODEL_MAX_OUTPUT_TOKENS", 1, 1200),
                integer(env, "MODEL_MAX_REQUEST_BYTES", 1024, 512000),
                integer(env, "MODEL_MAX_RESPONSE_BYTES", 1024, 256000),
                integer(env, "MODEL_TIMEOUT_SECONDS", 10, 180),
                namespaces(required(env, "LOG_NAMESPACE_ALLOWLIST")), integer(env, "REPORT_WINDOW_HOURS", 24, 24),
                integer(env, "LONGHORN_UTILIZATION_THRESHOLD_PERCENT", 1, 100),
                integer(env, "LOG_MAX_PODS", 1, 50), integer(env, "LOG_MAX_CONTAINERS_PER_POD", 1, 10),
                integer(env, "LOG_MAX_BYTES_PER_CONTAINER", 1024, 65536),
                integer(env, "LOG_MAX_SUSPICIOUS_RECORDS", 1, 100),
                integer(env, "LOG_MAX_SUSPICIOUS_BYTES", 1024, 32768),
                integer(env, "LOG_COLLECTION_TIMEOUT_SECONDS", 5, 180),
                bool(env.getOrDefault("LOG_LLM_LOCAL_ROUTE_CONFIRMED", "false"), "LOG_LLM_LOCAL_ROUTE_CONFIRMED"),
                minio, integer(env, "MINIO_TIMEOUT_SECONDS", 1, 20),
                smtpHost, smtpPort, security, username, password, from,
                addresses(required(env, "SMTP_TO"), "SMTP_TO"),
                addresses(required(env, "SMTP_MINIO_TO"), "SMTP_MINIO_TO"),
                integer(env, "SMTP_TIMEOUT_SECONDS", 1, 60),
                integer(env, "REPORT_MAX_BYTES", 1024, 262144),
                subject(required(env, "REPORT_SUBJECT_PREFIX"), "REPORT_SUBJECT_PREFIX"),
                subject(required(env, "MINIO_SUBJECT_PREFIX"), "MINIO_SUBJECT_PREFIX"));
    }

    public List<String> sensitiveValues() {
        return java.util.stream.Stream.concat(
                java.util.stream.Stream.of(apiKey, smtpUsername, smtpPassword, smtpFrom),
                java.util.stream.Stream.concat(reportRecipients.stream(), minioRecipients.stream()))
                .filter(value -> value != null && !value.isEmpty()).distinct().toList();
    }

    public boolean logsInNamespace(String namespace) {
        return logNamespaces.contains("*") || logNamespaces.contains(namespace);
    }

    private static String required(Map<String, String> env, String key) {
        String value = env.get(key);
        if (value == null || value.isBlank()) throw invalid(key + " is required");
        return value.trim();
    }

    private static int integer(Map<String, String> env, String key, int minimum, int maximum) {
        String text = required(env, key);
        try {
            int value = Integer.parseInt(text);
            if (value < minimum || value > maximum) throw invalid(key + " must be between " + minimum + " and " + maximum);
            return value;
        } catch (NumberFormatException e) {
            throw invalid(key + " must be an integer");
        }
    }

    private static boolean bool(String text, String key) {
        if (text.equalsIgnoreCase("true")) return true;
        if (text.equalsIgnoreCase("false")) return false;
        throw invalid(key + " must be true or false");
    }

    private static Set<String> namespaces(String value) {
        var result = Arrays.stream(value.split(",", -1)).map(String::trim).toList();
        if (result.equals(List.of("*"))) return Set.of("*");
        if (result.isEmpty() || result.stream().anyMatch(namespace -> !NAMESPACE.matcher(namespace).matches()))
            throw invalid("LOG_NAMESPACE_ALLOWLIST must be a comma-separated list of Kubernetes namespaces or exactly * for all namespaces");
        return Set.copyOf(result);
    }

    private static List<String> addresses(String value, String key) {
        var result = Arrays.stream(value.split(",", -1)).map(String::trim).toList();
        if (result.isEmpty() || result.size() > 20 || result.stream().anyMatch(address -> !EMAIL.matcher(address).matches()))
            throw invalid(key + " must be a comma-separated list of at most 20 email addresses");
        return List.copyOf(result);
    }

    private static String address(String value, String key) {
        if (value.length() > 254 || !EMAIL.matcher(value).matches() || hasLineBreak(value))
            throw invalid(key + " must be one email address of at most 254 characters");
        return value;
    }

    private static String subject(String value, String key) {
        if (value.length() > 100 || !value.matches("[A-Za-z0-9 _.,:;()\\[\\]-]+"))
            throw invalid(key + " must be at most 100 safe ASCII characters");
        return value;
    }

    private static boolean hasLineBreak(String value) {
        return value.indexOf('\r') >= 0 || value.indexOf('\n') >= 0 || value.indexOf('\0') >= 0;
    }

    private static IllegalArgumentException invalid(String message) {
        return new IllegalArgumentException(message);
    }
}
