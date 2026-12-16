package net.blackteam.clusterguard.entity;

import java.net.URI;
import java.util.List;
import java.util.Set;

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

    public ReportConfig {
        logNamespaces = Set.copyOf(logNamespaces);
        reportRecipients = List.copyOf(reportRecipients);
        minioRecipients = List.copyOf(minioRecipients);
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
}
