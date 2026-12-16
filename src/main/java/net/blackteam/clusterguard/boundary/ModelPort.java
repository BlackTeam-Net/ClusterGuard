package net.blackteam.clusterguard.boundary;

import java.net.URI;

public interface ModelPort {
    String assess(URI endpoint, String model, String apiKey, String prompt, String snapshot, String suspiciousLogs)
            throws Exception;
}
