package net.blackteam.clusterguard.entity;

import java.time.Instant;

public record SuspiciousLog(Instant timestamp, String namespace, String pod, String container,
                            String excerpt, boolean redacted, boolean excerptTruncated) {}
