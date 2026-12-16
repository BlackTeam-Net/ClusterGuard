package net.blackteam.clusterguard.entity;

import java.util.List;

public record LogCollection(int scopedPods, int inspectedPods, int inspectedContainers,
                            int suspiciousRecords, int includedRecords, int omittedPods,
                            int omittedContainers, int omittedRecords, int truncatedRecords,
                            int unparseableRecords, int redactionDrops, int redactedRecords,
                            int podsWithoutContainers, int failedContainers,
                            int oversizedResponses, boolean timedOut,
                            List<SuspiciousLog> excerpts) {

    public LogCollection {
        excerpts = List.copyOf(excerpts);
    }

    public boolean partial() {
        return omittedPods > 0 || omittedContainers > 0 || omittedRecords > 0 || truncatedRecords > 0
        || unparseableRecords > 0 || redactionDrops > 0 || redactedRecords > 0
        || podsWithoutContainers > 0 || failedContainers > 0
        || oversizedResponses > 0 || timedOut;
    }
}
