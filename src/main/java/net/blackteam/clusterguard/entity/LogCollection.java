package net.blackteam.clusterguard.entity;

import java.util.List;
import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;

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

    public String modelEvidence() {
        var array = new JSONArray();
        for (var log : excerpts) {
            array.put(new JSONObject().put("timestamp", log.timestamp().toString())
                    .put("namespace", log.namespace()).put("pod", log.pod())
                    .put("container", log.container()).put("excerpt", log.excerpt())
                    .put("redacted", log.redacted()).put("excerptTruncated", log.excerptTruncated()));
        }
        return array.toString();
    }

    public String markdownSummary() {
        return "| Metric | Count |\n| --- | ---: |\n"
                + "| Pods in configured namespaces | " + scopedPods + " |\n"
                + "| Pods inspected | " + inspectedPods + " |\n"
                + "| Containers inspected | " + inspectedContainers + " |\n"
                + "| Suspicious timestamped records | " + suspiciousRecords + " |\n"
                + "| Redacted excerpts selected | " + includedRecords + " |\n"
                + "| Suspicious records omitted | " + omittedRecords + " |\n"
                + "| Excerpts truncated to line limit | " + truncatedRecords + " |\n"
                + "| Unparseable records discarded | " + unparseableRecords + " |\n"
                + "| Sensitive/opaque records discarded | " + redactionDrops + " |\n"
                + "| Records with redactions applied | " + redactedRecords + " |\n"
                + "| Pods without readable container status | " + podsWithoutContainers + " |\n"
                + "| Failed container reads | " + failedContainers + " |\n"
                + "| Oversized log responses discarded | " + oversizedResponses + " |\n"
                + "| Pods omitted by configured limit | " + omittedPods + " |\n"
                + "| Containers omitted by per-pod limit | " + omittedContainers + " |\n"
                + "| Collection timed out | " + timedOut + " |\n";
    }
}
