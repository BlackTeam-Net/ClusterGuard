package net.blackteam.clusterguard.control;

import airhacks.zsmith.json.JSONArray;
import airhacks.zsmith.json.JSONObject;
import net.blackteam.clusterguard.entity.LogCollection;

public final class LogCollectionFormat {
    private LogCollectionFormat() {}

    public static String modelEvidence(LogCollection logs) {
        var array = new JSONArray();
        for (var log : logs.excerpts()) {
            array.put(new JSONObject().put("timestamp", log.timestamp().toString())
                    .put("namespace", log.namespace()).put("pod", log.pod())
                    .put("container", log.container()).put("excerpt", log.excerpt())
                    .put("redacted", log.redacted()).put("excerptTruncated", log.excerptTruncated()));
        }
        return array.toString();
    }

    public static String markdownSummary(LogCollection logs) {
        return "| Metric | Count |\n| --- | ---: |\n"
                + "| Pods in configured namespaces | " + logs.scopedPods() + " |\n"
                + "| Pods inspected | " + logs.inspectedPods() + " |\n"
                + "| Containers inspected | " + logs.inspectedContainers() + " |\n"
                + "| Suspicious timestamped records | " + logs.suspiciousRecords() + " |\n"
                + "| Redacted excerpts selected | " + logs.includedRecords() + " |\n"
                + "| Suspicious records omitted | " + logs.omittedRecords() + " |\n"
                + "| Excerpts truncated to line limit | " + logs.truncatedRecords() + " |\n"
                + "| Unparseable records discarded | " + logs.unparseableRecords() + " |\n"
                + "| Sensitive/opaque records discarded | " + logs.redactionDrops() + " |\n"
                + "| Records with redactions applied | " + logs.redactedRecords() + " |\n"
                + "| Pods without readable container status | " + logs.podsWithoutContainers() + " |\n"
                + "| Failed container reads | " + logs.failedContainers() + " |\n"
                + "| Oversized log responses discarded | " + logs.oversizedResponses() + " |\n"
                + "| Pods omitted by configured limit | " + logs.omittedPods() + " |\n"
                + "| Containers omitted by per-pod limit | " + logs.omittedContainers() + " |\n"
                + "| Collection timed out | " + logs.timedOut() + " |\n";
    }
}
