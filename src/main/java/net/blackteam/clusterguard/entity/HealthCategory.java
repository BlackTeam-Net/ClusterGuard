package net.blackteam.clusterguard.entity;

public enum HealthCategory {
    NODES("nodes"),
    PODS("pods"),
    WARNING_EVENTS("warningEvents"),
    NODE_METRICS("nodeMetrics"),
    POD_METRICS("podMetrics"),
    APPLICATIONS("applications"),
    VOLUMES("volumes"),
    SNAPSHOTS("snapshots"),
    BACKUPS("backups");

    private final String key;

    HealthCategory(String key) {
        this.key = key;
    }

    public String key() {
        return key;
    }
}
