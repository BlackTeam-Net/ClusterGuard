package net.blackteam.clusterguard.entity;

public record MinioHealth(State state, Integer httpStatus, String detail) {
    public enum State { HEALTHY, UNHEALTHY, UNKNOWN }

    public static MinioHealth fromStatus(int status) {
        return status >= 200 && status < 300
                ? new MinioHealth(State.HEALTHY, status, "HTTP " + status)
                : new MinioHealth(State.UNHEALTHY, status, "HTTP " + status);
    }

    public static MinioHealth unknown(String reason) {
        return new MinioHealth(State.UNKNOWN, null, reason);
    }
}
