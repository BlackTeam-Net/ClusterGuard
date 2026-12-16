package net.blackteam.clusterguard.entity;

public record HealthReport(String markdown, MinioHealth minio) {}
