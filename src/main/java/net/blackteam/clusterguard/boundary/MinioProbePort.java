package net.blackteam.clusterguard.boundary;

import java.net.URI;
import java.time.Duration;
import net.blackteam.clusterguard.entity.MinioHealth;

public interface MinioProbePort {
    MinioHealth probe(URI endpoint, Duration timeout);
}
