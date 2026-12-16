package net.blackteam.clusterguard.boundary;

import net.blackteam.clusterguard.entity.LogCollection;
import net.blackteam.clusterguard.entity.ReportConfig;

public interface ClusterReadPort {
    String snapshot(ReportConfig config) throws Exception;
    LogCollection suspiciousLogs(ReportConfig config) throws Exception;
}
