package net.blackteam.clusterguard.boundary;

import java.util.List;
import net.blackteam.clusterguard.entity.ReportConfig;

public interface MailPort {
    void send(ReportConfig config, List<String> recipients, String subject, String markdown, String html) throws Exception;
}
