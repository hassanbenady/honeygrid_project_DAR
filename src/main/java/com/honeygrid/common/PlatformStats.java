package com.honeygrid.common;

import java.io.Serial;
import java.io.Serializable;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Aggregated platform metrics exposed over RMI to the Admin Console and JavaFX Dashboard.
 */
public class PlatformStats implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private final long totalEvents;
    private final long totalAlerts;
    private final int onlineSensors;
    private final int totalSensors;
    private final int blockedIpCount;
    private final Map<String, Long> topAttackers;
    private final Map<String, Long> eventsByService;
    private final Map<String, Long> topCredentials;

    public PlatformStats(
            long totalEvents,
            long totalAlerts,
            int onlineSensors,
            int totalSensors,
            int blockedIpCount,
            Map<String, Long> topAttackers,
            Map<String, Long> eventsByService,
            Map<String, Long> topCredentials) {
        this.totalEvents = totalEvents;
        this.totalAlerts = totalAlerts;
        this.onlineSensors = onlineSensors;
        this.totalSensors = totalSensors;
        this.blockedIpCount = blockedIpCount;
        this.topAttackers = new LinkedHashMap<>(topAttackers);
        this.eventsByService = new LinkedHashMap<>(eventsByService);
        this.topCredentials = new LinkedHashMap<>(topCredentials);
    }

    public long getTotalEvents() { return totalEvents; }
    public long getTotalAlerts() { return totalAlerts; }
    public int getOnlineSensors() { return onlineSensors; }
    public int getTotalSensors() { return totalSensors; }
    public int getBlockedIpCount() { return blockedIpCount; }
    public Map<String, Long> getTopAttackers() { return topAttackers; }
    public Map<String, Long> getEventsByService() { return eventsByService; }
    public Map<String, Long> getTopCredentials() { return topCredentials; }
}
