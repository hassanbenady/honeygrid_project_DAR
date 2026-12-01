package com.honeygrid.common;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;

/**
 * Snapshot of a sensor's health and configuration returned by the RMI Manager.
 */
public class SensorStatus implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final String sensorId;
    private final String serviceType;
    private final String host;
    private final int port;
    private final boolean enabledByAdmin;
    private final boolean online;
    private final boolean tlsEnabled;
    private final int activeConnections;
    private final long capturedEvents;
    private final long blockedConnections;
    private final double cpuLoad;
    private final long lastHeartbeatEpochMs;

    public SensorStatus(
            String sensorId,
            String serviceType,
            String host,
            int port,
            boolean enabledByAdmin,
            boolean online,
            boolean tlsEnabled,
            int activeConnections,
            long capturedEvents,
            long blockedConnections,
            double cpuLoad,
            long lastHeartbeatEpochMs) {
        this.sensorId = sensorId;
        this.serviceType = serviceType;
        this.host = host;
        this.port = port;
        this.enabledByAdmin = enabledByAdmin;
        this.online = online;
        this.tlsEnabled = tlsEnabled;
        this.activeConnections = activeConnections;
        this.capturedEvents = capturedEvents;
        this.blockedConnections = blockedConnections;
        this.cpuLoad = cpuLoad;
        this.lastHeartbeatEpochMs = lastHeartbeatEpochMs;
    }

    public String getSensorId() { return sensorId; }
    public String getServiceType() { return serviceType; }
    public String getHost() { return host; }
    public int getPort() { return port; }
    public boolean isEnabledByAdmin() { return enabledByAdmin; }
    public boolean isOnline() { return online; }
    public boolean isTlsEnabled() { return tlsEnabled; }
    public int getActiveConnections() { return activeConnections; }
    public long getCapturedEvents() { return capturedEvents; }
    public long getBlockedConnections() { return blockedConnections; }
    public double getCpuLoad() { return cpuLoad; }
    public long getLastHeartbeatEpochMs() { return lastHeartbeatEpochMs; }

    public String getHealthLabel() {
        return online ? "ONLINE" : "OFFLINE";
    }

    public String getAdminStateLabel() {
        return enabledByAdmin ? "ACTIVE" : "PAUSED";
    }

    public String getLastHeartbeatFormatted() {
        return lastHeartbeatEpochMs == 0 ? "Never" : TIME_FMT.format(Instant.ofEpochMilli(lastHeartbeatEpochMs));
    }

    public String getCpuFormatted() {
        return String.format("%.1f%%", Math.max(0.0, cpuLoad * 100.0));
    }
}
