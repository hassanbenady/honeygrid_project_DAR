package com.honeygrid.common;

import java.io.Serial;
import java.io.Serializable;

/**
 * Lightweight heartbeat payload sent periodically by sensors over UDP DatagramSockets.
 */
public class SensorHeartbeat implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private String sensorId;
    private String serviceType;
    private String host;
    private int port;
    private boolean active;
    private boolean tlsEnabled;
    private int activeConnections;
    private long capturedEvents;
    private long blockedConnections;
    private double cpuLoad;
    private long timestampEpochMs;

    public SensorHeartbeat() {
    }

    public SensorHeartbeat(
            String sensorId,
            String serviceType,
            String host,
            int port,
            boolean active,
            boolean tlsEnabled,
            int activeConnections,
            long capturedEvents,
            long blockedConnections,
            double cpuLoad,
            long timestampEpochMs) {
        this.sensorId = sensorId;
        this.serviceType = serviceType;
        this.host = host;
        this.port = port;
        this.active = active;
        this.tlsEnabled = tlsEnabled;
        this.activeConnections = activeConnections;
        this.capturedEvents = capturedEvents;
        this.blockedConnections = blockedConnections;
        this.cpuLoad = cpuLoad;
        this.timestampEpochMs = timestampEpochMs;
    }

    public String getSensorId() { return sensorId; }
    public String getServiceType() { return serviceType; }
    public String getHost() { return host; }
    public int getPort() { return port; }
    public boolean isActive() { return active; }
    public boolean isTlsEnabled() { return tlsEnabled; }
    public int getActiveConnections() { return activeConnections; }
    public long getCapturedEvents() { return capturedEvents; }
    public long getBlockedConnections() { return blockedConnections; }
    public double getCpuLoad() { return cpuLoad; }
    public long getTimestampEpochMs() { return timestampEpochMs; }
}
