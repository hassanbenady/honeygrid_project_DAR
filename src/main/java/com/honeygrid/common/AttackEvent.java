package com.honeygrid.common;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

/**
 * Immutable-style serializable domain event published over JMS when a sensor
 * captures attacker activity (connection, login attempt, HTTP POST, or command).
 */
public class AttackEvent implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final String eventId;
    private final long timestampEpochMs;
    private final String sensorId;
    private final ServiceType serviceType;
    private final String sourceIp;
    private final int targetPort;
    private final String eventType; // CONNECTION, LOGIN_ATTEMPT, COMMAND, HTTP_REQUEST, BLOCKED
    private final String username;
    private final String password;
    private final String payload;
    private final boolean tlsEncrypted;

    // Enriched fields (populated by Analyzer or ThreatEnrichmentService)
    private String country = "Unknown";
    private String isp = "Unknown";
    private int abuseScore = 0;
    private Severity severity = Severity.LOW;

    public AttackEvent(
            String sensorId,
            ServiceType serviceType,
            String sourceIp,
            int targetPort,
            String eventType,
            String username,
            String password,
            String payload,
            boolean tlsEncrypted) {
        this.eventId = UUID.randomUUID().toString().substring(0, 8);
        this.timestampEpochMs = System.currentTimeMillis();
        this.sensorId = sensorId;
        this.serviceType = serviceType;
        this.sourceIp = sourceIp;
        this.targetPort = targetPort;
        this.eventType = eventType;
        this.username = username == null ? "" : username;
        this.password = password == null ? "" : password;
        this.payload = payload == null ? "" : payload;
        this.tlsEncrypted = tlsEncrypted;
    }

    public String getEventId() { return eventId; }
    public long getTimestampEpochMs() { return timestampEpochMs; }
    public String getFormattedTime() { return TIME_FMT.format(Instant.ofEpochMilli(timestampEpochMs)); }
    public String getSensorId() { return sensorId; }
    public ServiceType getServiceType() { return serviceType; }
    public String getSourceIp() { return sourceIp; }
    public int getTargetPort() { return targetPort; }
    public String getEventType() { return eventType; }
    public String getUsername() { return username; }
    public String getPassword() { return password; }
    public String getPayload() { return payload; }
    public boolean isTlsEncrypted() { return tlsEncrypted; }

    public String getCountry() { return country; }
    public void setCountry(String country) { this.country = country; }

    public String getIsp() { return isp; }
    public void setIsp(String isp) { this.isp = isp; }

    public int getAbuseScore() { return abuseScore; }
    public void setAbuseScore(int abuseScore) { this.abuseScore = abuseScore; }

    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    public String getCredentialPair() {
        if (!username.isEmpty() || !password.isEmpty()) {
            return username + ":" + password;
        }
        return "";
    }

    public String getDetailsSummary() {
        StringBuilder sb = new StringBuilder();
        if (!username.isEmpty() || !password.isEmpty()) {
            sb.append("creds=").append(username).append(":").append(password);
        }
        if (!payload.isEmpty()) {
            if (!sb.isEmpty()) {
                sb.append(" | ");
            }
            sb.append(payload);
        }
        return sb.isEmpty() ? eventType : sb.toString();
    }

    @Override
    public String toString() {
        return String.format("[%s] %s (%s:%d%s) from %s [%s] %s",
                getFormattedTime(), sensorId, serviceType, targetPort,
                tlsEncrypted ? "/TLS" : "", sourceIp, eventType, getDetailsSummary());
    }
}
