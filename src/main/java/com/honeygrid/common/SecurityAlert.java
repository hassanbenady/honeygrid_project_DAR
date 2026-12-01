package com.honeygrid.common;

import java.io.Serial;
import java.io.Serializable;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.UUID;

/**
 * Correlated security alert produced by the Analyzer detection engine
 * and broadcast via the JMS "honeygrid.alerts" topic.
 */
public class SecurityAlert implements Serializable {

    @Serial
    private static final long serialVersionUID = 1L;

    private static final DateTimeFormatter TIME_FMT =
            DateTimeFormatter.ofPattern("HH:mm:ss").withZone(ZoneId.systemDefault());

    private final String alertId;
    private final long timestampEpochMs;
    private final String ruleName;
    private final Severity severity;
    private final String sourceIp;
    private final String affectedSensors;
    private final String summary;
    private final String country;
    private final int abuseScore;
    private final String recommendedAction;

    public SecurityAlert(
            String ruleName,
            Severity severity,
            String sourceIp,
            String affectedSensors,
            String summary,
            String country,
            int abuseScore,
            String recommendedAction) {
        this.alertId = "ALT-" + UUID.randomUUID().toString().substring(0, 6).toUpperCase();
        this.timestampEpochMs = System.currentTimeMillis();
        this.ruleName = ruleName;
        this.severity = severity;
        this.sourceIp = sourceIp;
        this.affectedSensors = affectedSensors;
        this.summary = summary;
        this.country = country == null ? "Unknown" : country;
        this.abuseScore = abuseScore;
        this.recommendedAction = recommendedAction;
    }

    public String getAlertId() { return alertId; }
    public long getTimestampEpochMs() { return timestampEpochMs; }
    public String getFormattedTime() { return TIME_FMT.format(Instant.ofEpochMilli(timestampEpochMs)); }
    public String getRuleName() { return ruleName; }
    public Severity getSeverity() { return severity; }
    public String getSourceIp() { return sourceIp; }
    public String getAffectedSensors() { return affectedSensors; }
    public String getSummary() { return summary; }
    public String getCountry() { return country; }
    public int getAbuseScore() { return abuseScore; }
    public String getRecommendedAction() { return recommendedAction; }

    @Override
    public String toString() {
        return String.format("[%s] [%s] %s | IP=%s (%s, abuse=%d) | Sensors=%s | %s",
                getFormattedTime(), severity, ruleName, sourceIp, country, abuseScore, affectedSensors, summary);
    }
}
