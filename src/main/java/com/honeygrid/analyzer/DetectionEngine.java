package com.honeygrid.analyzer;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.SecurityAlert;
import com.honeygrid.common.Severity;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Thread-safe sliding-window threat correlation engine implementing 4 detection rules:
 *  1. BRUTE_FORCE         : > 5 failed logins from one IP within 60s
 *  2. PORT_SCAN           : >= 3 distinct ports probed by one IP within 30s
 *  3. CREDENTIAL_STUFFING : same username:password tried across >= 2 distinct sensors within 120s
 *  4. HIGH_THREAT_INTEL   : AbuseIPDB reputation score >= 50 escalates severity
 */
public class DetectionEngine {

    private static final int BRUTE_FORCE_THRESHOLD = 5;
    private static final long BRUTE_FORCE_WINDOW_MS = 60_000L;

    private static final int PORT_SCAN_DISTINCT_PORTS = 3;
    private static final long PORT_SCAN_WINDOW_MS = 30_000L;

    private static final int CRED_STUFFING_SENSORS = 2;
    private static final long CRED_STUFFING_WINDOW_MS = 120_000L;

    private static final int ABUSE_SCORE_THRESHOLD = 50;
    private static final long ALERT_COOLDOWN_MS = 15_000L;

    private record PortAttempt(long ts, int port, String sensorId) {}
    private record SensorAttempt(long ts, String sensorId, String sourceIp) {}

    private final ConcurrentHashMap<String, Deque<Long>> loginAttemptsByIp = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Deque<PortAttempt>> portAttemptsByIp = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Deque<SensorAttempt>> credAttemptsByPair = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, Long> lastAlertTimestamp = new ConcurrentHashMap<>();

    public List<SecurityAlert> evaluate(AttackEvent event) {
        List<SecurityAlert> alerts = new ArrayList<>();
        long now = event.getTimestampEpochMs();
        String ip = event.getSourceIp();
        boolean highReputationRisk = event.getAbuseScore() >= ABUSE_SCORE_THRESHOLD;

        // Baseline event severity
        if ("COMMAND".equalsIgnoreCase(event.getEventType())) {
            event.setSeverity(Severity.MEDIUM);
        } else if ("LOGIN_ATTEMPT".equalsIgnoreCase(event.getEventType())) {
            event.setSeverity(Severity.LOW);
        }
        if (highReputationRisk) {
            event.setSeverity(event.getSeverity().escalate().escalate());
        }

        // Rule 1: Brute-Force (> 5 failed logins from same IP within 60s)
        if ("LOGIN_ATTEMPT".equalsIgnoreCase(event.getEventType())) {
            Deque<Long> window = loginAttemptsByIp.computeIfAbsent(ip, k -> new ArrayDeque<>());
            int count;
            synchronized (window) {
                window.addLast(now);
                while (!window.isEmpty() && (now - window.peekFirst()) > BRUTE_FORCE_WINDOW_MS) {
                    window.pollFirst();
                }
                count = window.size();
            }
            if (count > BRUTE_FORCE_THRESHOLD && canFire("BRUTE_FORCE:" + ip, now)) {
                Severity sev = highReputationRisk ? Severity.CRITICAL : Severity.HIGH;
                event.setSeverity(sev);
                alerts.add(new SecurityAlert(
                        "BRUTE_FORCE",
                        sev,
                        ip,
                        event.getSensorId(),
                        String.format("%d failed logins from %s in 60s (last=%s:%s)",
                                count, ip, event.getUsername(), event.getPassword()),
                        event.getCountry(),
                        event.getAbuseScore(),
                        "Block IP via RMI Manager"
                ));
            }
        }

        // Rule 2: Port Scan (>= 3 distinct ports probed from same IP within 30s)
        Deque<PortAttempt> portWindow = portAttemptsByIp.computeIfAbsent(ip, k -> new ArrayDeque<>());
        Set<Integer> distinctPorts = new HashSet<>();
        Set<String> touchedSensors = new HashSet<>();
        synchronized (portWindow) {
            portWindow.addLast(new PortAttempt(now, event.getTargetPort(), event.getSensorId()));
            while (!portWindow.isEmpty() && (now - portWindow.peekFirst().ts()) > PORT_SCAN_WINDOW_MS) {
                portWindow.pollFirst();
            }
            for (PortAttempt pa : portWindow) {
                distinctPorts.add(pa.port());
                touchedSensors.add(pa.sensorId());
            }
        }
        if (distinctPorts.size() >= PORT_SCAN_DISTINCT_PORTS && canFire("PORT_SCAN:" + ip, now)) {
            Severity sev = highReputationRisk ? Severity.CRITICAL : Severity.HIGH;
            event.setSeverity(sev);
            alerts.add(new SecurityAlert(
                    "PORT_SCAN",
                    sev,
                    ip,
                    String.join(", ", touchedSensors),
                    String.format("Probed %d distinct ports (%s) within 30s", distinctPorts.size(), distinctPorts),
                    event.getCountry(),
                    event.getAbuseScore(),
                    "Block scanner IP via RMI Manager"
            ));
        }

        // Rule 3: Credential Stuffing (same username:password tried across >= 2 distinct sensors within 120s)
        String credPair = event.getCredentialPair();
        if (!credPair.isEmpty() && !":".equals(credPair)) {
            Deque<SensorAttempt> credWindow = credAttemptsByPair.computeIfAbsent(credPair, k -> new ArrayDeque<>());
            Set<String> sensorsSeen = new HashSet<>();
            synchronized (credWindow) {
                credWindow.addLast(new SensorAttempt(now, event.getSensorId(), ip));
                while (!credWindow.isEmpty() && (now - credWindow.peekFirst().ts()) > CRED_STUFFING_WINDOW_MS) {
                    credWindow.pollFirst();
                }
                for (SensorAttempt sa : credWindow) {
                    sensorsSeen.add(sa.sensorId());
                }
            }
            if (sensorsSeen.size() >= CRED_STUFFING_SENSORS && canFire("CRED_STUFFING:" + credPair, now)) {
                Severity sev = highReputationRisk ? Severity.CRITICAL : Severity.HIGH;
                event.setSeverity(sev);
                alerts.add(new SecurityAlert(
                        "CREDENTIAL_STUFFING",
                        sev,
                        ip,
                        String.join(", ", sensorsSeen),
                        String.format("Credentials '%s' replayed across %d sensors (%s)",
                                credPair, sensorsSeen.size(), String.join(", ", sensorsSeen)),
                        event.getCountry(),
                        event.getAbuseScore(),
                        "Block IP and audit compromised credentials"
                ));
            }
        }

        // Rule 4: Threat-Intel Reputation Escalation (AbuseIPDB score >= 50)
        if (highReputationRisk && canFire("THREAT_INTEL:" + ip, now)) {
            Severity sev = event.getAbuseScore() >= 80 ? Severity.CRITICAL : Severity.HIGH;
            event.setSeverity(sev);
            alerts.add(new SecurityAlert(
                    "HIGH_THREAT_INTEL",
                    sev,
                    ip,
                    event.getSensorId(),
                    String.format("Known malicious IP (%s, %s) with AbuseIPDB score %d/100 targeted %s",
                            event.getCountry(), event.getIsp(), event.getAbuseScore(), event.getServiceType()),
                    event.getCountry(),
                    event.getAbuseScore(),
                    "Immediate IP block recommended"
            ));
        }

        return alerts;
    }

    private boolean canFire(String key, long now) {
        Long last = lastAlertTimestamp.get(key);
        if (last != null && (now - last) < ALERT_COOLDOWN_MS) {
            return false;
        }
        lastAlertTimestamp.put(key, now);
        return true;
    }
}
