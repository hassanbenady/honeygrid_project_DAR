package com.honeygrid.analyzer;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.SecurityAlert;
import com.honeygrid.common.ServiceType;
import com.honeygrid.common.Severity;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    @Test
    void triggersBruteForceAfterMoreThanFiveFailedLogins() {
        DetectionEngine engine = new DetectionEngine();
        List<SecurityAlert> raised = new ArrayList<>();

        for (int i = 1; i <= 6; i++) {
            AttackEvent ev = new AttackEvent(
                    "sensor-ssh-1", ServiceType.SSH, "203.0.113.10", 2222,
                    "LOGIN_ATTEMPT", "root", "pass" + i, "SSH auth", false);
            raised.addAll(engine.evaluate(ev));
        }

        assertTrue(raised.stream().anyMatch(a -> "BRUTE_FORCE".equals(a.getRuleName())));
        SecurityAlert bf = raised.stream()
                .filter(a -> "BRUTE_FORCE".equals(a.getRuleName()))
                .findFirst().orElseThrow();
        assertEquals(Severity.HIGH, bf.getSeverity());
    }

    @Test
    void triggersPortScanAcrossThreeDistinctPorts() {
        DetectionEngine engine = new DetectionEngine();
        List<SecurityAlert> raised = new ArrayList<>();

        raised.addAll(engine.evaluate(new AttackEvent(
                "sensor-ssh-1", ServiceType.SSH, "203.0.113.20", 2222, "PORT_PROBE", "", "", "", false)));
        raised.addAll(engine.evaluate(new AttackEvent(
                "sensor-telnet-1", ServiceType.TELNET, "203.0.113.20", 2323, "PORT_PROBE", "", "", "", false)));
        raised.addAll(engine.evaluate(new AttackEvent(
                "sensor-http-1", ServiceType.HTTP, "203.0.113.20", 8080, "HTTP_REQUEST", "", "", "", false)));

        assertTrue(raised.stream().anyMatch(a -> "PORT_SCAN".equals(a.getRuleName())));
    }

    @Test
    void triggersCredentialStuffingAcrossMultipleSensors() {
        DetectionEngine engine = new DetectionEngine();
        List<SecurityAlert> raised = new ArrayList<>();

        raised.addAll(engine.evaluate(new AttackEvent(
                "sensor-ssh-1", ServiceType.SSH, "203.0.113.30", 2222,
                "LOGIN_ATTEMPT", "admin", "LeakedPass!", "ssh", false)));
        raised.addAll(engine.evaluate(new AttackEvent(
                "sensor-http-1", ServiceType.HTTP, "203.0.113.30", 8080,
                "LOGIN_ATTEMPT", "admin", "LeakedPass!", "http", false)));

        assertTrue(raised.stream().anyMatch(a -> "CREDENTIAL_STUFFING".equals(a.getRuleName())));
    }

    @Test
    void escalatesSeverityOnHighAbuseIpDbScore() {
        DetectionEngine engine = new DetectionEngine();
        AttackEvent ev = new AttackEvent(
                "sensor-https-1", ServiceType.HTTPS_TLS, "185.220.101.42", 8443,
                "LOGIN_ATTEMPT", "root", "toor", "https", true);
        ev.setCountry("Germany (DE)");
        ev.setIsp("Tor Exit Node");
        ev.setAbuseScore(96);

        List<SecurityAlert> alerts = engine.evaluate(ev);
        assertFalse(alerts.isEmpty());
        assertTrue(alerts.stream().anyMatch(a ->
                "HIGH_THREAT_INTEL".equals(a.getRuleName()) && a.getSeverity() == Severity.CRITICAL));
    }

    @Test
    void remainsThreadSafeUnderConcurrentLoad() throws Exception {
        DetectionEngine engine = new DetectionEngine();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        List<Callable<Integer>> tasks = new ArrayList<>();

        for (int t = 0; t < 8; t++) {
            final int threadNum = t;
            tasks.add(() -> {
                int alertCount = 0;
                for (int i = 0; i < 50; i++) {
                    AttackEvent ev = new AttackEvent(
                            "sensor-" + (i % 3),
                            ServiceType.SSH,
                            "198.51.100." + threadNum,
                            2222 + (i % 3),
                            "LOGIN_ATTEMPT",
                            "user" + (i % 5),
                            "pass" + i,
                            "concurrent test",
                            false);
                    alertCount += engine.evaluate(ev).size();
                }
                return alertCount;
            });
        }

        List<Future<Integer>> futures = pool.invokeAll(tasks);
        pool.shutdown();

        int totalAlerts = 0;
        for (Future<Integer> f : futures) {
            totalAlerts += f.get();
        }
        assertTrue(totalAlerts >= 8, "Expected at least one alert per attacking IP");
    }
}
