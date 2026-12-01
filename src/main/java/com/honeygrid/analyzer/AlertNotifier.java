package com.honeygrid.analyzer;

import com.google.gson.Gson;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.JmsHelper;
import com.honeygrid.common.SecurityAlert;
import com.honeygrid.common.Severity;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.MessageConsumer;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;

/**
 * Independent JMS subscriber on "honeygrid.alerts" (via JNDI) demonstrating
 * true 1-to-N publish/subscribe decoupling: persists alerts simultaneously to
 * a human-readable audit log (logs/critical-alerts.log) and SIEM-ready JSONL (logs/alerts.jsonl).
 */
public class AlertNotifier {

    private static final Logger LOG = LoggerFactory.getLogger(AlertNotifier.class);
    private static final Path ALERT_LOG_FILE = Path.of("logs", "critical-alerts.log");
    private static final Path ALERT_JSONL_FILE = Path.of("logs", "alerts.jsonl");
    private static final Gson GSON = new Gson();

    public static void main(String[] args) throws Exception {
        Files.createDirectories(ALERT_LOG_FILE.getParent());
        LOG.info("Starting HoneyGrid Alert Notifier (text={} | jsonl={})",
                ALERT_LOG_FILE.toAbsolutePath(), ALERT_JSONL_FILE.toAbsolutePath());

        Connection connection = connectWithRetry();
        Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
        MessageConsumer consumer = JmsHelper.createTopicSubscriber(
                session, HoneyGridConfig.JNDI_ALERTS_TOPIC, null);

        consumer.setMessageListener(msg -> {
            try {
                if (msg instanceof ObjectMessage om && om.getObject() instanceof SecurityAlert alert) {
                    String line = String.format("%s | %s | %s | IP=%s | Country=%s | Abuse=%d | %s%n",
                            Instant.ofEpochMilli(alert.getTimestampEpochMs()),
                            alert.getSeverity(),
                            alert.getRuleName(),
                            alert.getSourceIp(),
                            alert.getCountry(),
                            alert.getAbuseScore(),
                            alert.getSummary());

                    appendFile(ALERT_JSONL_FILE, GSON.toJson(alert) + System.lineSeparator());
                    if (alert.getSeverity() == Severity.CRITICAL || alert.getSeverity() == Severity.HIGH) {
                        LOG.warn("[NOTIFIER -> EMAIL/AUDIT] {}", alert);
                        appendFile(ALERT_LOG_FILE, line);
                    } else {
                        LOG.info("[NOTIFIER] {}", alert);
                    }
                }
            } catch (Exception e) {
                LOG.error("Notifier processing error: {}", e.getMessage());
            }
        });

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            JmsHelper.closeQuietly(session);
            JmsHelper.closeQuietly(connection);
        }));

        LOG.info("HoneyGrid Alert Notifier is RUNNING.");
        Thread.currentThread().join();
    }

    private static synchronized void appendFile(Path path, String content) {
        try {
            Files.writeString(path, content, StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            LOG.error("Failed writing {}: {}", path, e.getMessage());
        }
    }

    private static Connection connectWithRetry() throws InterruptedException {
        while (true) {
            try {
                return JmsHelper.createConnection(null);
            } catch (Exception e) {
                LOG.warn("Notifier waiting for ActiveMQ broker ({})... retrying in 3s", e.getMessage());
                Thread.sleep(3000);
            }
        }
    }
}
