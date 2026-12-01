package com.honeygrid.analyzer;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.JmsHelper;
import com.honeygrid.common.RmiHelper;
import com.honeygrid.common.SecurityAlert;
import com.honeygrid.common.Severity;
import com.honeygrid.manager.HoneyGridManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.MessageConsumer;
import javax.jms.MessageProducer;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import java.util.List;

/**
 * Real-time Threat Analyzer subscribing to JMS Topic "honeygrid.events" (via JNDI),
 * enriching IPs via GeoIP/AbuseIPDB, evaluating correlation rules, and publishing
 * SecurityAlert objects to JMS Topic "honeygrid.alerts".
 *
 * Optional flag: --auto-block (automatically blocks CRITICAL attackers over RMI).
 * Optional flag: --durable    (creates a JMS durable subscription so offline events are retained).
 */
public class AnalyzerMain {

    private static final Logger LOG = LoggerFactory.getLogger(AnalyzerMain.class);

    public static void main(String[] args) throws Exception {
        boolean autoBlock = HoneyGridConfig.getBool("honeygrid.analyzer.autoblock", "HONEYGRID_AUTO_BLOCK", false);
        boolean durable = HoneyGridConfig.getBool("honeygrid.jms.durable", "HONEYGRID_JMS_DURABLE", false);

        for (String arg : args) {
            if ("--auto-block".equalsIgnoreCase(arg)) autoBlock = true;
            if ("--durable".equalsIgnoreCase(arg)) durable = true;
        }

        ThreatEnrichmentService enrichment = new ThreatEnrichmentService();
        DetectionEngine engine = new DetectionEngine();

        LOG.info("Starting HoneyGrid Threat Analyzer (autoBlock={}, durableJms={})", autoBlock, durable);

        Connection connection = connectWithRetry(durable ? "honeygrid-analyzer-durable" : null);
        Session subSession = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
        Session pubSession = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);

        MessageConsumer eventsConsumer = JmsHelper.createTopicSubscriber(
                subSession,
                HoneyGridConfig.JNDI_EVENTS_TOPIC,
                durable ? "analyzer-events-sub" : null
        );
        MessageProducer alertsProducer = JmsHelper.createTopicProducer(
                pubSession,
                HoneyGridConfig.JNDI_ALERTS_TOPIC
        );

        final boolean autoBlockFinal = autoBlock;
        eventsConsumer.setMessageListener(message -> {
            try {
                if (!(message instanceof ObjectMessage om) || !(om.getObject() instanceof AttackEvent event)) {
                    return;
                }
                enrichment.enrich(event);
                List<SecurityAlert> alerts = engine.evaluate(event);

                LOG.info("[ANALYZER] Event {} from {} ({}, abuse={}) -> {} alert(s)",
                        event.getEventId(), event.getSourceIp(), event.getCountry(),
                        event.getAbuseScore(), alerts.size());

                for (SecurityAlert alert : alerts) {
                    synchronized (pubSession) {
                        JmsHelper.publishObject(pubSession, alertsProducer, alert);
                    }
                    LOG.warn("[ALERT RAISED] {}", alert);

                    if (autoBlockFinal && alert.getSeverity() == Severity.CRITICAL) {
                        autoBlockIpOverRmi(alert.getSourceIp());
                    }
                }
            } catch (Exception e) {
                LOG.error("Error analyzing incoming JMS event", e);
            }
        });

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("Shutting down HoneyGrid Analyzer...");
            JmsHelper.closeQuietly(subSession);
            JmsHelper.closeQuietly(pubSession);
            JmsHelper.closeQuietly(connection);
        }));

        LOG.info("HoneyGrid Analyzer is listening on JMS topic '{}' via JNDI.", HoneyGridConfig.JNDI_EVENTS_TOPIC);
        Thread.currentThread().join();
    }

    private static Connection connectWithRetry(String clientId) throws InterruptedException {
        while (true) {
            try {
                return JmsHelper.createConnection(clientId);
            } catch (Exception e) {
                LOG.warn("Waiting for ActiveMQ broker ({})... retrying in 3s", e.getMessage());
                Thread.sleep(3000);
            }
        }
    }

    private static void autoBlockIpOverRmi(String ip) {
        try {
            HoneyGridManager manager = RmiHelper.lookupManager();
            manager.blockIp(ip);
            LOG.warn("[AUTO-BLOCK] Blocked CRITICAL attacker {} via RMI.", ip);
        } catch (Exception e) {
            LOG.warn("[AUTO-BLOCK] Could not contact RMI Manager to block {}: {}", ip, e.getMessage());
        }
    }
}
