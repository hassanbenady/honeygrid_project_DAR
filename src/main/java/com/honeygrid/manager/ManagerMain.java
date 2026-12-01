package com.honeygrid.manager;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.JmsHelper;
import com.honeygrid.common.RmiHelper;
import com.honeygrid.common.SecurityAlert;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.MessageConsumer;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import javax.rmi.ssl.SslRMIClientSocketFactory;
import javax.rmi.ssl.SslRMIServerSocketFactory;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;

/**
 * Entry point for the HoneyGrid Central Manager:
 * 1. Starts the Java RMI Registry and exports HoneyGridManager (with optional TLS).
 * 2. Starts the UDP Heartbeat Receiver for sensor health monitoring.
 * 3. Subscribes to JMS topics (via JNDI) to keep aggregated platform stats synchronized.
 */
public class ManagerMain {

    private static final Logger LOG = LoggerFactory.getLogger(ManagerMain.class);

    public static void main(String[] args) throws Exception {
        int rmiPort = HoneyGridConfig.getRmiPort();
        int rmiObjectPort = HoneyGridConfig.getInt("honeygrid.rmi.object.port", "HONEYGRID_RMI_OBJECT_PORT", 1100);
        int udpPort = HoneyGridConfig.getUdpPort();
        boolean useTls = HoneyGridConfig.isRmiTlsEnabled();

        for (String arg : args) {
            if ("--tls".equalsIgnoreCase(arg)) {
                useTls = true;
            }
        }

        String publicHost = HoneyGridConfig.get("java.rmi.server.hostname", "HONEYGRID_RMI_PUBLIC_HOST", "");
        if (!publicHost.isBlank()) {
            System.setProperty("java.rmi.server.hostname", publicHost);
        }

        HoneyGridManagerImpl manager;
        Registry registry;

        if (useTls) {
            RmiHelper.configureTlsSystemProperties();
            LOG.info("[RMI] Starting TLS-encrypted RMI Registry & Manager...");
            SslRMIClientSocketFactory csf = new SslRMIClientSocketFactory();
            SslRMIServerSocketFactory ssf = new SslRMIServerSocketFactory();
            registry = LocateRegistry.createRegistry(rmiPort, csf, ssf);
            manager = new HoneyGridManagerImpl(rmiObjectPort, csf, ssf);
        } else {
            registry = LocateRegistry.createRegistry(rmiPort);
            manager = new HoneyGridManagerImpl(rmiObjectPort);
        }

        registry.rebind(HoneyGridConfig.RMI_BIND_NAME, manager);
        LOG.info("[RMI] HoneyGridManager bound on port {} (objectPort={}, tls={})", rmiPort, rmiObjectPort, useTls);

        // Start UDP Heartbeat Listener
        UdpHeartbeatReceiver udpReceiver = new UdpHeartbeatReceiver(udpPort, manager);
        Thread udpThread = new Thread(udpReceiver, "udp-heartbeat-receiver");
        udpThread.setDaemon(true);
        udpThread.start();

        // Background JMS listener to maintain live platform stats on the Manager
        Thread jmsStatsThread = new Thread(() -> attachJmsStatsListener(manager), "manager-jms-stats");
        jmsStatsThread.setDaemon(true);
        jmsStatsThread.start();

        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            LOG.info("Shutting down HoneyGrid Manager...");
            udpReceiver.stop();
        }));

        LOG.info("HoneyGrid Manager is RUNNING. Press Ctrl+C to stop.");
        Thread.currentThread().join();
    }

    private static void attachJmsStatsListener(HoneyGridManagerImpl manager) {
        while (!Thread.currentThread().isInterrupted()) {
            Connection conn = null;
            Session session = null;
            try {
                conn = JmsHelper.createConnection("honeygrid-manager-stats");
                session = conn.createSession(false, Session.AUTO_ACKNOWLEDGE);
                MessageConsumer eventsConsumer = JmsHelper.createTopicSubscriber(
                        session, HoneyGridConfig.JNDI_EVENTS_TOPIC, null);
                MessageConsumer alertsConsumer = JmsHelper.createTopicSubscriber(
                        session, HoneyGridConfig.JNDI_ALERTS_TOPIC, null);

                eventsConsumer.setMessageListener(msg -> {
                    try {
                        if (msg instanceof ObjectMessage om && om.getObject() instanceof AttackEvent ev) {
                            manager.recordEventSummary(
                                    ev.getSourceIp(),
                                    ev.getServiceType().name(),
                                    ev.getCredentialPair()
                            );
                        }
                    } catch (Exception e) {
                        LOG.debug("Stats listener event error: {}", e.getMessage());
                    }
                });

                alertsConsumer.setMessageListener(msg -> {
                    try {
                        if (msg instanceof ObjectMessage om && om.getObject() instanceof SecurityAlert) {
                            manager.recordAlertSummary();
                        }
                    } catch (Exception e) {
                        LOG.debug("Stats listener alert error: {}", e.getMessage());
                    }
                });

                LOG.info("[JMS] Manager connected to ActiveMQ broker at {} for live metrics.",
                        HoneyGridConfig.getBrokerUrl());
                Thread.sleep(Long.MAX_VALUE);
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                LOG.warn("[JMS] Manager waiting for ActiveMQ broker ({})... retrying in 4s", e.getMessage());
                JmsHelper.closeQuietly(session);
                JmsHelper.closeQuietly(conn);
                try {
                    Thread.sleep(4000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }
}
