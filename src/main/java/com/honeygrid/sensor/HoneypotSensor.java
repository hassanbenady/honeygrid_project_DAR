package com.honeygrid.sensor;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.JmsHelper;
import com.honeygrid.common.ServiceType;
import com.honeygrid.common.RmiHelper;
import com.honeygrid.common.TlsContextFactory;
import com.honeygrid.manager.HoneyGridManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.MessageProducer;
import javax.jms.Session;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Multi-threaded TCP/TLS honeypot sensor.
 * - Accepts concurrent attacker connections using a bounded ExecutorService thread pool.
 * - Publishes captured AttackEvent objects to the JMS Topic "honeygrid.events" (via JNDI).
 * - Sends periodic health heartbeats over UDP DatagramSockets.
 * - Synchronizes active state and IP blocklist with the RMI Manager.
 */
public class HoneypotSensor {

    private static final Logger LOG = LoggerFactory.getLogger(HoneypotSensor.class);

    private final String sensorId;
    private final ServiceType serviceType;
    private final int port;
    private final boolean tlsEnabled;
    private final ProtocolHandler protocolHandler;

    private final ExecutorService clientPool = Executors.newFixedThreadPool(16);
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(2);

    private final AtomicBoolean running = new AtomicBoolean(false);
    private final AtomicBoolean adminEnabled = new AtomicBoolean(true);
    private final AtomicInteger activeConnections = new AtomicInteger(0);
    private final AtomicLong capturedEvents = new AtomicLong(0);
    private final AtomicLong blockedConnections = new AtomicLong(0);

    private final Set<String> cachedBlocklist = ConcurrentHashMap.newKeySet();
    private final Object jmsLock = new Object();

    private volatile ServerSocket serverSocket;
    private volatile Connection jmsConnection;
    private volatile Session jmsSession;
    private volatile MessageProducer jmsProducer;
    private volatile HoneyGridManager rmiManager;

    public HoneypotSensor(String sensorId, ServiceType serviceType, int port, boolean tlsEnabled) {
        this.sensorId = sensorId;
        this.serviceType = serviceType;
        this.port = port;
        this.tlsEnabled = tlsEnabled || serviceType == ServiceType.HTTPS_TLS;
        this.protocolHandler = switch (serviceType) {
            case SSH -> new SshFakeHandler();
            case TELNET -> new TelnetFakeHandler();
            case HTTP, HTTPS_TLS -> new HttpFakeHandler();
        };
    }

    public void start() throws Exception {
        running.set(true);

        // 1. Connect to JMS broker via JNDI
        connectJmsWithRetry();

        // 2. Register with RMI Manager (non-fatal if Manager starts slightly later)
        syncWithRmiManager(true);

        // 3. Schedule periodic UDP heartbeats (every 3 seconds)
        scheduler.scheduleAtFixedRate(
                new UdpHeartbeatSender(this, HoneyGridConfig.getUdpHost(), HoneyGridConfig.getUdpPort()),
                0, 3, TimeUnit.SECONDS);

        // 4. Schedule periodic RMI blocklist & enabled-state synchronization (every 2 seconds)
        scheduler.scheduleAtFixedRate(() -> syncWithRmiManager(false), 2, 2, TimeUnit.SECONDS);

        // 5. Open plain TCP or TLS ServerSocket
        if (tlsEnabled) {
            serverSocket = TlsContextFactory.createServerSocketFactory().createServerSocket(port);
            LOG.info("[{}] TLS Honeypot Sensor ({}) listening on secure port {}", sensorId, serviceType, port);
        } else {
            serverSocket = new ServerSocket(port);
            LOG.info("[{}] TCP Honeypot Sensor ({}) listening on port {}", sensorId, serviceType, port);
        }

        while (running.get()) {
            try {
                Socket client = serverSocket.accept();
                if (!adminEnabled.get()) {
                    LOG.info("[{}] Sensor PAUSED by Admin — rejecting connection from {}",
                            sensorId, client.getInetAddress().getHostAddress());
                    client.close();
                    continue;
                }
                clientPool.submit(() -> {
                    activeConnections.incrementAndGet();
                    try (Socket s = client) {
                        protocolHandler.handle(s, this);
                    } catch (Exception e) {
                        LOG.debug("[{}] Client handling error: {}", sensorId, e.getMessage());
                    } finally {
                        activeConnections.decrementAndGet();
                    }
                });
            } catch (Exception e) {
                if (running.get()) {
                    LOG.warn("[{}] Accept error: {}", sensorId, e.getMessage());
                }
            }
        }
    }

    private void connectJmsWithRetry() {
        for (int attempt = 1; attempt <= 10; attempt++) {
            try {
                synchronized (jmsLock) {
                    jmsConnection = JmsHelper.createConnection(null);
                    jmsSession = jmsConnection.createSession(false, Session.AUTO_ACKNOWLEDGE);
                    jmsProducer = JmsHelper.createTopicProducer(jmsSession, HoneyGridConfig.JNDI_EVENTS_TOPIC);
                }
                LOG.info("[{}] Connected to JMS Topic '{}' via JNDI ({})",
                        sensorId, HoneyGridConfig.JNDI_EVENTS_TOPIC, HoneyGridConfig.getBrokerUrl());
                return;
            } catch (Exception e) {
                LOG.warn("[{}] Waiting for JMS broker (attempt {}/10): {}", sensorId, attempt, e.getMessage());
                try {
                    Thread.sleep(2500);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
        LOG.error("[{}] Could not connect to JMS broker at startup; events will retry on publish.", sensorId);
    }

    private void syncWithRmiManager(boolean register) {
        try {
            if (rmiManager == null) {
                rmiManager = RmiHelper.lookupManager();
                rmiManager.registerSensor(sensorId, serviceType.name(), getHostAddress(), port, tlsEnabled);
            } else if (register) {
                rmiManager.registerSensor(sensorId, serviceType.name(), getHostAddress(), port, tlsEnabled);
            }

            boolean enabled = rmiManager.isSensorEnabled(sensorId);
            if (adminEnabled.getAndSet(enabled) != enabled) {
                LOG.info("[{}] Admin state synced via RMI -> {}", sensorId, enabled ? "ACTIVE" : "PAUSED");
            }

            Set<String> remoteBlocked = rmiManager.getBlockedIps();
            cachedBlocklist.clear();
            cachedBlocklist.addAll(remoteBlocked);
        } catch (Exception e) {
            rmiManager = null;
            LOG.debug("[{}] RMI sync deferred: {}", sensorId, e.getMessage());
        }
    }

    public boolean isBlocked(String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        if (cachedBlocklist.contains(ip)) {
            return true;
        }
        HoneyGridManager mgr = rmiManager;
        if (mgr != null) {
            try {
                boolean blocked = mgr.isIpBlocked(ip);
                if (blocked) {
                    cachedBlocklist.add(ip);
                }
                return blocked;
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    public void recordBlockedConnection(String sourceIp) {
        blockedConnections.incrementAndGet();
        LOG.warn("[{}] BLOCKED attacker connection from {}", sensorId, sourceIp);
    }

    public void publishEvent(AttackEvent event) {
        capturedEvents.incrementAndGet();
        LOG.info("[{}] Captured -> {}", sensorId, event);
        synchronized (jmsLock) {
            try {
                if (jmsProducer == null || jmsSession == null) {
                    jmsConnection = JmsHelper.createConnection(null);
                    jmsSession = jmsConnection.createSession(false, Session.AUTO_ACKNOWLEDGE);
                    jmsProducer = JmsHelper.createTopicProducer(jmsSession, HoneyGridConfig.JNDI_EVENTS_TOPIC);
                }
                JmsHelper.publishObject(jmsSession, jmsProducer, event);
            } catch (Exception e) {
                LOG.error("[{}] Failed to publish event over JMS: {}", sensorId, e.getMessage());
                JmsHelper.closeQuietly(jmsSession);
                JmsHelper.closeQuietly(jmsConnection);
                jmsProducer = null;
                jmsSession = null;
                jmsConnection = null;
            }
        }
    }

    public void stop() {
        running.set(false);
        try {
            if (rmiManager != null) {
                rmiManager.unregisterSensor(sensorId);
            }
        } catch (Exception ignored) {
        }
        try {
            if (serverSocket != null && !serverSocket.isClosed()) {
                serverSocket.close();
            }
        } catch (Exception ignored) {
        }
        scheduler.shutdownNow();
        clientPool.shutdownNow();
        synchronized (jmsLock) {
            JmsHelper.closeQuietly(jmsSession);
            JmsHelper.closeQuietly(jmsConnection);
        }
        LOG.info("[{}] Sensor stopped cleanly.", sensorId);
    }

    public String getSensorId() { return sensorId; }
    public ServiceType getServiceType() { return serviceType; }
    public int getPort() { return port; }
    public boolean isTlsEnabled() { return tlsEnabled; }
    public boolean isAdminEnabled() { return adminEnabled.get(); }
    public int getActiveConnections() { return activeConnections.get(); }
    public long getCapturedEventsCount() { return capturedEvents.get(); }
    public long getBlockedConnectionsCount() { return blockedConnections.get(); }

    public String getHostAddress() {
        try {
            return InetAddress.getLocalHost().getHostAddress();
        } catch (Exception e) {
            return "127.0.0.1";
        }
    }
}
