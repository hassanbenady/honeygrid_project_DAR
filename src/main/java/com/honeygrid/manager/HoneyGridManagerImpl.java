package com.honeygrid.manager;

import com.honeygrid.common.PlatformStats;
import com.honeygrid.common.SensorHeartbeat;
import com.honeygrid.common.SensorStatus;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.rmi.RemoteException;
import java.rmi.server.RMIClientSocketFactory;
import java.rmi.server.RMIServerSocketFactory;
import java.rmi.server.UnicastRemoteObject;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;

/**
 * Thread-safe RMI server implementation maintaining:
 * - Registered sensors and live UDP heartbeat telemetry
 * - Active attacker IP blocklist
 * - Real-time threat analytics counters
 */
public class HoneyGridManagerImpl extends UnicastRemoteObject implements HoneyGridManager {

    private static final Logger LOG = LoggerFactory.getLogger(HoneyGridManagerImpl.class);
    private static final long HEARTBEAT_TIMEOUT_MS = 10_000L;

    private static final class SensorRecord {
        final String sensorId;
        volatile String serviceType;
        volatile String host;
        volatile int port;
        volatile boolean enabledByAdmin = true;
        volatile boolean tlsEnabled;
        volatile int activeConnections;
        volatile long capturedEvents;
        volatile long blockedConnections;
        volatile double cpuLoad;
        volatile long lastHeartbeatEpochMs;

        SensorRecord(String sensorId, String serviceType, String host, int port, boolean tlsEnabled) {
            this.sensorId = sensorId;
            this.serviceType = serviceType;
            this.host = host;
            this.port = port;
            this.tlsEnabled = tlsEnabled;
            this.lastHeartbeatEpochMs = System.currentTimeMillis();
        }
    }

    private final ConcurrentHashMap<String, SensorRecord> sensors = new ConcurrentHashMap<>();
    private final Set<String> blockedIps = ConcurrentHashMap.newKeySet();

    private final AtomicLong totalEvents = new AtomicLong(0);
    private final AtomicLong totalAlerts = new AtomicLong(0);
    private final ConcurrentHashMap<String, AtomicLong> attackerCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> serviceCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> credentialCounts = new ConcurrentHashMap<>();

    public HoneyGridManagerImpl(int exportPort) throws RemoteException {
        super(exportPort);
    }

    public HoneyGridManagerImpl(int exportPort, RMIClientSocketFactory csf, RMIServerSocketFactory ssf)
            throws RemoteException {
        super(exportPort, csf, ssf);
    }

    /**
     * Called by UdpHeartbeatReceiver whenever a sensor sends a UDP health probe.
     */
    public void updateFromHeartbeat(SensorHeartbeat hb) {
        if (hb == null || hb.getSensorId() == null || hb.getSensorId().isBlank()) {
            return;
        }
        SensorRecord rec = sensors.computeIfAbsent(hb.getSensorId(), id ->
                new SensorRecord(id, hb.getServiceType(), hb.getHost(), hb.getPort(), hb.isTlsEnabled()));

        rec.serviceType = hb.getServiceType();
        rec.host = hb.getHost();
        rec.port = hb.getPort();
        rec.tlsEnabled = hb.isTlsEnabled();
        rec.activeConnections = hb.getActiveConnections();
        rec.capturedEvents = hb.getCapturedEvents();
        rec.blockedConnections = hb.getBlockedConnections();
        rec.cpuLoad = hb.getCpuLoad();
        rec.lastHeartbeatEpochMs = System.currentTimeMillis();
    }

    @Override
    public void registerSensor(String sensorId, String serviceType, String host, int port, boolean tlsEnabled)
            throws RemoteException {
        sensors.compute(sensorId, (id, existing) -> {
            if (existing == null) {
                LOG.info("[RMI] Registered new sensor {} ({}:{}, tls={})", id, serviceType, port, tlsEnabled);
                return new SensorRecord(id, serviceType, host, port, tlsEnabled);
            }
            existing.serviceType = serviceType;
            existing.host = host;
            existing.port = port;
            existing.tlsEnabled = tlsEnabled;
            existing.lastHeartbeatEpochMs = System.currentTimeMillis();
            LOG.info("[RMI] Re-registered sensor {} ({}:{})", id, serviceType, port);
            return existing;
        });
    }

    @Override
    public void unregisterSensor(String sensorId) throws RemoteException {
        SensorRecord removed = sensors.remove(sensorId);
        if (removed != null) {
            LOG.info("[RMI] Unregistered sensor {}", sensorId);
        }
    }

    @Override
    public List<SensorStatus> getSensors() throws RemoteException {
        long now = System.currentTimeMillis();
        List<SensorStatus> result = new ArrayList<>();
        for (SensorRecord rec : sensors.values()) {
            boolean online = (now - rec.lastHeartbeatEpochMs) <= HEARTBEAT_TIMEOUT_MS;
            result.add(new SensorStatus(
                    rec.sensorId,
                    rec.serviceType,
                    rec.host,
                    rec.port,
                    rec.enabledByAdmin,
                    online,
                    rec.tlsEnabled,
                    rec.activeConnections,
                    rec.capturedEvents,
                    rec.blockedConnections,
                    rec.cpuLoad,
                    rec.lastHeartbeatEpochMs
            ));
        }
        result.sort(Comparator.comparing(SensorStatus::getSensorId));
        return result;
    }

    @Override
    public boolean setSensorEnabled(String sensorId, boolean enabled) throws RemoteException {
        SensorRecord rec = sensors.get(sensorId);
        if (rec == null) {
            return false;
        }
        rec.enabledByAdmin = enabled;
        LOG.info("[RMI] Sensor {} admin state changed to {}", sensorId, enabled ? "ACTIVE" : "PAUSED");
        return true;
    }

    @Override
    public boolean isSensorEnabled(String sensorId) throws RemoteException {
        SensorRecord rec = sensors.get(sensorId);
        return rec == null || rec.enabledByAdmin;
    }

    @Override
    public void blockIp(String ipAddress) throws RemoteException {
        if (ipAddress == null || ipAddress.isBlank()) {
            return;
        }
        String normalized = ipAddress.trim();
        if (blockedIps.add(normalized)) {
            LOG.warn("[RMI] ACTIVE RESPONSE: Blocked attacker IP -> {}", normalized);
        }
    }

    @Override
    public void unblockIp(String ipAddress) throws RemoteException {
        if (ipAddress == null || ipAddress.isBlank()) {
            return;
        }
        String normalized = ipAddress.trim();
        if (blockedIps.remove(normalized)) {
            LOG.info("[RMI] Unblocked IP -> {}", normalized);
        }
    }

    @Override
    public boolean isIpBlocked(String ipAddress) throws RemoteException {
        return ipAddress != null && blockedIps.contains(ipAddress.trim());
    }

    @Override
    public Set<String> getBlockedIps() throws RemoteException {
        return new HashSet<>(blockedIps);
    }

    @Override
    public void recordEventSummary(String sourceIp, String serviceType, String credentialPair) throws RemoteException {
        totalEvents.incrementAndGet();
        if (sourceIp != null && !sourceIp.isBlank()) {
            attackerCounts.computeIfAbsent(sourceIp, k -> new AtomicLong(0)).incrementAndGet();
        }
        if (serviceType != null && !serviceType.isBlank()) {
            serviceCounts.computeIfAbsent(serviceType, k -> new AtomicLong(0)).incrementAndGet();
        }
        if (credentialPair != null && !credentialPair.isBlank() && !":".equals(credentialPair)) {
            credentialCounts.computeIfAbsent(credentialPair, k -> new AtomicLong(0)).incrementAndGet();
        }
    }

    @Override
    public void recordAlertSummary() throws RemoteException {
        totalAlerts.incrementAndGet();
    }

    @Override
    public PlatformStats getPlatformStats() throws RemoteException {
        long now = System.currentTimeMillis();
        int onlineCount = (int) sensors.values().stream()
                .filter(s -> (now - s.lastHeartbeatEpochMs) <= HEARTBEAT_TIMEOUT_MS)
                .count();

        return new PlatformStats(
                totalEvents.get(),
                totalAlerts.get(),
                onlineCount,
                sensors.size(),
                blockedIps.size(),
                topN(attackerCounts, 10),
                topN(serviceCounts, 10),
                topN(credentialCounts, 10)
        );
    }

    private Map<String, Long> topN(ConcurrentHashMap<String, AtomicLong> source, int limit) {
        return source.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(limit)
                .collect(Collectors.toMap(
                        Map.Entry::getKey,
                        e -> e.getValue().get(),
                        (a, b) -> a,
                        LinkedHashMap::new
                ));
    }
}
