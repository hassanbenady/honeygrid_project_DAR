package com.honeygrid.sensor;

import com.google.gson.Gson;
import com.honeygrid.common.SensorHeartbeat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.lang.management.ManagementFactory;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;

/**
 * Periodically sends lightweight UDP health probes from a honeypot sensor to the Central Manager.
 */
public class UdpHeartbeatSender implements Runnable {

    private static final Logger LOG = LoggerFactory.getLogger(UdpHeartbeatSender.class);

    private final HoneypotSensor sensor;
    private final String managerUdpHost;
    private final int managerUdpPort;
    private final Gson gson = new Gson();

    public UdpHeartbeatSender(HoneypotSensor sensor, String managerUdpHost, int managerUdpPort) {
        this.sensor = sensor;
        this.managerUdpHost = managerUdpHost;
        this.managerUdpPort = managerUdpPort;
    }

    @Override
    public void run() {
        try (DatagramSocket socket = new DatagramSocket()) {
            double load = ManagementFactory.getOperatingSystemMXBean().getSystemLoadAverage();
            if (load < 0) {
                load = 0.08 + (sensor.getActiveConnections() * 0.03);
            }
            SensorHeartbeat hb = new SensorHeartbeat(
                    sensor.getSensorId(),
                    sensor.getServiceType().name(),
                    sensor.getHostAddress(),
                    sensor.getPort(),
                    sensor.isAdminEnabled(),
                    sensor.isTlsEnabled(),
                    sensor.getActiveConnections(),
                    sensor.getCapturedEventsCount(),
                    sensor.getBlockedConnectionsCount(),
                    Math.min(1.0, load),
                    System.currentTimeMillis()
            );
            byte[] payload = gson.toJson(hb).getBytes(StandardCharsets.UTF_8);
            InetAddress address = InetAddress.getByName(managerUdpHost);
            DatagramPacket packet = new DatagramPacket(payload, payload.length, address, managerUdpPort);
            socket.send(packet);
        } catch (Exception e) {
            LOG.debug("[{}] Failed to send UDP heartbeat to {}:{} ({})",
                    sensor.getSensorId(), managerUdpHost, managerUdpPort, e.getMessage());
        }
    }
}
