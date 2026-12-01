package com.honeygrid.manager;

import com.google.gson.Gson;
import com.honeygrid.common.SensorHeartbeat;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.SocketException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lightweight UDP server receiving periodic sensor health probes.
 * UDP is intentionally chosen because heartbeats are periodic, small, and loss-tolerant.
 */
public class UdpHeartbeatReceiver implements Runnable {

    private static final Logger LOG = LoggerFactory.getLogger(UdpHeartbeatReceiver.class);

    private final int port;
    private final HoneyGridManagerImpl manager;
    private final Gson gson = new Gson();
    private final AtomicBoolean running = new AtomicBoolean(true);
    private volatile DatagramSocket socket;

    public UdpHeartbeatReceiver(int port, HoneyGridManagerImpl manager) {
        this.port = port;
        this.manager = manager;
    }

    @Override
    public void run() {
        try (DatagramSocket ds = new DatagramSocket(port)) {
            this.socket = ds;
            LOG.info("[UDP] Heartbeat receiver listening on UDP port {}", port);
            byte[] buffer = new byte[4096];

            while (running.get()) {
                DatagramPacket packet = new DatagramPacket(buffer, buffer.length);
                ds.receive(packet);
                String json = new String(packet.getData(), packet.getOffset(), packet.getLength(), StandardCharsets.UTF_8);
                try {
                    SensorHeartbeat hb = gson.fromJson(json, SensorHeartbeat.class);
                    manager.updateFromHeartbeat(hb);
                    LOG.debug("[UDP] Heartbeat from {} (events={}, cpu={})",
                            hb.getSensorId(), hb.getCapturedEvents(), String.format("%.2f", hb.getCpuLoad()));
                } catch (Exception parseEx) {
                    LOG.warn("[UDP] Ignored malformed heartbeat from {}: {}",
                            packet.getAddress().getHostAddress(), parseEx.getMessage());
                }
            }
        } catch (SocketException se) {
            if (running.get()) {
                LOG.error("[UDP] Socket error on port {}: {}", port, se.getMessage());
            }
        } catch (Exception e) {
            LOG.error("[UDP] Unexpected error in heartbeat receiver", e);
        }
    }

    public void stop() {
        running.set(false);
        if (socket != null && !socket.isClosed()) {
            socket.close();
        }
    }
}
