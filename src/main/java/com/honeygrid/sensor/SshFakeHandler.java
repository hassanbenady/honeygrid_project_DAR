package com.honeygrid.sensor;

import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.ServiceType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

/**
 * Interactive fake SSH login honeypot over TCP.
 * Sends a realistic OpenSSH banner, captures login credentials and shell commands,
 * and checks the dynamic RMI blocklist before processing attacker input.
 */
public class SshFakeHandler implements ProtocolHandler {

    private static final Logger LOG = LoggerFactory.getLogger(SshFakeHandler.class);

    @Override
    public void handle(Socket clientSocket, HoneypotSensor sensor) {
        String realIp = clientSocket.getInetAddress().getHostAddress();
        String sourceIp = realIp;

        try (BufferedReader in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(clientSocket.getOutputStream(), StandardCharsets.UTF_8), true)) {

            clientSocket.setSoTimeout(8000);

            if (sensor.isBlocked(realIp)) {
                sensor.recordBlockedConnection(realIp);
                out.println("Connection refused by HoneyGrid Active Defense.");
                return;
            }

            out.println("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10");
            out.println("Ubuntu 22.04.4 LTS (HoneyGrid Deception Node)");
            out.print("login as: ");
            out.flush();

            String firstLine = in.readLine();
            if (firstLine == null) {
                // Pure port-scan / banner grab (connect + disconnect)
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), ServiceType.SSH, sourceIp, sensor.getPort(),
                        "PORT_PROBE", "", "", "TCP connect/banner grab", sensor.isTlsEnabled()));
                return;
            }

            String username = firstLine.trim();
            // Lab-only simulated source IP header for multi-attacker local demos
            if (HoneyGridConfig.isLabMode() && username.startsWith("SIM_IP:")) {
                sourceIp = username.substring("SIM_IP:".length()).trim();
                if (sensor.isBlocked(sourceIp)) {
                    sensor.recordBlockedConnection(sourceIp);
                    out.println("Access denied: IP blocked by HoneyGrid Manager.");
                    return;
                }
                String next = in.readLine();
                if (next == null) {
                    sensor.publishEvent(new AttackEvent(
                            sensor.getSensorId(), ServiceType.SSH, sourceIp, sensor.getPort(),
                            "PORT_PROBE", "", "", "TCP port scan probe", sensor.isTlsEnabled()));
                    return;
                }
                username = next.trim();
            }

            out.print(username + "@prod-db-01's password: ");
            out.flush();
            String password = in.readLine();
            if (password == null) {
                password = "";
            } else {
                password = password.trim();
            }

            sensor.publishEvent(new AttackEvent(
                    sensor.getSensorId(), ServiceType.SSH, sourceIp, sensor.getPort(),
                    "LOGIN_ATTEMPT", username, password, "SSH auth attempt", sensor.isTlsEnabled()));

            // Let attacker run up to 2 fake commands to capture TTPs before rejecting
            if ("root".equalsIgnoreCase(username) || "admin".equalsIgnoreCase(username)) {
                out.println("Last login: Mon Nov 23 19:42:11 2026 from 10.0.0.5");
                out.print(username + "@prod-db-01:~# ");
                out.flush();

                String cmd = in.readLine();
                if (cmd != null && !cmd.isBlank()) {
                    sensor.publishEvent(new AttackEvent(
                            sensor.getSensorId(), ServiceType.SSH, sourceIp, sensor.getPort(),
                            "COMMAND", username, "", "cmd=" + cmd.trim(), sensor.isTlsEnabled()));
                    out.println("bash: " + cmd.trim() + ": Operation not permitted");
                }
            } else {
                out.println("Permission denied, please try again.");
            }
        } catch (Exception e) {
            LOG.debug("[{}] SSH client session ended ({}): {}", sensor.getSensorId(), sourceIp, e.getMessage());
        }
    }
}
