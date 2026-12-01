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
 * Emulates an embedded IoT/Router BusyBox Telnet interface to trap botnet credential attacks.
 */
public class TelnetFakeHandler implements ProtocolHandler {

    private static final Logger LOG = LoggerFactory.getLogger(TelnetFakeHandler.class);

    @Override
    public void handle(Socket clientSocket, HoneypotSensor sensor) {
        String realIp = clientSocket.getInetAddress().getHostAddress();
        String sourceIp = realIp;

        try (BufferedReader in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(clientSocket.getOutputStream(), StandardCharsets.UTF_8), true)) {

            clientSocket.setSoTimeout(8000);

            if (sensor.isBlocked(realIp)) {
                sensor.recordBlockedConnection(realIp);
                out.println("Blocked by HoneyGrid.");
                return;
            }

            out.println("BusyBox v1.35.0 (Embedded RouterOS) built-in shell");
            out.print("router login: ");
            out.flush();

            String firstLine = in.readLine();
            if (firstLine == null) {
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), ServiceType.TELNET, sourceIp, sensor.getPort(),
                        "PORT_PROBE", "", "", "Telnet port probe", sensor.isTlsEnabled()));
                return;
            }

            String username = firstLine.trim();
            if (HoneyGridConfig.isLabMode() && username.startsWith("SIM_IP:")) {
                sourceIp = username.substring("SIM_IP:".length()).trim();
                if (sensor.isBlocked(sourceIp)) {
                    sensor.recordBlockedConnection(sourceIp);
                    out.println("Connection dropped: IP blocked.");
                    return;
                }
                String next = in.readLine();
                if (next == null) {
                    sensor.publishEvent(new AttackEvent(
                            sensor.getSensorId(), ServiceType.TELNET, sourceIp, sensor.getPort(),
                            "PORT_PROBE", "", "", "Telnet port scan probe", sensor.isTlsEnabled()));
                    return;
                }
                username = next.trim();
            }

            out.print("Password: ");
            out.flush();
            String password = in.readLine();
            password = password == null ? "" : password.trim();

            sensor.publishEvent(new AttackEvent(
                    sensor.getSensorId(), ServiceType.TELNET, sourceIp, sensor.getPort(),
                    "LOGIN_ATTEMPT", username, password, "Telnet login attempt", sensor.isTlsEnabled()));

            out.println("# ");
            String cmd = in.readLine();
            if (cmd != null && !cmd.isBlank()) {
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), ServiceType.TELNET, sourceIp, sensor.getPort(),
                        "COMMAND", username, "", "telnet-cmd=" + cmd.trim(), sensor.isTlsEnabled()));
            }
            out.println("Login incorrect");
        } catch (Exception e) {
            LOG.debug("[{}] Telnet session closed ({}): {}", sensor.getSensorId(), sourceIp, e.getMessage());
        }
    }
}
