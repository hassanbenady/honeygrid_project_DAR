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
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;

/**
 * Emulates a vulnerable corporate/router Admin Web Login page over HTTP or HTTPS (TLS).
 * Serves a realistic login page on GET and captures submitted credentials on POST.
 */
public class HttpFakeHandler implements ProtocolHandler {

    private static final Logger LOG = LoggerFactory.getLogger(HttpFakeHandler.class);

    private static final String FAKE_LOGIN_HTML = """
            <!DOCTYPE html>
            <html>
            <head><title>Enterprise Gateway - Admin Login</title></head>
            <body style="font-family:sans-serif;background:#111827;color:#f3f4f6;padding:40px;">
              <h2>Enterprise Gateway Admin Portal</h2>
              <form method="POST" action="/admin/login">
                <label>Username: <input name="username" type="text"/></label><br/><br/>
                <label>Password: <input name="password" type="password"/></label><br/><br/>
                <button type="submit">Sign In</button>
              </form>
            </body>
            </html>
            """;

    @Override
    public void handle(Socket clientSocket, HoneypotSensor sensor) {
        String realIp = clientSocket.getInetAddress().getHostAddress();
        String sourceIp = realIp;
        ServiceType svcType = sensor.isTlsEnabled() ? ServiceType.HTTPS_TLS : ServiceType.HTTP;

        try (BufferedReader in = new BufferedReader(new InputStreamReader(clientSocket.getInputStream(), StandardCharsets.UTF_8));
             PrintWriter out = new PrintWriter(new OutputStreamWriter(clientSocket.getOutputStream(), StandardCharsets.UTF_8), true)) {

            clientSocket.setSoTimeout(8000);

            if (sensor.isBlocked(realIp)) {
                sensor.recordBlockedConnection(realIp);
                writeHttpResponse(out, "403 Forbidden", "<h1>403 Forbidden - Blocked by HoneyGrid</h1>");
                return;
            }

            String requestLine = in.readLine();
            if (requestLine == null || requestLine.isBlank()) {
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), svcType, sourceIp, sensor.getPort(),
                        "PORT_PROBE", "", "", "HTTP/TLS port probe", sensor.isTlsEnabled()));
                return;
            }

            Map<String, String> headers = new HashMap<>();
            String headerLine;
            while ((headerLine = in.readLine()) != null && !headerLine.isEmpty()) {
                int idx = headerLine.indexOf(':');
                if (idx > 0) {
                    headers.put(headerLine.substring(0, idx).trim().toLowerCase(),
                            headerLine.substring(idx + 1).trim());
                }
            }

            if (HoneyGridConfig.isLabMode() && headers.containsKey("x-forwarded-for")) {
                sourceIp = headers.get("x-forwarded-for").split(",")[0].trim();
                if (sensor.isBlocked(sourceIp)) {
                    sensor.recordBlockedConnection(sourceIp);
                    writeHttpResponse(out, "403 Forbidden", "<h1>403 Forbidden - Blocked by HoneyGrid</h1>");
                    return;
                }
            }

            int contentLength = 0;
            if (headers.containsKey("content-length")) {
                try {
                    contentLength = Math.min(4096, Integer.parseInt(headers.get("content-length")));
                } catch (NumberFormatException ignored) {
                }
            }

            String body = "";
            if (contentLength > 0) {
                char[] buf = new char[contentLength];
                int read = in.read(buf, 0, contentLength);
                if (read > 0) {
                    body = new String(buf, 0, read);
                }
            }

            String[] reqParts = requestLine.split("\\s+");
            String method = reqParts.length > 0 ? reqParts[0] : "GET";
            String path = reqParts.length > 1 ? reqParts[1] : "/";
            String userAgent = headers.getOrDefault("user-agent", "unknown");

            if ("POST".equalsIgnoreCase(method)) {
                Map<String, String> form = parseFormBody(body);
                String username = form.getOrDefault("username", form.getOrDefault("user", ""));
                String password = form.getOrDefault("password", form.getOrDefault("pass", ""));
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), svcType, sourceIp, sensor.getPort(),
                        "LOGIN_ATTEMPT", username, password,
                        method + " " + path + " UA=" + userAgent, sensor.isTlsEnabled()));
                writeHttpResponse(out, "401 Unauthorized", "<h3>Invalid credentials</h3>");
            } else {
                sensor.publishEvent(new AttackEvent(
                        sensor.getSensorId(), svcType, sourceIp, sensor.getPort(),
                        "HTTP_REQUEST", "", "",
                        method + " " + path + " UA=" + userAgent, sensor.isTlsEnabled()));
                writeHttpResponse(out, "200 OK", FAKE_LOGIN_HTML);
            }
        } catch (Exception e) {
            LOG.debug("[{}] HTTP/TLS session closed ({}): {}", sensor.getSensorId(), sourceIp, e.getMessage());
        }
    }

    private void writeHttpResponse(PrintWriter out, String status, String htmlBody) {
        byte[] bytes = htmlBody.getBytes(StandardCharsets.UTF_8);
        out.print("HTTP/1.1 " + status + "\r\n");
        out.print("Content-Type: text/html; charset=UTF-8\r\n");
        out.print("Content-Length: " + bytes.length + "\r\n");
        out.print("Server: Apache/2.4.49 (Unix)\r\n");
        out.print("Connection: close\r\n\r\n");
        out.print(htmlBody);
        out.flush();
    }

    private Map<String, String> parseFormBody(String body) {
        Map<String, String> map = new HashMap<>();
        if (body == null || body.isBlank()) {
            return map;
        }
        for (String pair : body.split("&")) {
            String[] kv = pair.split("=", 2);
            if (kv.length == 2) {
                String k = URLDecoder.decode(kv[0], StandardCharsets.UTF_8).trim();
                String v = URLDecoder.decode(kv[1], StandardCharsets.UTF_8).trim();
                map.put(k.toLowerCase(), v);
            }
        }
        return map;
    }
}
