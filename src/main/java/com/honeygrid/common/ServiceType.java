package com.honeygrid.common;

import java.io.Serializable;

/**
 * Emulated honeypot network protocols supported by HoneyGrid sensors.
 */
public enum ServiceType implements Serializable {
    SSH(2222),
    TELNET(2323),
    HTTP(8080),
    HTTPS_TLS(8443);

    private final int defaultPort;

    ServiceType(int defaultPort) {
        this.defaultPort = defaultPort;
    }

    public int getDefaultPort() {
        return defaultPort;
    }

    public static ServiceType fromString(String value) {
        if (value == null) {
            return SSH;
        }
        String normalized = value.trim().toUpperCase().replace("-", "_");
        if ("HTTPS".equals(normalized) || "TLS".equals(normalized)) {
            return HTTPS_TLS;
        }
        return ServiceType.valueOf(normalized);
    }
}
