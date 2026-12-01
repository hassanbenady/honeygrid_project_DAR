package com.honeygrid.common;

/**
 * Centralized configuration resolver reading JVM system properties first,
 * then environment variables, then safe local defaults.
 */
public final class HoneyGridConfig {

    public static final String RMI_BIND_NAME = "HoneyGridManager";
    public static final String JNDI_CONNECTION_FACTORY = "ConnectionFactory";
    public static final String JNDI_EVENTS_TOPIC = "HoneyGridEvents";
    public static final String JNDI_ALERTS_TOPIC = "HoneyGridAlerts";

    private HoneyGridConfig() {
    }

    public static String get(String propKey, String envKey, String defaultValue) {
        String prop = System.getProperty(propKey);
        if (prop != null && !prop.isBlank()) {
            return prop.trim();
        }
        String env = System.getenv(envKey);
        if (env != null && !env.isBlank()) {
            return env.trim();
        }
        return defaultValue;
    }

    public static int getInt(String propKey, String envKey, int defaultValue) {
        String raw = get(propKey, envKey, String.valueOf(defaultValue));
        try {
            return Integer.parseInt(raw);
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    public static boolean getBool(String propKey, String envKey, boolean defaultValue) {
        String raw = get(propKey, envKey, String.valueOf(defaultValue));
        return Boolean.parseBoolean(raw);
    }

    public static String getBrokerUrl() {
        return get("honeygrid.broker.url", "HONEYGRID_BROKER_URL", "tcp://localhost:61616");
    }

    public static String getRmiHost() {
        return get("honeygrid.rmi.host", "HONEYGRID_RMI_HOST", "localhost");
    }

    public static int getRmiPort() {
        return getInt("honeygrid.rmi.port", "HONEYGRID_RMI_PORT", 1099);
    }

    public static String getUdpHost() {
        return get("honeygrid.udp.host", "HONEYGRID_UDP_HOST", "localhost");
    }

    public static int getUdpPort() {
        return getInt("honeygrid.udp.port", "HONEYGRID_UDP_PORT", 9999);
    }

    public static boolean isLabMode() {
        return getBool("honeygrid.lab.mode", "HONEYGRID_LAB_MODE", true);
    }

    public static boolean isGeoIpEnabled() {
        return getBool("honeygrid.geoip.enabled", "HONEYGRID_GEOIP_ENABLED", true);
    }

    public static String getAbuseIpDbApiKey() {
        return get("honeygrid.abuseipdb.key", "ABUSEIPDB_API_KEY", "");
    }

    public static String getKeystorePath() {
        return get("honeygrid.tls.keystore", "HONEYGRID_TLS_KEYSTORE", "certs/honeygrid.p12");
    }

    public static String getKeystorePassword() {
        return get("honeygrid.tls.password", "HONEYGRID_TLS_PASSWORD", "honeygrid123");
    }

    public static boolean isRmiTlsEnabled() {
        return getBool("honeygrid.rmi.tls", "HONEYGRID_RMI_TLS", false);
    }
}
