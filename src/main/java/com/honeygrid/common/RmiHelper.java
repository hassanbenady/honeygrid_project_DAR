package com.honeygrid.common;

import com.honeygrid.manager.HoneyGridManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.rmi.ssl.SslRMIClientSocketFactory;
import java.io.File;
import java.rmi.registry.LocateRegistry;
import java.rmi.registry.Registry;

/**
 * Centralizes RMI Registry connection logic with transparent TLS encryption support.
 * When HONEYGRID_RMI_TLS=true (or -Dhoneygrid.rmi.tls=true), configures the PKCS12
 * keystore/truststore automatically and connects via SslRMIClientSocketFactory.
 */
public final class RmiHelper {

    private static final Logger LOG = LoggerFactory.getLogger(RmiHelper.class);

    private RmiHelper() {
    }

    /**
     * Ensures the PKCS12 keystore exists and registers standard JSSE system properties
     * required by SslRMIServerSocketFactory and SslRMIClientSocketFactory.
     */
    public static void configureTlsSystemProperties() throws Exception {
        String path = HoneyGridConfig.getKeystorePath();
        String password = HoneyGridConfig.getKeystorePassword();
        File ksFile = new File(path);
        if (!ksFile.exists()) {
            TlsContextFactory.generateSelfSignedKeystore(ksFile, password);
        }
        String storeType = path.toLowerCase().endsWith(".jks") ? "JKS" : "PKCS12";

        System.setProperty("javax.net.ssl.keyStore", ksFile.getAbsolutePath());
        System.setProperty("javax.net.ssl.keyStorePassword", password);
        System.setProperty("javax.net.ssl.keyStoreType", storeType);

        // In isolated lab mode, trust our own self-signed PKCS12 certificate
        System.setProperty("javax.net.ssl.trustStore", ksFile.getAbsolutePath());
        System.setProperty("javax.net.ssl.trustStorePassword", password);
        System.setProperty("javax.net.ssl.trustStoreType", storeType);

        LOG.info("[RMI-TLS] Configured JSSE keystore/trustStore using {}", ksFile.getAbsolutePath());
    }

    public static HoneyGridManager lookupManager() throws Exception {
        return lookupManager(HoneyGridConfig.getRmiHost(), HoneyGridConfig.getRmiPort(), HoneyGridConfig.isRmiTlsEnabled());
    }

    public static HoneyGridManager lookupManager(String host, int port, boolean useTls) throws Exception {
        Registry registry;
        if (useTls) {
            configureTlsSystemProperties();
            registry = LocateRegistry.getRegistry(host, port, new SslRMIClientSocketFactory());
        } else {
            registry = LocateRegistry.getRegistry(host, port);
        }
        return (HoneyGridManager) registry.lookup(HoneyGridConfig.RMI_BIND_NAME);
    }
}
