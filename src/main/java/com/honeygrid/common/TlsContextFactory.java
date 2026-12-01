package com.honeygrid.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.io.File;
import java.io.FileInputStream;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;

/**
 * Loads PKCS12/JKS keystores for TLS-encrypted honeypot sensors (HTTPS_TLS)
 * and provides a lab-mode trust-all client SSLSocketFactory for the Attack Simulator.
 */
public final class TlsContextFactory {

    private static final Logger LOG = LoggerFactory.getLogger(TlsContextFactory.class);

    private TlsContextFactory() {
    }

    public static SSLServerSocketFactory createServerSocketFactory() throws Exception {
        String path = HoneyGridConfig.getKeystorePath();
        String password = HoneyGridConfig.getKeystorePassword();
        File ksFile = new File(path);
        if (!ksFile.exists()) {
            generateSelfSignedKeystore(ksFile, password);
        }

        String storeType = path.toLowerCase().endsWith(".jks") ? "JKS" : "PKCS12";
        KeyStore keyStore = KeyStore.getInstance(storeType);
        try (FileInputStream fis = new FileInputStream(ksFile)) {
            keyStore.load(fis, password.toCharArray());
        }

        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, password.toCharArray());

        SSLContext sslContext = SSLContext.getInstance("TLS");
        sslContext.init(kmf.getKeyManagers(), null, new SecureRandom());
        LOG.info("TLS SSLServerSocketFactory initialized from {}", ksFile.getAbsolutePath());
        return sslContext.getServerSocketFactory();
    }

    /**
     * Automatically creates a self-signed PKCS12 certificate using JDK's keytool
     * if certs/honeygrid.p12 does not yet exist, so TLS works out of the box.
     */
    public static void generateSelfSignedKeystore(File ksFile, String password) throws Exception {
        File parent = ksFile.getParentFile();
        if (parent != null && !parent.exists()) {
            parent.mkdirs();
        }
        LOG.info("TLS keystore not found at {}. Generating self-signed lab certificate with keytool...", ksFile);
        ProcessBuilder pb = new ProcessBuilder(
                "keytool", "-genkeypair",
                "-alias", "honeygrid",
                "-keyalg", "RSA",
                "-keysize", "2048",
                "-storetype", "PKCS12",
                "-keystore", ksFile.getAbsolutePath(),
                "-validity", "365",
                "-storepass", password,
                "-keypass", password,
                "-dname", "CN=HoneyGrid-Lab, OU=LSI3-DAR, O=FSS-Sfax, L=Sfax, C=TN"
        );
        pb.redirectErrorStream(true);
        Process process = pb.start();
        int exitCode = process.waitFor();
        if (exitCode != 0 || !ksFile.exists()) {
            throw new IllegalStateException("Failed to generate self-signed keystore via keytool (exitCode=" + exitCode + ")");
        }
        LOG.info("Self-signed TLS keystore created successfully at {}", ksFile.getAbsolutePath());
    }

    /**
     * Lab-only SSLSocketFactory trusting the self-signed honeypot certificate
     * so the AttackSimulator can connect over TLS/HTTPS seamlessly.
     */
    public static SSLSocketFactory createLabTrustAllClientFactory() throws Exception {
        TrustManager[] trustAll = new TrustManager[]{
                new X509TrustManager() {
                    @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                    @Override public void checkClientTrusted(X509Certificate[] certs, String authType) {}
                    @Override public void checkServerTrusted(X509Certificate[] certs, String authType) {}
                }
        };
        SSLContext ctx = SSLContext.getInstance("TLS");
        ctx.init(null, trustAll, new SecureRandom());
        return ctx.getSocketFactory();
    }
}
