package com.honeygrid.sensor;

import com.honeygrid.common.ServiceType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * CLI launcher for a HoneyGrid Honeypot Sensor.
 *
 * Examples:
 *   --id sensor-ssh-1    --service SSH       --port 2222
 *   --id sensor-telnet-1 --service TELNET    --port 2323
 *   --id sensor-http-1   --service HTTP      --port 8080
 *   --id sensor-https-1  --service HTTPS_TLS --port 8443 --tls
 */
public class SensorMain {

    private static final Logger LOG = LoggerFactory.getLogger(SensorMain.class);

    public static void main(String[] args) throws Exception {
        String id = System.getenv().getOrDefault("SENSOR_ID", "sensor-ssh-1");
        String svc = System.getenv().getOrDefault("SENSOR_SERVICE", "SSH");
        int port = -1;
        String envPort = System.getenv("SENSOR_PORT");
        if (envPort != null && !envPort.isBlank()) {
            port = Integer.parseInt(envPort.trim());
        }
        boolean tls = Boolean.parseBoolean(System.getenv().getOrDefault("SENSOR_TLS", "false"));

        for (int i = 0; i < args.length; i++) {
            switch (args[i]) {
                case "--id" -> { if (i + 1 < args.length) id = args[++i]; }
                case "--service" -> { if (i + 1 < args.length) svc = args[++i]; }
                case "--port" -> { if (i + 1 < args.length) port = Integer.parseInt(args[++i]); }
                case "--tls" -> tls = true;
                default -> { }
            }
        }

        ServiceType serviceType = ServiceType.fromString(svc);
        if (port <= 0) {
            port = serviceType.getDefaultPort();
        }

        HoneypotSensor sensor = new HoneypotSensor(id, serviceType, port, tls);
        Runtime.getRuntime().addShutdownHook(new Thread(sensor::stop));

        LOG.info("Starting HoneyGrid Sensor id={} service={} port={} tls={}",
                id, serviceType, port, sensor.isTlsEnabled());
        sensor.start();
    }
}
