package com.honeygrid.manager;

import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.PlatformStats;
import com.honeygrid.common.RmiHelper;
import com.honeygrid.common.SensorStatus;

import java.util.List;
import java.util.Scanner;
import java.util.Set;

/**
 * Interactive RMI CLI Administration Console for HoneyGrid.
 * Supports both standard and TLS-encrypted RMI (--tls).
 */
public class AdminConsoleMain {

    public static void main(String[] args) throws Exception {
        String host = HoneyGridConfig.getRmiHost();
        int port = HoneyGridConfig.getRmiPort();
        boolean useTls = HoneyGridConfig.isRmiTlsEnabled();
        for (String arg : args) {
            if ("--tls".equalsIgnoreCase(arg)) {
                useTls = true;
            }
        }

        HoneyGridManager manager = RmiHelper.lookupManager(host, port, useTls);

        System.out.println("==========================================================");
        System.out.println(" HoneyGrid RMI Admin Console (" + host + ":" + port + (useTls ? " [TLS]" : "") + ")");
        System.out.println(" Commands: sensors | stats | block <ip> | unblock <ip>");
        System.out.println("           blocked | start <sensorId> | stop <sensorId> | exit");
        System.out.println("==========================================================");

        try (Scanner scanner = new Scanner(System.in)) {
            while (true) {
                System.out.print("honeygrid-admin> ");
                if (!scanner.hasNextLine()) {
                    break;
                }
                String line = scanner.nextLine().trim();
                if (line.isEmpty()) {
                    continue;
                }
                String[] parts = line.split("\\s+");
                String cmd = parts[0].toLowerCase();

                try {
                    switch (cmd) {
                        case "sensors" -> printSensors(manager.getSensors());
                        case "stats" -> printStats(manager.getPlatformStats());
                        case "blocked" -> {
                            Set<String> ips = manager.getBlockedIps();
                            System.out.println("Blocked IPs (" + ips.size() + "): " + ips);
                        }
                        case "block" -> {
                            if (parts.length < 2) {
                                System.out.println("Usage: block <ip>");
                            } else {
                                manager.blockIp(parts[1]);
                                System.out.println("Blocked IP: " + parts[1]);
                            }
                        }
                        case "unblock" -> {
                            if (parts.length < 2) {
                                System.out.println("Usage: unblock <ip>");
                            } else {
                                manager.unblockIp(parts[1]);
                                System.out.println("Unblocked IP: " + parts[1]);
                            }
                        }
                        case "start" -> {
                            if (parts.length < 2) {
                                System.out.println("Usage: start <sensorId>");
                            } else {
                                boolean ok = manager.setSensorEnabled(parts[1], true);
                                System.out.println(ok ? "Sensor started: " + parts[1] : "Unknown sensor: " + parts[1]);
                            }
                        }
                        case "stop" -> {
                            if (parts.length < 2) {
                                System.out.println("Usage: stop <sensorId>");
                            } else {
                                boolean ok = manager.setSensorEnabled(parts[1], false);
                                System.out.println(ok ? "Sensor paused: " + parts[1] : "Unknown sensor: " + parts[1]);
                            }
                        }
                        case "exit", "quit" -> {
                            System.out.println("Bye.");
                            return;
                        }
                        default -> System.out.println("Unknown command: " + cmd);
                    }
                } catch (Exception e) {
                    System.out.println("RMI error: " + e.getMessage());
                }
            }
        }
    }

    private static void printSensors(List<SensorStatus> sensors) {
        if (sensors.isEmpty()) {
            System.out.println("No sensors registered yet.");
            return;
        }
        System.out.printf("%-18s %-10s %-6s %-8s %-8s %-8s %-8s %-10s%n",
                "SENSOR_ID", "SERVICE", "PORT", "HEALTH", "STATE", "EVENTS", "BLOCKED", "LAST_HB");
        for (SensorStatus s : sensors) {
            System.out.printf("%-18s %-10s %-6d %-8s %-8s %-8d %-8d %-10s%n",
                    s.getSensorId(), s.getServiceType(), s.getPort(),
                    s.getHealthLabel(), s.getAdminStateLabel(),
                    s.getCapturedEvents(), s.getBlockedConnections(), s.getLastHeartbeatFormatted());
        }
    }

    private static void printStats(PlatformStats stats) {
        System.out.println("--- HoneyGrid Platform Statistics ---");
        System.out.println("Total Events   : " + stats.getTotalEvents());
        System.out.println("Total Alerts   : " + stats.getTotalAlerts());
        System.out.println("Online Sensors : " + stats.getOnlineSensors() + "/" + stats.getTotalSensors());
        System.out.println("Blocked IPs    : " + stats.getBlockedIpCount());
        System.out.println("Top Attackers  : " + stats.getTopAttackers());
        System.out.println("By Service     : " + stats.getEventsByService());
        System.out.println("Top Creds      : " + stats.getTopCredentials());
    }
}
