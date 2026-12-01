package com.honeygrid.dashboard;

/**
 * Non-Application launcher delegating to DashboardApp.
 * Allows running directly from IntelliJ, Eclipse, VS Code, or java -cp
 * without needing explicit --add-modules JVM flags.
 */
public class DashboardLauncher {
    public static void main(String[] args) {
        DashboardApp.main(args);
    }
}
