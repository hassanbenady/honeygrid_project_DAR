package com.honeygrid.manager;

import com.honeygrid.common.PlatformStats;
import com.honeygrid.common.SensorHeartbeat;
import com.honeygrid.common.SensorStatus;
import org.junit.jupiter.api.Test;

import java.rmi.server.UnicastRemoteObject;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class HoneyGridManagerImplTest {

    @Test
    void managesSensorsHeartbeatsBlocklistAndStats() throws Exception {
        HoneyGridManagerImpl manager = new HoneyGridManagerImpl(0);
        try {
            manager.registerSensor("sensor-ssh-1", "SSH", "127.0.0.1", 2222, false);
            manager.updateFromHeartbeat(new SensorHeartbeat(
                    "sensor-ssh-1", "SSH", "127.0.0.1", 2222,
                    true, false, 2, 15, 1, 0.25, System.currentTimeMillis()));

            List<SensorStatus> sensors = manager.getSensors();
            assertEquals(1, sensors.size());
            assertTrue(sensors.get(0).isOnline());
            assertEquals(15, sensors.get(0).getCapturedEvents());

            assertTrue(manager.setSensorEnabled("sensor-ssh-1", false));
            assertFalse(manager.isSensorEnabled("sensor-ssh-1"));

            manager.blockIp("45.155.205.99");
            assertTrue(manager.isIpBlocked("45.155.205.99"));
            manager.unblockIp("45.155.205.99");
            assertFalse(manager.isIpBlocked("45.155.205.99"));

            manager.recordEventSummary("45.155.205.99", "SSH", "root:123456");
            manager.recordAlertSummary();

            PlatformStats stats = manager.getPlatformStats();
            assertEquals(1, stats.getTotalEvents());
            assertEquals(1, stats.getTotalAlerts());
            assertEquals(1L, stats.getTopAttackers().get("45.155.205.99"));
        } finally {
            UnicastRemoteObject.unexportObject(manager, true);
        }
    }
}
