package com.honeygrid.manager;

import com.honeygrid.common.PlatformStats;
import com.honeygrid.common.SensorStatus;

import java.rmi.Remote;
import java.rmi.RemoteException;
import java.util.List;
import java.util.Set;

/**
 * Remote RMI interface for centralized administration of HoneyGrid:
 * - Sensor registration and remote start/stop control
 * - Dynamic attacker IP blocklist management
 * - Aggregated threat and sensor-health statistics
 */
public interface HoneyGridManager extends Remote {

    void registerSensor(String sensorId, String serviceType, String host, int port, boolean tlsEnabled) throws RemoteException;

    void unregisterSensor(String sensorId) throws RemoteException;

    List<SensorStatus> getSensors() throws RemoteException;

    boolean setSensorEnabled(String sensorId, boolean enabled) throws RemoteException;

    boolean isSensorEnabled(String sensorId) throws RemoteException;

    void blockIp(String ipAddress) throws RemoteException;

    void unblockIp(String ipAddress) throws RemoteException;

    boolean isIpBlocked(String ipAddress) throws RemoteException;

    Set<String> getBlockedIps() throws RemoteException;

    PlatformStats getPlatformStats() throws RemoteException;

    void recordEventSummary(String sourceIp, String serviceType, String credentialPair) throws RemoteException;

    void recordAlertSummary() throws RemoteException;
}
