package com.honeygrid.sensor;

import java.net.Socket;

/**
 * Strategy interface for emulating vulnerable network services on TCP/TLS sockets.
 */
public interface ProtocolHandler {

    /**
     * Handles a single accepted TCP/TLS attacker connection.
     */
    void handle(Socket clientSocket, HoneypotSensor sensor);
}
