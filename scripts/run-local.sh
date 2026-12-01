#!/usr/bin/env bash
set -euo pipefail

echo "[1/5] Starting ActiveMQ via Docker Compose..."
docker compose -f docker/docker-compose.yml up -d activemq

echo "[2/5] Building HoneyGrid with Maven..."
mvn -q clean package -DskipTests

JAR="target/honeygrid-all.jar"
mkdir -p logs

echo "[3/5] Starting Manager (RMI + UDP), Analyzer (JMS), and AlertNotifier..."
java -cp "$JAR" com.honeygrid.manager.ManagerMain > logs/manager.log 2>&1 &
PID_MGR=$!
sleep 2

java -cp "$JAR" com.honeygrid.analyzer.AnalyzerMain > logs/analyzer.log 2>&1 &
PID_ANZ=$!
java -cp "$JAR" com.honeygrid.analyzer.AlertNotifier > logs/notifier.log 2>&1 &
PID_NOT=$!

echo "[4/5] Starting 4 Honeypot Sensors (SSH, Telnet, HTTP, HTTPS/TLS)..."
java -cp "$JAR" com.honeygrid.sensor.SensorMain --id sensor-ssh-1 --service SSH --port 2222 > logs/sensor-ssh.log 2>&1 &
PID_S1=$!
java -cp "$JAR" com.honeygrid.sensor.SensorMain --id sensor-telnet-1 --service TELNET --port 2323 > logs/sensor-telnet.log 2>&1 &
PID_S2=$!
java -cp "$JAR" com.honeygrid.sensor.SensorMain --id sensor-http-1 --service HTTP --port 8080 > logs/sensor-http.log 2>&1 &
PID_S3=$!
java -cp "$JAR" com.honeygrid.sensor.SensorMain --id sensor-https-tls-1 --service HTTPS_TLS --port 8443 --tls > logs/sensor-https.log 2>&1 &
PID_S4=$!

cleanup() {
  echo "Stopping HoneyGrid processes..."
  kill $PID_MGR $PID_ANZ $PID_NOT $PID_S1 $PID_S2 $PID_S3 $PID_S4 2>/dev/null || true
}
trap cleanup EXIT

echo "[5/5] Launching JavaFX Dashboard..."
echo "Tip: In another terminal run:"
echo "  java -cp target/honeygrid-all.jar com.honeygrid.simulator.AttackSimulatorMain --mode demo"
mvn -q javafx:run
