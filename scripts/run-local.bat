@echo off
echo [1/5] Starting ActiveMQ via Docker Compose...
docker compose -f docker/docker-compose.yml up -d activemq

echo [2/5] Building HoneyGrid with Maven...
call mvn -q clean package -DskipTests
if errorlevel 1 exit /b 1

set JAR=target\honeygrid-all.jar
if not exist logs mkdir logs

echo [3/5] Starting Manager, Analyzer, and Notifier...
start "HoneyGrid Manager" cmd /k java -cp %JAR% com.honeygrid.manager.ManagerMain
timeout /t 2 /nobreak >nul
start "HoneyGrid Analyzer" cmd /k java -cp %JAR% com.honeygrid.analyzer.AnalyzerMain
start "HoneyGrid Notifier" cmd /k java -cp %JAR% com.honeygrid.analyzer.AlertNotifier

echo [4/5] Starting 4 Honeypot Sensors (SSH, Telnet, HTTP, HTTPS/TLS)...
start "Sensor SSH" cmd /k java -cp %JAR% com.honeygrid.sensor.SensorMain --id sensor-ssh-1 --service SSH --port 2222
start "Sensor Telnet" cmd /k java -cp %JAR% com.honeygrid.sensor.SensorMain --id sensor-telnet-1 --service TELNET --port 2323
start "Sensor HTTP" cmd /k java -cp %JAR% com.honeygrid.sensor.SensorMain --id sensor-http-1 --service HTTP --port 8080
start "Sensor HTTPS-TLS" cmd /k java -cp %JAR% com.honeygrid.sensor.SensorMain --id sensor-https-tls-1 --service HTTPS_TLS --port 8443 --tls

echo [5/5] Launching JavaFX Dashboard...
echo Run the simulator in another terminal:
echo   java -cp target\honeygrid-all.jar com.honeygrid.simulator.AttackSimulatorMain --mode demo
call mvn javafx:run
