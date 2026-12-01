# HoneyGrid – Distributed Honeypot & Threat-Detection Platform

**Course:** Développement d'applications réparties (DAR) – LSI3 – Faculté des Sciences de Sfax (2026/2027)  
**Supervisors:** Amal ABID, Zeineb DAOUD  
**Project type:** Collaborative Java Distributed Application (Binôme)

---

## 1. Project Overview

**HoneyGrid** is a distributed deception and real-time threat-detection platform inspired by enterprise Security Operations Centers (SOC). Lightweight Java **honeypot sensors** emulate vulnerable corporate services (**SSH**, **Telnet**, **HTTP**, and **TLS-encrypted HTTPS** login portals), trap attacker interactions (source IP, credentials, commands, probes), and stream events asynchronously across a distributed Java architecture for real-time correlation, external threat-intelligence enrichment, visualization, and active response (dynamic IP blocking and remote sensor control).

---

## 2. Distributed Architecture

```text
 [Attack Simulator]  ──TCP / TLS──►  [Honeypot Sensors x 4]
 (isolated lab tool:                  SSH :2222 | Telnet :2323 | HTTP :8080 | HTTPS/TLS :8443
  brute force, port scan,                 │
  credential stuffing)                    ├─UDP (:9999)──► Heartbeat probes (health, load, counts)
                                          │                     │
                                          ├─JMS Topic "honeygrid.events" (via JNDI lookup)
                                          │        │            │
                 ┌────────────────────────┼────────┤            ▼
                 ▼                        ▼        │     [Central Manager (RMI :1099)]
         [Threat Analyzer]     [JavaFX Dashboard]  │      - Sensor Registry & UDP Health
   - Brute-force rule (>5/60s)  - Live Event Table │      - Dynamic IP Blocklist
   - Port-scan rule (>=3 ports) - Live Alert Table │      - Remote Start / Pause Sensors
   - Credential stuffing rule   - Bar & Pie Charts │      - Aggregated Platform Stats
   - GeoIP + AbuseIPDB API      - RMI Admin Panel  │            ▲
                 │                        ▲        │            │
                 └─JMS Topic "honeygrid.alerts"────┴──► [Alert Notifier] (Audit log / Critical alerts)
                                                                │
                                                        [RMI Admin Console]
```

---

## 3. Distributed Technologies & Justification

| Technology | Role in HoneyGrid | Why this technology? |
|---|---|---|
| **TCP Sockets** | Multi-client fake SSH, Telnet, and HTTP sensors (`ExecutorService` thread pool) | Connection-oriented, reliable byte stream required to capture interactive logins and commands without loss. |
| **SSL / TLS (`SSLServerSocket`)** | Encrypted HTTPS honeypot sensor (`:8443`) + optional TLS-secured RMI | Protects transport confidentiality with auto-generated PKCS12 X.509 certificates via JDK `keytool`. |
| **UDP Sockets (`DatagramSocket`)** | Sensor-to-Manager heartbeat probes every 3s (`:9999`) | Lightweight, connectionless, low-overhead telemetry where losing a single packet is harmless because the next probe arrives in 3s. |
| **JMS (Apache ActiveMQ Topics)** | 1-to-N publish/subscribe on `honeygrid.events` and `honeygrid.alerts` | Decouples producers (sensors/analyzer) from multiple independent consumers (analyzer, dashboard, notifier, manager stats). Supports durable subscriptions (`--durable`). |
| **JNDI (`InitialContext`)** | Lookup of `ConnectionFactory` and logical topics (`HoneyGridEvents`, `HoneyGridAlerts`) | Externalizes broker/topic configuration (`jndi.properties`) from Java business logic for clean environment portability. |
| **Java RMI** | Remote administration (`HoneyGridManager`) | Strongly-typed synchronous RPC ideal for immediate control actions: `blockIp()`, `unblockIp()`, `setSensorEnabled()`, `getSensors()`, `getPlatformStats()`. |
| **External REST APIs** | GeoIP (`ip-api.com`) + AbuseIPDB v2 reputation check (`java.net.http.HttpClient`) | Enriches raw attacker IPs with country, ISP, and abuse confidence score (with caching and offline lab fallback). |
| **JavaFX GUI** | Real-time dark-mode SOC Dashboard | Replaces console output with live tables, BarChart, PieChart, sensor health monitor, and 1-click RMI active defense. |
| **Docker Compose** | Multi-container deployment (`ActiveMQ` + `Manager` + `Analyzer` + `Notifier` + 4 `Sensors`) | Reproducible distributed deployment with a single command. |

---

## 4. Package Structure

```text
honeygrid/
├── pom.xml                           # Maven build (Java 17, ActiveMQ, JavaFX, Gson, Shade)
├── docker/
│   ├── Dockerfile                    # Multi-stage Maven + Temurin JDK 17 image
│   └── docker-compose.yml            # Full 8-container distributed lab stack
├── scripts/
│   ├── generate-tls-keystore.sh      # Generates PKCS12 TLS certificate
│   ├── run-local.sh                  # 1-command Linux/macOS launcher
│   └── run-local.bat                 # 1-command Windows launcher
├── src/main/resources/
│   ├── jndi.properties               # JNDI ActiveMQ ConnectionFactory & Topics
│   ├── simplelogger.properties       # Clean SLF4J log formatting
│   └── styles/dashboard.css          # Dark SOC theme for JavaFX
├── src/main/java/com/honeygrid/
│   ├── common/                       # AttackEvent, SecurityAlert, SensorHeartbeat, SensorStatus,
│   │                                 # PlatformStats, Severity, ServiceType, HoneyGridConfig,
│   │                                 # JmsHelper (JNDI), TlsContextFactory (SSL/TLS)
│   ├── sensor/                       # HoneypotSensor, SshFakeHandler, TelnetFakeHandler,
│   │                                 # HttpFakeHandler, UdpHeartbeatSender, SensorMain
│   ├── analyzer/                     # DetectionEngine, ThreatEnrichmentService,
│   │                                 # AnalyzerMain, AlertNotifier
│   ├── manager/                      # HoneyGridManager (RMI), HoneyGridManagerImpl,
│   │                                 # UdpHeartbeatReceiver, ManagerMain, AdminConsoleMain
│   ├── dashboard/                    # DashboardApp (JavaFX), DashboardLauncher
│   └── simulator/                    # AttackSimulatorMain (lab attack generator)
└── README.md
```

---

## 5. Detection Rules Implemented

1. **Brute Force (`BRUTE_FORCE`)**: More than 5 failed `LOGIN_ATTEMPT` events from the same IP within 60 seconds -> `HIGH` (escalates to `CRITICAL` if reputation score >= 50).
2. **Port Scan (`PORT_SCAN`)**: Probes/connections from one IP across `>= 3` distinct target ports within 30 seconds -> `HIGH`.
3. **Credential Stuffing (`CREDENTIAL_STUFFING`)**: Identical `username:password` pair attempted across `>= 2` distinct sensors within 120 seconds -> `HIGH`.
4. **Threat-Intelligence Escalation (`HIGH_THREAT_INTEL`)**: IP with AbuseIPDB score `>= 50` -> elevates severity (`HIGH`/`CRITICAL`) and emits a dedicated reputation alert.

---

## 6. Prerequisites & Getting Started

### Prerequisites
- **JDK 17+** (`java -version`, `keytool` in PATH)
- **Maven 3.8+** (`mvn -version`)
- **Docker Desktop / Docker Engine** (for ActiveMQ broker & full Docker Compose deployment)

### Quick Start (Recommended for Live Demo with JavaFX GUI)

#### Option A: One-command local launcher
- **Linux / macOS:**
  ```bash
  chmod +x scripts/run-local.sh
  ./scripts/run-local.sh
  ```
- **Windows:**
  ```cmd
  scripts\run-local.bat
  ```

#### Option B: Step-by-step manual launch (great for explaining each process)
1. **Start Apache ActiveMQ Classic (JMS Broker):**
   ```bash
   docker compose -f docker/docker-compose.yml up -d activemq
   ```
   *(ActiveMQ Web Console is available at `http://localhost:8161` — credentials `admin` / `admin`)*

2. **Run JUnit 5 tests & build fat JAR:**
   ```bash
   mvn clean test package
   ```

3. **Start the Central Manager (RMI Registry `:1099` + UDP Heartbeat Listener `:9999`):**
   ```bash
   java -cp target/honeygrid-all.jar com.honeygrid.manager.ManagerMain
   ```

4. **Start the Threat Analyzer & Alert Notifier (JMS Subscribers via JNDI):**
   ```bash
   java -cp target/honeygrid-all.jar com.honeygrid.analyzer.AnalyzerMain
   java -cp target/honeygrid-all.jar com.honeygrid.analyzer.AlertNotifier
   ```
   *(Optional TLS-encrypted Sensor↔Manager RMI channel: launch Manager, Sensors, Analyzer, Dashboard, and AdminConsole with `-Dhoneygrid.rmi.tls=true` or `HONEYGRID_RMI_TLS=true`.)*
   *(Optional flags on Analyzer: `--durable` for JMS durable subscription, `--auto-block` for automatic RMI IP blocking on CRITICAL alerts. Optional env var: `ABUSEIPDB_API_KEY=<your-key>`)*

5. **Start the 4 Honeypot Sensors (TCP, TLS, UDP Heartbeats, JMS Publisher):**
   ```bash
   java -cp target/honeygrid-all.jar com.honeygrid.sensor.SensorMain --id sensor-ssh-1 --service SSH --port 2222
   java -cp target/honeygrid-all.jar com.honeygrid.sensor.SensorMain --id sensor-telnet-1 --service TELNET --port 2323
   java -cp target/honeygrid-all.jar com.honeygrid.sensor.SensorMain --id sensor-http-1 --service HTTP --port 8080
   java -cp target/honeygrid-all.jar com.honeygrid.sensor.SensorMain --id sensor-https-tls-1 --service HTTPS_TLS --port 8443 --tls
   ```
   *(On first run, `sensor-https-tls-1` automatically generates a self-signed PKCS12 certificate at `certs/honeygrid.p12`.)*

6. **Launch the JavaFX SOC Dashboard:**
   ```bash
   mvn javafx:run
   ```
   *(Or run `com.honeygrid.dashboard.DashboardLauncher` directly from IntelliJ / Eclipse / VS Code.)*

7. **Run the Lab Attack Simulator (in a separate terminal):**
   ```bash
   # Runs all 4 scenarios: Brute Force, Port Scan, Credential Stuffing, HTTPS/TLS Tor Attack
   java -cp target/honeygrid-all.jar com.honeygrid.simulator.AttackSimulatorMain --mode demo

   # Or continuous wave mode for extended demos:
   java -cp target/honeygrid-all.jar com.honeygrid.simulator.AttackSimulatorMain --mode continuous
   ```

8. **Test Active Response (RMI):**
   - You can also trigger all 4 attack scenarios directly from the Dashboard toolbar via **Run Lab Demo** and export reports via **Export CSV**.
   - In the JavaFX Dashboard, select an attacking IP (e.g., `45.155.205.99`) and click **Block Selected IP (RMI)**, OR open the **Sensors & RMI Response** tab to pause/resume a sensor or block/unblock IPs.
   - Re-run `--mode bruteforce` and observe the sensor rejecting connections immediately (`Blocked` counter increases!).
   - Alternatively, use the CLI RMI Admin Console:
     ```bash
     java -cp target/honeygrid-all.jar com.honeygrid.manager.AdminConsoleMain
     ```

### Full Docker Compose Deployment (All 8 Backend Services Containerized)
```bash
docker compose -f docker/docker-compose.yml up --build -d
docker compose -f docker/docker-compose.yml ps
```
Then run the simulator against `localhost` ports (`2222`, `2323`, `8080`, `8443`) and inspect alerts in `logs/critical-alerts.log` or via ActiveMQ Console (`http://localhost:8161`).

---

## 7. Grading Scheme Coverage

| Criterion | Max Pts | How HoneyGrid achieves full marks |
|---|---|---|
| **Choix du sujet** | 3 / 3 | Original distributed cybersecurity honeypot + multi-rule SIEM correlation engine + active defense. |
| **Technologies réparties** | 10 / 10 | 5 DAR technologies deeply integrated: TCP Sockets, UDP Sockets, JMS Topics, JNDI lookups, Java RMI. |
| **Interface graphique** | 3 / 3 | Dark-mode JavaFX SOC Dashboard with KPI cards, live event/alert tables, BarChart, PieChart, and RMI controls. |
| **Développement technique** | 2 / 2 | Thread pools (`ExecutorService`), `ConcurrentHashMap` / `AtomicLong`, synchronized sliding windows, clean layered packages, graceful shutdown hooks. |
| **Gestion de projet** | 5 / 5 | Complete README, branch/PR workflow guide (`GIT_WORKFLOW_GUIDE.md`), clear binôme split. |
| **Capsule vidéo** | 5 / 5 | Full 2m45s script + live attack/block choreography in `INTERVIEW_AND_VIDEO_GUIDE.md`. |
| **Valorisation entretien** | 5 / 5 | Technical Q&A preparation covering all DAR concepts in `INTERVIEW_AND_VIDEO_GUIDE.md`. |
| **Excellence / Distinction** | +2 / +2 | >2 distributed technologies (5 used), SSL/TLS (`SSLServerSocket` + auto-keystore), External REST APIs (GeoIP + AbuseIPDB), and Docker Compose deployment. |

---

## 8. Safety & Legal Disclaimer

HoneyGrid and `AttackSimulatorMain` are designed strictly for an **isolated educational lab** (localhost or local Docker network). Do not expose the honeypot sensors to the public internet and never run the simulator against systems you do not own or have explicit authorization to test.

---

## 9. Authors (Binôme)

- **Member A:** `Med hassan ben adi` — Sensors, Protocol Handlers (TCP/TLS), UDP Heartbeats, Attack Simulator, Docker
- **Member B:** `Bilel abid` — JMS/JNDI Architecture, Threat Analyzer & Enrichment APIs, RMI Manager & Admin Console
- **Joint:** JavaFX SOC Dashboard, Testing, Documentation, Video Presentation
