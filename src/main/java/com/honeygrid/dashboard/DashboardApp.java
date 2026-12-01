package com.honeygrid.dashboard;

import com.honeygrid.analyzer.ThreatEnrichmentService;
import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import com.honeygrid.common.JmsHelper;
import com.honeygrid.common.RmiHelper;
import com.honeygrid.common.SecurityAlert;
import com.honeygrid.common.SensorStatus;
import com.honeygrid.common.Severity;
import com.honeygrid.manager.HoneyGridManager;
import com.honeygrid.simulator.AttackSimulatorMain;
import javafx.application.Application;
import javafx.application.Platform;
import javafx.beans.property.SimpleIntegerProperty;
import javafx.beans.property.SimpleLongProperty;
import javafx.beans.property.SimpleStringProperty;
import javafx.collections.FXCollections;
import javafx.collections.ObservableList;
import javafx.geometry.Insets;
import javafx.geometry.Orientation;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.chart.BarChart;
import javafx.scene.chart.CategoryAxis;
import javafx.scene.chart.NumberAxis;
import javafx.scene.chart.PieChart;
import javafx.scene.chart.XYChart;
import javafx.scene.control.Button;
import javafx.scene.control.Label;
import javafx.scene.control.ListView;
import javafx.scene.control.SplitPane;
import javafx.scene.control.Tab;
import javafx.scene.control.TabPane;
import javafx.scene.control.TableCell;
import javafx.scene.control.TableColumn;
import javafx.scene.control.TableView;
import javafx.scene.control.TextField;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.HBox;
import javafx.scene.layout.Priority;
import javafx.scene.layout.Region;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.MessageConsumer;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import java.io.IOException;
import java.net.URL;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * HoneyGrid Real-Time SOC Dashboard built with JavaFX:
 * - Subscribes to JMS Topics (via JNDI) for live attack events and security alerts.
 * - Connects to the Central Manager over Java RMI (plain or TLS) to monitor UDP sensor health,
 *   toggle sensors on/off, and actively block/unblock attacker IPs.
 * - Includes built-in Lab Attack Demo trigger and CSV report export.
 */
public class DashboardApp extends Application {

    private static final Logger LOG = LoggerFactory.getLogger(DashboardApp.class);
    private static final int MAX_TABLE_ROWS = 500;

    public record CredentialRow(String credential, long count) {}

    private final ObservableList<AttackEvent> eventsList = FXCollections.observableArrayList();
    private final ObservableList<SecurityAlert> alertsList = FXCollections.observableArrayList();
    private final ObservableList<SensorStatus> sensorsList = FXCollections.observableArrayList();
    private final ObservableList<String> blockedIpsList = FXCollections.observableArrayList();
    private final ObservableList<CredentialRow> credentialsList = FXCollections.observableArrayList();

    private final ConcurrentHashMap<String, AtomicLong> ipCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> serviceCounts = new ConcurrentHashMap<>();
    private final ConcurrentHashMap<String, AtomicLong> credCounts = new ConcurrentHashMap<>();
    private final AtomicLong totalEventCounter = new AtomicLong(0);
    private final AtomicLong totalAlertCounter = new AtomicLong(0);
    private final AtomicBoolean demoRunning = new AtomicBoolean(false);

    private final ThreatEnrichmentService enrichmentService = new ThreatEnrichmentService();

    private Label jmsStatusLabel;
    private Label rmiStatusLabel;
    private Label feedbackLabel;
    private Label kpiEventsValue;
    private Label kpiAlertsValue;
    private Label kpiSensorsValue;
    private Label kpiBlockedValue;

    private TableView<AttackEvent> eventsTable;
    private TableView<SecurityAlert> alertsTable;
    private TableView<SensorStatus> sensorsTable;
    private ListView<String> blockedListView;
    private BarChart<String, Number> topIpsChart;
    private XYChart.Series<String, Number> topIpsSeries;
    private PieChart servicesPieChart;

    private final ScheduledExecutorService backgroundPool = Executors.newScheduledThreadPool(4);
    private volatile Connection jmsConnection;
    private volatile Session jmsSession;
    private volatile HoneyGridManager rmiManager;

    public static void main(String[] args) {
        launch(args);
    }

    @Override
    public void start(Stage stage) {
        BorderPane root = new BorderPane();
        root.setTop(buildTopArea());
        root.setCenter(buildMainTabs());
        root.setBottom(buildFooterBar());

        Scene scene = new Scene(root, 1320, 840);
        URL cssUrl = getClass().getResource("/styles/dashboard.css");
        if (cssUrl != null) {
            scene.getStylesheets().add(cssUrl.toExternalForm());
        }

        stage.setTitle("HoneyGrid SOC – Distributed Honeypot & Threat-Detection Platform");
        stage.setScene(scene);
        stage.show();

        backgroundPool.execute(this::connectJmsLoop);
        backgroundPool.scheduleAtFixedRate(this::pollRmiState, 0, 2, TimeUnit.SECONDS);
    }

    private VBox buildTopArea() {
        Label title = new Label("HONEYGRID SOC");
        title.getStyleClass().add("app-title");
        Label subtitle = new Label("Distributed Honeypot & Real-Time Threat Detection (TCP/UDP • JMS/JNDI • RMI • TLS)");
        subtitle.getStyleClass().add("app-subtitle");
        VBox titleBox = new VBox(2, title, subtitle);

        jmsStatusLabel = new Label("JMS/JNDI: Connecting...");
        jmsStatusLabel.getStyleClass().add("status-pill-err");
        rmiStatusLabel = new Label("RMI Manager: Connecting...");
        rmiStatusLabel.getStyleClass().add("status-pill-err");

        Button demoBtn = new Button("Run Lab Demo");
        demoBtn.getStyleClass().add("btn-primary");
        demoBtn.setOnAction(e -> launchLabDemoAsync());

        Button exportBtn = new Button("Export CSV");
        exportBtn.getStyleClass().add("btn-neutral");
        exportBtn.setOnAction(e -> exportCsvAsync());

        Button clearBtn = new Button("Clear Feed");
        clearBtn.getStyleClass().add("btn-neutral");
        clearBtn.setOnAction(e -> clearFeed());

        Region spacer = new Region();
        HBox.setHgrow(spacer, Priority.ALWAYS);

        HBox header = new HBox(10, titleBox, spacer, jmsStatusLabel, rmiStatusLabel, demoBtn, exportBtn, clearBtn);
        header.setAlignment(Pos.CENTER_LEFT);
        header.getStyleClass().add("header-bar");

        kpiEventsValue = new Label("0");
        kpiEventsValue.getStyleClass().add("kpi-value");
        kpiAlertsValue = new Label("0");
        kpiAlertsValue.getStyleClass().add("kpi-value-alert");
        kpiSensorsValue = new Label("0 / 0");
        kpiSensorsValue.getStyleClass().add("kpi-value-sensor");
        kpiBlockedValue = new Label("0");
        kpiBlockedValue.getStyleClass().add("kpi-value-blocked");

        HBox kpiStrip = new HBox(14,
                createKpiCard("CAPTURED EVENTS (TCP/TLS)", kpiEventsValue),
                createKpiCard("SECURITY ALERTS (JMS)", kpiAlertsValue),
                createKpiCard("ONLINE SENSORS (UDP)", kpiSensorsValue),
                createKpiCard("BLOCKED IPS (RMI)", kpiBlockedValue)
        );
        kpiStrip.setPadding(new Insets(12, 16, 8, 16));
        for (var child : kpiStrip.getChildren()) {
            HBox.setHgrow(child, Priority.ALWAYS);
        }

        return new VBox(header, kpiStrip);
    }

    private VBox createKpiCard(String labelText, Label valueLabel) {
        Label lbl = new Label(labelText);
        lbl.getStyleClass().add("kpi-label");
        VBox card = new VBox(4, lbl, valueLabel);
        card.getStyleClass().add("kpi-card");
        card.setMaxWidth(Double.MAX_VALUE);
        return card;
    }

    private TabPane buildMainTabs() {
        TabPane tabs = new TabPane();
        tabs.setTabClosingPolicy(TabPane.TabClosingPolicy.UNAVAILABLE);

        Tab feedTab = new Tab("Live Threat Feed", buildLiveFeedTab());
        Tab analyticsTab = new Tab("Analytics & Charts", buildAnalyticsTab());
        Tab adminTab = new Tab("Sensors & RMI Response", buildAdminTab());

        tabs.getTabs().addAll(feedTab, analyticsTab, adminTab);
        return tabs;
    }

    @SuppressWarnings("unchecked")
    private SplitPane buildLiveFeedTab() {
        Label eventsTitle = new Label("Live Captured Honeypot Events (JMS Topic: honeygrid.events)");
        eventsTitle.getStyleClass().add("section-title");

        Button quickBlockEventBtn = new Button("Block Selected IP (RMI)");
        quickBlockEventBtn.getStyleClass().add("btn-danger");
        quickBlockEventBtn.setOnAction(e -> {
            AttackEvent sel = eventsTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                blockIpAsync(sel.getSourceIp());
            } else {
                setFeedback("Select an event row first to block its source IP.");
            }
        });

        Region evSpacer = new Region();
        HBox.setHgrow(evSpacer, Priority.ALWAYS);
        HBox eventsHeader = new HBox(10, eventsTitle, evSpacer, quickBlockEventBtn);
        eventsHeader.setAlignment(Pos.CENTER_LEFT);

        eventsTable = new TableView<>(eventsList);
        eventsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<AttackEvent, String> colTime = new TableColumn<>("Time");
        colTime.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFormattedTime()));
        colTime.setMaxWidth(90);

        TableColumn<AttackEvent, String> colSensor = new TableColumn<>("Sensor");
        colSensor.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSensorId()));

        TableColumn<AttackEvent, String> colService = new TableColumn<>("Service");
        colService.setCellValueFactory(c -> new SimpleStringProperty(
                c.getValue().getServiceType().name() + (c.getValue().isTlsEncrypted() ? " (TLS)" : "")));

        TableColumn<AttackEvent, String> colIp = new TableColumn<>("Source IP");
        colIp.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));

        TableColumn<AttackEvent, String> colCountry = new TableColumn<>("GeoIP");
        colCountry.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getCountry()));

        TableColumn<AttackEvent, Number> colPort = new TableColumn<>("Port");
        colPort.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getTargetPort()));
        colPort.setMaxWidth(70);

        TableColumn<AttackEvent, String> colType = new TableColumn<>("Type");
        colType.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getEventType()));

        TableColumn<AttackEvent, String> colDetails = new TableColumn<>("Credentials / Payload");
        colDetails.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getDetailsSummary()));
        colDetails.setMinWidth(230);

        eventsTable.getColumns().addAll(colTime, colSensor, colService, colIp, colCountry, colPort, colType, colDetails);
        VBox.setVgrow(eventsTable, Priority.ALWAYS);
        VBox eventsBox = new VBox(8, eventsHeader, eventsTable);
        eventsBox.setPadding(new Insets(10, 14, 10, 14));

        // --- Alerts table ---
        Label alertsTitle = new Label("Correlated Security Alerts (JMS Topic: honeygrid.alerts)");
        alertsTitle.getStyleClass().add("section-title");

        Button quickBlockAlertBtn = new Button("Block Alert IP (RMI)");
        quickBlockAlertBtn.getStyleClass().add("btn-danger");
        quickBlockAlertBtn.setOnAction(e -> {
            SecurityAlert sel = alertsTable.getSelectionModel().getSelectedItem();
            if (sel != null) {
                blockIpAsync(sel.getSourceIp());
            } else {
                setFeedback("Select an alert row first to block its source IP.");
            }
        });

        Region alSpacer = new Region();
        HBox.setHgrow(alSpacer, Priority.ALWAYS);
        HBox alertsHeader = new HBox(10, alertsTitle, alSpacer, quickBlockAlertBtn);
        alertsHeader.setAlignment(Pos.CENTER_LEFT);

        alertsTable = new TableView<>(alertsList);
        alertsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<SecurityAlert, String> aTime = new TableColumn<>("Time");
        aTime.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getFormattedTime()));
        aTime.setMaxWidth(90);

        TableColumn<SecurityAlert, String> aRule = new TableColumn<>("Rule");
        aRule.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getRuleName()));

        TableColumn<SecurityAlert, String> aSev = new TableColumn<>("Severity");
        aSev.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSeverity().name()));
        aSev.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    String color = switch (item) {
                        case "CRITICAL" -> "-fx-text-fill: #ff4d4f; -fx-font-weight: bold;";
                        case "HIGH" -> "-fx-text-fill: #fb923c; -fx-font-weight: bold;";
                        case "MEDIUM" -> "-fx-text-fill: #facc15; -fx-font-weight: bold;";
                        default -> "-fx-text-fill: #38bdf8;";
                    };
                    setStyle(color);
                }
            }
        });
        aSev.setMaxWidth(100);

        TableColumn<SecurityAlert, String> aIp = new TableColumn<>("Attacker IP");
        aIp.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSourceIp()));

        TableColumn<SecurityAlert, String> aCountry = new TableColumn<>("GeoIP Country");
        aCountry.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getCountry()));

        TableColumn<SecurityAlert, Number> aAbuse = new TableColumn<>("Abuse Score");
        aAbuse.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getAbuseScore()));
        aAbuse.setMaxWidth(100);

        TableColumn<SecurityAlert, String> aSummary = new TableColumn<>("Summary");
        aSummary.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSummary()));
        aSummary.setMinWidth(280);

        alertsTable.getColumns().addAll(aTime, aRule, aSev, aIp, aCountry, aAbuse, aSummary);
        VBox.setVgrow(alertsTable, Priority.ALWAYS);
        VBox alertsBox = new VBox(8, alertsHeader, alertsTable);
        alertsBox.setPadding(new Insets(10, 14, 10, 14));

        SplitPane split = new SplitPane(eventsBox, alertsBox);
        split.setOrientation(Orientation.VERTICAL);
        split.setDividerPositions(0.55);
        return split;
    }

    @SuppressWarnings("unchecked")
    private VBox buildAnalyticsTab() {
        CategoryAxis xAxis = new CategoryAxis();
        xAxis.setLabel("Attacker IP");
        NumberAxis yAxis = new NumberAxis();
        yAxis.setLabel("Events");

        topIpsChart = new BarChart<>(xAxis, yAxis);
        topIpsChart.setTitle("Top Attacking IPs");
        topIpsChart.setLegendVisible(false);
        topIpsChart.setAnimated(false);
        topIpsSeries = new XYChart.Series<>();
        topIpsChart.getData().add(topIpsSeries);

        servicesPieChart = new PieChart();
        servicesPieChart.setTitle("Attacks by Target Service");
        servicesPieChart.setAnimated(false);

        HBox chartsRow = new HBox(14, topIpsChart, servicesPieChart);
        HBox.setHgrow(topIpsChart, Priority.ALWAYS);
        HBox.setHgrow(servicesPieChart, Priority.ALWAYS);
        VBox.setVgrow(chartsRow, Priority.ALWAYS);

        Label credsTitle = new Label("Top Tried Credentials");
        credsTitle.getStyleClass().add("section-title");

        TableView<CredentialRow> credsTable = new TableView<>(credentialsList);
        credsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);
        credsTable.setPrefHeight(200);

        TableColumn<CredentialRow, String> cCred = new TableColumn<>("Username : Password");
        cCred.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().credential()));

        TableColumn<CredentialRow, Number> cCount = new TableColumn<>("Attempts");
        cCount.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().count()));
        cCount.setMaxWidth(150);

        credsTable.getColumns().addAll(cCred, cCount);

        VBox container = new VBox(12, chartsRow, credsTitle, credsTable);
        container.setPadding(new Insets(14));
        return container;
    }

    @SuppressWarnings("unchecked")
    private SplitPane buildAdminTab() {
        Label sensorsTitle = new Label("Registered Sensors (Live UDP Heartbeats via RMI)");
        sensorsTitle.getStyleClass().add("section-title");

        Button startSensorBtn = new Button("Start / Resume Sensor");
        startSensorBtn.getStyleClass().add("btn-success");
        startSensorBtn.setOnAction(e -> toggleSelectedSensor(true));

        Button stopSensorBtn = new Button("Pause / Stop Sensor");
        stopSensorBtn.getStyleClass().add("btn-danger");
        stopSensorBtn.setOnAction(e -> toggleSelectedSensor(false));

        Button refreshBtn = new Button("Refresh Now");
        refreshBtn.getStyleClass().add("btn-primary");
        refreshBtn.setOnAction(e -> backgroundPool.execute(this::pollRmiState));

        HBox sensorControls = new HBox(8, startSensorBtn, stopSensorBtn, refreshBtn);

        sensorsTable = new TableView<>(sensorsList);
        sensorsTable.setColumnResizePolicy(TableView.CONSTRAINED_RESIZE_POLICY);

        TableColumn<SensorStatus, String> sId = new TableColumn<>("Sensor ID");
        sId.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getSensorId()));

        TableColumn<SensorStatus, String> sSvc = new TableColumn<>("Service");
        sSvc.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getServiceType()));

        TableColumn<SensorStatus, Number> sPort = new TableColumn<>("Port");
        sPort.setCellValueFactory(c -> new SimpleIntegerProperty(c.getValue().getPort()));

        TableColumn<SensorStatus, String> sTls = new TableColumn<>("TLS");
        sTls.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().isTlsEnabled() ? "YES" : "NO"));

        TableColumn<SensorStatus, String> sHealth = new TableColumn<>("UDP Health");
        sHealth.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getHealthLabel()));
        sHealth.setCellFactory(col -> new TableCell<>() {
            @Override
            protected void updateItem(String item, boolean empty) {
                super.updateItem(item, empty);
                if (empty || item == null) {
                    setText(null);
                    setStyle("");
                } else {
                    setText(item);
                    setStyle("ONLINE".equals(item)
                            ? "-fx-text-fill: #4ade80; -fx-font-weight: bold;"
                            : "-fx-text-fill: #f87171; -fx-font-weight: bold;");
                }
            }
        });

        TableColumn<SensorStatus, String> sState = new TableColumn<>("Admin State");
        sState.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getAdminStateLabel()));

        TableColumn<SensorStatus, Number> sEvents = new TableColumn<>("Events");
        sEvents.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getCapturedEvents()));

        TableColumn<SensorStatus, Number> sBlocked = new TableColumn<>("Blocked");
        sBlocked.setCellValueFactory(c -> new SimpleLongProperty(c.getValue().getBlockedConnections()));

        TableColumn<SensorStatus, String> sLast = new TableColumn<>("Last Heartbeat");
        sLast.setCellValueFactory(c -> new SimpleStringProperty(c.getValue().getLastHeartbeatFormatted()));

        sensorsTable.getColumns().addAll(sId, sSvc, sPort, sTls, sHealth, sState, sEvents, sBlocked, sLast);
        VBox.setVgrow(sensorsTable, Priority.ALWAYS);

        VBox leftPane = new VBox(10, sensorsTitle, sensorControls, sensorsTable);
        leftPane.setPadding(new Insets(14));

        Label blockTitle = new Label("Active IP Blocklist (RMI)");
        blockTitle.getStyleClass().add("section-title");

        TextField ipInput = new TextField();
        ipInput.setPromptText("e.g. 185.220.101.42");
        HBox.setHgrow(ipInput, Priority.ALWAYS);

        Button blockBtn = new Button("Block IP");
        blockBtn.getStyleClass().add("btn-danger");
        blockBtn.setOnAction(e -> {
            String ip = ipInput.getText().trim();
            if (!ip.isEmpty()) {
                blockIpAsync(ip);
                ipInput.clear();
            }
        });

        HBox addBlockRow = new HBox(8, ipInput, blockBtn);

        blockedListView = new ListView<>(blockedIpsList);
        VBox.setVgrow(blockedListView, Priority.ALWAYS);

        Button unblockBtn = new Button("Unblock Selected IP");
        unblockBtn.getStyleClass().add("btn-neutral");
        unblockBtn.setMaxWidth(Double.MAX_VALUE);
        unblockBtn.setOnAction(e -> {
            String selected = blockedListView.getSelectionModel().getSelectedItem();
            if (selected != null) {
                unblockIpAsync(selected);
            }
        });

        VBox rightPane = new VBox(10, blockTitle, addBlockRow, blockedListView, unblockBtn);
        rightPane.setPadding(new Insets(14));

        SplitPane split = new SplitPane(leftPane, rightPane);
        split.setDividerPositions(0.70);
        return split;
    }

    private HBox buildFooterBar() {
        feedbackLabel = new Label("Ready. Waiting for telemetry from HoneyGrid sensors...");
        feedbackLabel.setStyle("-fx-text-fill: #94a3b8; -fx-font-size: 12px;");
        HBox footer = new HBox(feedbackLabel);
        footer.setPadding(new Insets(6, 16, 8, 16));
        footer.setStyle("-fx-background-color: #0b1120; -fx-border-color: #334155 transparent transparent transparent;");
        return footer;
    }

    private void connectJmsLoop() {
        while (!backgroundPool.isShutdown()) {
            try {
                jmsConnection = JmsHelper.createConnection(null);
                jmsSession = jmsConnection.createSession(false, Session.AUTO_ACKNOWLEDGE);

                MessageConsumer evConsumer = JmsHelper.createTopicSubscriber(
                        jmsSession, HoneyGridConfig.JNDI_EVENTS_TOPIC, null);
                MessageConsumer alConsumer = JmsHelper.createTopicSubscriber(
                        jmsSession, HoneyGridConfig.JNDI_ALERTS_TOPIC, null);

                evConsumer.setMessageListener(msg -> {
                    try {
                        if (msg instanceof ObjectMessage om && om.getObject() instanceof AttackEvent ev) {
                            onEventReceived(ev);
                        }
                    } catch (Exception e) {
                        LOG.debug("Dashboard event listener error: {}", e.getMessage());
                    }
                });

                alConsumer.setMessageListener(msg -> {
                    try {
                        if (msg instanceof ObjectMessage om && om.getObject() instanceof SecurityAlert alert) {
                            onAlertReceived(alert);
                        }
                    } catch (Exception e) {
                        LOG.debug("Dashboard alert listener error: {}", e.getMessage());
                    }
                });

                Platform.runLater(() -> {
                    jmsStatusLabel.setText("JMS/JNDI: Connected");
                    jmsStatusLabel.getStyleClass().setAll("status-pill-ok");
                });
                LOG.info("[Dashboard] Subscribed to JMS topics via JNDI ({})", HoneyGridConfig.getBrokerUrl());
                return;
            } catch (Exception e) {
                Platform.runLater(() -> {
                    jmsStatusLabel.setText("JMS/JNDI: Retrying...");
                    jmsStatusLabel.getStyleClass().setAll("status-pill-err");
                });
                try {
                    Thread.sleep(3000);
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    return;
                }
            }
        }
    }

    private void onEventReceived(AttackEvent event) {
        long total = totalEventCounter.incrementAndGet();
        ipCounts.computeIfAbsent(event.getSourceIp(), k -> new AtomicLong(0)).incrementAndGet();
        serviceCounts.computeIfAbsent(event.getServiceType().name(), k -> new AtomicLong(0)).incrementAndGet();
        String cred = event.getCredentialPair();
        if (!cred.isEmpty() && !":".equals(cred)) {
            credCounts.computeIfAbsent(cred, k -> new AtomicLong(0)).incrementAndGet();
        }

        // Enrich GeoIP asynchronously from cache/API without blocking the JMS listener thread
        backgroundPool.execute(() -> {
            enrichmentService.enrich(event);
            Platform.runLater(() -> {
                if (eventsTable != null) {
                    eventsTable.refresh();
                }
            });
        });

        Platform.runLater(() -> {
            eventsList.add(0, event);
            if (eventsList.size() > MAX_TABLE_ROWS) {
                eventsList.remove(eventsList.size() - 1);
            }
            kpiEventsValue.setText(String.valueOf(total));
            refreshCharts();
        });
    }

    private void onAlertReceived(SecurityAlert alert) {
        long total = totalAlertCounter.incrementAndGet();
        Platform.runLater(() -> {
            alertsList.add(0, alert);
            if (alertsList.size() > MAX_TABLE_ROWS) {
                alertsList.remove(alertsList.size() - 1);
            }
            kpiAlertsValue.setText(String.valueOf(total));
            if (alert.getSeverity() == Severity.CRITICAL || alert.getSeverity() == Severity.HIGH) {
                setFeedback("ALERT [" + alert.getRuleName() + "] from " + alert.getSourceIp() + ": " + alert.getSummary());
            }
        });
    }

    private void refreshCharts() {
        topIpsSeries.getData().clear();
        ipCounts.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(8)
                .forEach(entry -> topIpsSeries.getData().add(
                        new XYChart.Data<>(entry.getKey(), entry.getValue().get())));

        ObservableList<PieChart.Data> pieData = FXCollections.observableArrayList();
        serviceCounts.forEach((svc, cnt) -> pieData.add(new PieChart.Data(svc + " (" + cnt.get() + ")", cnt.get())));
        servicesPieChart.setData(pieData);

        List<CredentialRow> topCreds = credCounts.entrySet().stream()
                .sorted((a, b) -> Long.compare(b.getValue().get(), a.getValue().get()))
                .limit(15)
                .map(e -> new CredentialRow(e.getKey(), e.getValue().get()))
                .toList();
        credentialsList.setAll(topCreds);
    }

    private void pollRmiState() {
        try {
            if (rmiManager == null) {
                rmiManager = RmiHelper.lookupManager();
            }
            List<SensorStatus> sensors = rmiManager.getSensors();
            Set<String> blocked = rmiManager.getBlockedIps();
            long online = sensors.stream().filter(SensorStatus::isOnline).count();
            List<String> sortedBlocked = blocked.stream().sorted(Comparator.naturalOrder()).toList();

            Platform.runLater(() -> {
                rmiStatusLabel.setText(HoneyGridConfig.isRmiTlsEnabled()
                        ? "RMI Manager: Connected (TLS)"
                        : "RMI Manager: Connected");
                rmiStatusLabel.getStyleClass().setAll("status-pill-ok");

                SensorStatus previouslySelected = sensorsTable.getSelectionModel().getSelectedItem();
                String selectedId = previouslySelected != null ? previouslySelected.getSensorId() : null;
                sensorsList.setAll(sensors);
                if (selectedId != null) {
                    for (SensorStatus s : sensorsList) {
                        if (selectedId.equals(s.getSensorId())) {
                            sensorsTable.getSelectionModel().select(s);
                            break;
                        }
                    }
                }

                blockedIpsList.setAll(sortedBlocked);
                kpiSensorsValue.setText(online + " / " + sensors.size());
                kpiBlockedValue.setText(String.valueOf(sortedBlocked.size()));
            });
        } catch (Exception e) {
            rmiManager = null;
            Platform.runLater(() -> {
                rmiStatusLabel.setText("RMI Manager: Offline");
                rmiStatusLabel.getStyleClass().setAll("status-pill-err");
            });
        }
    }

    private void launchLabDemoAsync() {
        if (!demoRunning.compareAndSet(false, true)) {
            setFeedback("Lab attack demo is already running...");
            return;
        }
        setFeedback("Running 4-stage lab attack simulation (Brute Force, Port Scan, Credential Stuffing, HTTPS/TLS)...");
        backgroundPool.execute(() -> {
            try {
                AttackSimulatorMain.runFullDemo(
                        "localhost", 2222,
                        "localhost", 2323,
                        "localhost", 8080,
                        "localhost", 8443
                );
                setFeedback("Lab attack simulation finished. Inspect alerts or block an IP over RMI.");
            } catch (Exception ex) {
                setFeedback("Lab demo error: " + ex.getMessage());
            } finally {
                demoRunning.set(false);
            }
        });
    }

    private void exportCsvAsync() {
        List<AttackEvent> eventsSnapshot = new ArrayList<>(eventsList);
        List<SecurityAlert> alertsSnapshot = new ArrayList<>(alertsList);
        backgroundPool.execute(() -> {
            try {
                Path logsDir = Path.of("logs");
                Files.createDirectories(logsDir);
                String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
                Path csvFile = logsDir.resolve("honeygrid-report-" + stamp + ".csv");

                StringBuilder sb = new StringBuilder();
                sb.append("SECTION,TIME,SENSOR_OR_RULE,SERVICE_OR_SEVERITY,SOURCE_IP,COUNTRY,DETAILS\n");
                for (AttackEvent e : eventsSnapshot) {
                    sb.append(String.format("EVENT,%s,%s,%s,%s,\"%s\",\"%s\"%n",
                            e.getFormattedTime(), e.getSensorId(), e.getServiceType(),
                            e.getSourceIp(), safeCsv(e.getCountry()), safeCsv(e.getDetailsSummary())));
                }
                for (SecurityAlert a : alertsSnapshot) {
                    sb.append(String.format("ALERT,%s,%s,%s,%s,\"%s\",\"%s\"%n",
                            a.getFormattedTime(), a.getRuleName(), a.getSeverity(),
                            a.getSourceIp(), safeCsv(a.getCountry()), safeCsv(a.getSummary())));
                }
                Files.writeString(csvFile, sb.toString());
                setFeedback("Exported " + eventsSnapshot.size() + " events and " + alertsSnapshot.size()
                        + " alerts to " + csvFile.toAbsolutePath());
            } catch (IOException ex) {
                setFeedback("CSV export failed: " + ex.getMessage());
            }
        });
    }

    private String safeCsv(String value) {
        return value == null ? "" : value.replace("\"", "'");
    }

    private void toggleSelectedSensor(boolean enable) {
        SensorStatus sel = sensorsTable.getSelectionModel().getSelectedItem();
        if (sel == null) {
            setFeedback("Select a sensor in the table first.");
            return;
        }
        String id = sel.getSensorId();
        backgroundPool.execute(() -> {
            try {
                if (rmiManager != null) {
                    rmiManager.setSensorEnabled(id, enable);
                    setFeedback("RMI command sent: Sensor '" + id + "' -> " + (enable ? "ACTIVE" : "PAUSED"));
                    pollRmiState();
                }
            } catch (Exception ex) {
                setFeedback("RMI error toggling sensor: " + ex.getMessage());
            }
        });
    }

    private void blockIpAsync(String ip) {
        backgroundPool.execute(() -> {
            try {
                if (rmiManager == null) {
                    pollRmiState();
                }
                if (rmiManager != null) {
                    rmiManager.blockIp(ip);
                    setFeedback("RMI Active Defense: Blocked IP " + ip + " across all HoneyGrid sensors.");
                    pollRmiState();
                } else {
                    setFeedback("Cannot block IP: RMI Manager is offline.");
                }
            } catch (Exception ex) {
                setFeedback("RMI error blocking IP: " + ex.getMessage());
            }
        });
    }

    private void unblockIpAsync(String ip) {
        backgroundPool.execute(() -> {
            try {
                if (rmiManager != null) {
                    rmiManager.unblockIp(ip);
                    setFeedback("RMI Active Defense: Unblocked IP " + ip);
                    pollRmiState();
                }
            } catch (Exception ex) {
                setFeedback("RMI error unblocking IP: " + ex.getMessage());
            }
        });
    }

    private void clearFeed() {
        eventsList.clear();
        alertsList.clear();
        ipCounts.clear();
        serviceCounts.clear();
        credCounts.clear();
        totalEventCounter.set(0);
        totalAlertCounter.set(0);
        kpiEventsValue.setText("0");
        kpiAlertsValue.setText("0");
        refreshCharts();
        setFeedback("Cleared local dashboard feed.");
    }

    private void setFeedback(String message) {
        Platform.runLater(() -> feedbackLabel.setText(message));
    }

    @Override
    public void stop() {
        backgroundPool.shutdownNow();
        JmsHelper.closeQuietly(jmsSession);
        JmsHelper.closeQuietly(jmsConnection);
    }
}
