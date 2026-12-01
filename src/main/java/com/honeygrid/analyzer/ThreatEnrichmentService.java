package com.honeygrid.analyzer;

import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.honeygrid.common.AttackEvent;
import com.honeygrid.common.HoneyGridConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Enriches attacker IP addresses using external REST APIs:
 * 1. ip-api.com (GeoIP country & ISP, no key required)
 * 2. AbuseIPDB v2 API (reputation score 0-100 when ABUSEIPDB_API_KEY is configured)
 *
 * Includes thread-safe caching and deterministic lab fallback profiles so
 * demonstrations work reliably even offline or against local Docker networks.
 */
public class ThreatEnrichmentService {

    private static final Logger LOG = LoggerFactory.getLogger(ThreatEnrichmentService.class);

    public record IpIntel(String country, String isp, int abuseScore, long fetchedAtMs) {}

    private static final long CACHE_TTL_MS = 10 * 60 * 1000L; // 10 minutes
    private final ConcurrentHashMap<String, IpIntel> cache = new ConcurrentHashMap<>();
    private final HttpClient httpClient = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(2))
            .build();

    // Known lab/demo threat profiles (used as instant fallback if offline or no AbuseIPDB key)
    private static final Map<String, IpIntel> LAB_KNOWN_PROFILES = Map.of(
            "185.220.101.42", new IpIntel("Germany (DE)", "Tor Exit Node / Zwiebelfreunde", 96, 0),
            "45.155.205.99",  new IpIntel("Russia (RU)", "Bulletproof Hosting AS", 84, 0),
            "91.240.118.172", new IpIntel("Netherlands (NL)", "Cloud Scanner VPS", 68, 0),
            "194.26.135.88",  new IpIntel("France (FR)", "External Botnet Relay", 42, 0),
            "103.214.20.15",  new IpIntel("Singapore (SG)", "APAC Proxy Node", 35, 0)
    );

    public void enrich(AttackEvent event) {
        if (event == null || event.getSourceIp() == null) {
            return;
        }
        IpIntel intel = lookup(event.getSourceIp());
        event.setCountry(intel.country());
        event.setIsp(intel.isp());
        event.setAbuseScore(intel.abuseScore());
    }

    public IpIntel lookup(String ip) {
        if (ip == null || ip.isBlank()) {
            return new IpIntel("Unknown", "Unknown", 0, System.currentTimeMillis());
        }

        IpIntel cached = cache.get(ip);
        if (cached != null && (System.currentTimeMillis() - cached.fetchedAtMs()) < CACHE_TTL_MS) {
            return cached;
        }

        if (isPrivateOrLoopback(ip)) {
            IpIntel local = new IpIntel("Local Lab", "Private/Loopback Network", 0, System.currentTimeMillis());
            cache.put(ip, local);
            return local;
        }

        String country = "Unknown";
        String isp = "Unknown";
        int abuseScore = -1;

        // 1. Live GeoIP lookup via ip-api.com
        if (HoneyGridConfig.isGeoIpEnabled()) {
            try {
                String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8);
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create("http://ip-api.com/json/" + encoded + "?fields=status,country,countryCode,isp"))
                        .timeout(Duration.ofSeconds(2))
                        .GET()
                        .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() == 200) {
                    JsonObject json = JsonParser.parseString(resp.body()).getAsJsonObject();
                    if ("success".equalsIgnoreCase(getStr(json, "status"))) {
                        String c = getStr(json, "country");
                        String code = getStr(json, "countryCode");
                        country = code.isEmpty() ? c : c + " (" + code + ")";
                        isp = getStr(json, "isp");
                    }
                }
            } catch (Exception e) {
                LOG.debug("GeoIP external lookup skipped for {}: {}", ip, e.getMessage());
            }
        }

        // 2. Live AbuseIPDB lookup (when ABUSEIPDB_API_KEY env var is provided)
        String apiKey = HoneyGridConfig.getAbuseIpDbApiKey();
        if (!apiKey.isBlank()) {
            try {
                String encoded = URLEncoder.encode(ip, StandardCharsets.UTF_8);
                HttpRequest req = HttpRequest.newBuilder()
                        .uri(URI.create("https://api.abuseipdb.com/api/v2/check?ipAddress=" + encoded + "&maxAgeInDays=90"))
                        .header("Key", apiKey)
                        .header("Accept", "application/json")
                        .timeout(Duration.ofSeconds(3))
                        .GET()
                        .build();
                HttpResponse<String> resp = httpClient.send(req, HttpResponse.BodyHandlers.ofString());
                if (resp.statusCode() == 200) {
                    JsonObject root = JsonParser.parseString(resp.body()).getAsJsonObject();
                    if (root.has("data") && root.get("data").isJsonObject()) {
                        JsonObject data = root.getAsJsonObject("data");
                        if (data.has("abuseConfidenceScore")) {
                            abuseScore = data.get("abuseConfidenceScore").getAsInt();
                        }
                        if ("Unknown".equals(isp) && data.has("isp") && !data.get("isp").isJsonNull()) {
                            isp = data.get("isp").getAsString();
                        }
                    }
                }
            } catch (Exception e) {
                LOG.debug("AbuseIPDB lookup skipped for {}: {}", ip, e.getMessage());
            }
        }

        // 3. Fallback to lab threat-intel profiles when offline or API key not set
        IpIntel labProfile = LAB_KNOWN_PROFILES.get(ip);
        if (labProfile != null) {
            if ("Unknown".equals(country)) {
                country = labProfile.country();
            }
            if ("Unknown".equals(isp)) {
                isp = labProfile.isp();
            }
            if (abuseScore < 0) {
                abuseScore = labProfile.abuseScore();
            }
        } else if (abuseScore < 0) {
            abuseScore = 10;
        }

        IpIntel resolved = new IpIntel(country, isp, abuseScore, System.currentTimeMillis());
        cache.put(ip, resolved);
        return resolved;
    }

    private boolean isPrivateOrLoopback(String ip) {
        return ip.equals("127.0.0.1")
                || ip.equals("0:0:0:0:0:0:0:1")
                || ip.equals("::1")
                || ip.startsWith("10.")
                || ip.startsWith("192.168.")
                || ip.startsWith("172.16.")
                || ip.startsWith("172.17.")
                || ip.startsWith("172.18.")
                || ip.startsWith("172.19.")
                || ip.startsWith("172.2");
    }

    private String getStr(JsonObject obj, String key) {
        return obj.has(key) && !obj.get(key).isJsonNull() ? obj.get(key).getAsString() : "";
    }
}
