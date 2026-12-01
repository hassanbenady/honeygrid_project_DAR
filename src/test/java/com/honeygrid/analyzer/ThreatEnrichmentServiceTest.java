package com.honeygrid.analyzer;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ThreatEnrichmentServiceTest {

    @Test
    void classifiesLocalLoopbackAndResolvesKnownLabThreatProfile() {
        System.setProperty("honeygrid.geoip.enabled", "false");
        try {
            ThreatEnrichmentService service = new ThreatEnrichmentService();

            ThreatEnrichmentService.IpIntel local = service.lookup("127.0.0.1");
            assertEquals("Local Lab", local.country());
            assertEquals(0, local.abuseScore());

            ThreatEnrichmentService.IpIntel torNode = service.lookup("185.220.101.42");
            assertEquals("Germany (DE)", torNode.country());
            assertTrue(torNode.abuseScore() >= 90);
        } finally {
            System.clearProperty("honeygrid.geoip.enabled");
        }
    }
}
