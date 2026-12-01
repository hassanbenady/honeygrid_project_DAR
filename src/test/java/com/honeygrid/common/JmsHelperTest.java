package com.honeygrid.common;

import org.junit.jupiter.api.Test;

import javax.jms.ConnectionFactory;
import javax.jms.Topic;
import javax.naming.Context;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

class JmsHelperTest {

    @Test
    void loadsJndiPropertiesAndResolvesLogicalJmsResources() throws Exception {
        Context ctx = JmsHelper.createJndiContext();
        try {
            ConnectionFactory cf = (ConnectionFactory) ctx.lookup(HoneyGridConfig.JNDI_CONNECTION_FACTORY);
            Topic eventsTopic = (Topic) ctx.lookup(HoneyGridConfig.JNDI_EVENTS_TOPIC);
            Topic alertsTopic = (Topic) ctx.lookup(HoneyGridConfig.JNDI_ALERTS_TOPIC);

            assertNotNull(cf);
            assertEquals("honeygrid.events", eventsTopic.getTopicName());
            assertEquals("honeygrid.alerts", alertsTopic.getTopicName());
        } finally {
            JmsHelper.closeQuietly(ctx);
        }
    }
}
