package com.honeygrid.common;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import javax.jms.Connection;
import javax.jms.ConnectionFactory;
import javax.jms.DeliveryMode;
import javax.jms.JMSException;
import javax.jms.MessageConsumer;
import javax.jms.MessageProducer;
import javax.jms.ObjectMessage;
import javax.jms.Session;
import javax.jms.Topic;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import java.io.IOException;
import java.io.InputStream;
import java.io.Serializable;
import java.util.Properties;

/**
 * Helper encapsulating JNDI directory lookups (loaded from /jndi.properties)
 * and JMS Topic session lifecycle.
 *
 * Security best practice: restricts ActiveMQ ObjectMessage deserialization
 * explicitly to HoneyGrid domain classes (com.honeygrid.common,java.lang,java.util).
 */
public final class JmsHelper {

    private static final Logger LOG = LoggerFactory.getLogger(JmsHelper.class);

    static {
        // Explicit deserialization allowlist for ActiveMQ ObjectMessage
        System.setProperty(
                "org.apache.activemq.SERIALIZABLE_PACKAGES",
                "com.honeygrid.common,java.lang,java.util"
        );
    }

    private JmsHelper() {
    }

    /**
     * Builds a JNDI InitialContext from classpath /jndi.properties, allowing
     * optional environment/system-property overrides for Docker deployments.
     */
    public static Context createJndiContext() throws NamingException {
        Properties env = new Properties();
        try (InputStream is = JmsHelper.class.getResourceAsStream("/jndi.properties")) {
            if (is != null) {
                env.load(is);
            } else {
                LOG.warn("/jndi.properties not found on classpath; using built-in JNDI defaults.");
                env.put(Context.INITIAL_CONTEXT_FACTORY, "org.apache.activemq.jndi.ActiveMQInitialContextFactory");
                env.put(Context.PROVIDER_URL, "tcp://localhost:61616");
                env.put("connectionFactoryNames", HoneyGridConfig.JNDI_CONNECTION_FACTORY);
                env.put("topic." + HoneyGridConfig.JNDI_EVENTS_TOPIC, "honeygrid.events");
                env.put("topic." + HoneyGridConfig.JNDI_ALERTS_TOPIC, "honeygrid.alerts");
            }
        } catch (IOException e) {
            throw new NamingException("Failed to load /jndi.properties: " + e.getMessage());
        }

        // Allow runtime override (e.g., tcp://activemq:61616 inside Docker Compose)
        String explicitBrokerProp = System.getProperty("honeygrid.broker.url");
        String explicitBrokerEnv = System.getenv("HONEYGRID_BROKER_URL");
        if (explicitBrokerProp != null && !explicitBrokerProp.isBlank()) {
            env.put(Context.PROVIDER_URL, explicitBrokerProp.trim());
        } else if (explicitBrokerEnv != null && !explicitBrokerEnv.isBlank()) {
            env.put(Context.PROVIDER_URL, explicitBrokerEnv.trim());
        }

        return new InitialContext(env);
    }

    public static Connection createConnection(String clientId) throws NamingException, JMSException {
        Context ctx = createJndiContext();
        try {
            ConnectionFactory factory = (ConnectionFactory) ctx.lookup(HoneyGridConfig.JNDI_CONNECTION_FACTORY);
            Connection connection = factory.createConnection();
            if (clientId != null && !clientId.isBlank()) {
                connection.setClientID(clientId);
            }
            connection.start();
            return connection;
        } finally {
            closeQuietly(ctx);
        }
    }

    public static Topic lookupTopic(String jndiTopicName) throws NamingException {
        Context ctx = createJndiContext();
        try {
            return (Topic) ctx.lookup(jndiTopicName);
        } finally {
            closeQuietly(ctx);
        }
    }

    public static MessageProducer createTopicProducer(Session session, String jndiTopicName)
            throws NamingException, JMSException {
        Topic topic = lookupTopic(jndiTopicName);
        MessageProducer producer = session.createProducer(topic);
        producer.setDeliveryMode(DeliveryMode.NON_PERSISTENT);
        return producer;
    }

    public static MessageConsumer createTopicSubscriber(Session session, String jndiTopicName, String durableName)
            throws NamingException, JMSException {
        Topic topic = lookupTopic(jndiTopicName);
        if (durableName != null && !durableName.isBlank()) {
            return session.createDurableSubscriber(topic, durableName);
        }
        return session.createConsumer(topic);
    }

    public static void publishObject(Session session, MessageProducer producer, Serializable payload)
            throws JMSException {
        ObjectMessage msg = session.createObjectMessage(payload);
        producer.send(msg);
    }

    public static void closeQuietly(Context ctx) {
        if (ctx != null) {
            try {
                ctx.close();
            } catch (NamingException ignored) {
            }
        }
    }

    public static void closeQuietly(Connection conn) {
        if (conn != null) {
            try {
                conn.close();
            } catch (JMSException e) {
                LOG.debug("Error closing JMS connection: {}", e.getMessage());
            }
        }
    }

    public static void closeQuietly(Session session) {
        if (session != null) {
            try {
                session.close();
            } catch (JMSException e) {
                LOG.debug("Error closing JMS session: {}", e.getMessage());
            }
        }
    }
}
