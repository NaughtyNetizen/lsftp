package com.lsftp.server.config;

import org.apache.catalina.connector.Connector;
import org.apache.coyote.AbstractProtocol;
import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.apache.tomcat.util.net.AbstractEndpoint;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;

import java.lang.reflect.Field;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Long connection requirements (PDF p36, design doc §3.1 / §6.3): explicit keep-alive with no
 * per-connection request cap, plus bounded connections/threads against resource exhaustion.
 */
class TomcatConfigTest {

    private final TomcatConfig config = new TomcatConfig();

    @Test
    void connectorEnforcesConnectionAndKeepAliveLimits() throws Exception {
        Connector connector = new Connector("org.apache.coyote.http11.Http11NioProtocol");

        config.lsftpConnectorCustomizer().customize(connector);

        AbstractHttp11Protocol<?> protocol = (AbstractHttp11Protocol<?>) connector.getProtocolHandler();
        assertThat(protocol.getMaxConnections()).isEqualTo(200);
        assertThat(protocol.getMaxThreads()).isEqualTo(50);
        assertThat(protocol.getConnectionTimeout()).isEqualTo(20_000);
        assertThat(protocol.getKeepAliveTimeout()).isEqualTo(60_000);
        // -1: a single connection may carry unlimited requests (no forced reconnect).
        // Tomcat's getter answers 1 until the endpoint is bound, so read the configured field.
        assertThat(configuredMaxKeepAliveRequests(protocol)).isEqualTo(-1);
    }

    private static int configuredMaxKeepAliveRequests(AbstractHttp11Protocol<?> protocol) throws Exception {
        Field endpointField = AbstractProtocol.class.getDeclaredField("endpoint");
        endpointField.setAccessible(true);
        Object endpoint = endpointField.get(protocol);
        Field field = AbstractEndpoint.class.getDeclaredField("maxKeepAliveRequests");
        field.setAccessible(true);
        return field.getInt(endpoint);
    }

    @Test
    void webServerFactoryRegistersTheConnectorCustomizer() {
        TomcatServletWebServerFactory factory = new TomcatServletWebServerFactory();

        config.lsftpTomcatCustomizer(config.lsftpConnectorCustomizer()).customize(factory);

        assertThat(factory.getTomcatConnectorCustomizers()).hasSize(1);
    }
}