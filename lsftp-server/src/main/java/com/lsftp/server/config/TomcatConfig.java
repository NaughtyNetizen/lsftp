package com.lsftp.server.config;

import org.apache.coyote.http11.AbstractHttp11Protocol;
import org.springframework.boot.web.embedded.tomcat.TomcatConnectorCustomizer;
import org.springframework.boot.web.embedded.tomcat.TomcatServletWebServerFactory;
import org.springframework.boot.web.server.WebServerFactoryCustomizer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Explicit Tomcat tuning (design doc §3.1 / §6.3, PDF p36 long connection requirement).
 *
 * <p>HTTP/1.1 persistent connections are mandatory for LSFTP: the client keeps one connection
 * alive with a 15 s heartbeat daemon, so the server must not close it after a fixed number of
 * requests ({@code maxKeepAliveRequests = -1}) and must tolerate idle periods
 * ({@code keepAliveTimeout = 60 s}). Connection and worker thread caps bound resource usage
 * under flood conditions.</p>
 */
@Configuration
public class TomcatConfig {

    public static final int MAX_CONNECTIONS = 200;
    public static final int MAX_THREADS = 50;
    public static final int CONNECTION_TIMEOUT_MS = 20_000;
    public static final int KEEP_ALIVE_TIMEOUT_MS = 60_000;
    /** -1 = unlimited requests per persistent connection (no forced reconnect). */
    public static final int MAX_KEEP_ALIVE_REQUESTS = -1;

    @Bean
    public TomcatConnectorCustomizer lsftpConnectorCustomizer() {
        return connector -> {
            if (connector.getProtocolHandler() instanceof AbstractHttp11Protocol<?> protocol) {
                protocol.setMaxConnections(MAX_CONNECTIONS);
                protocol.setMaxThreads(MAX_THREADS);
                protocol.setConnectionTimeout(CONNECTION_TIMEOUT_MS);
                protocol.setKeepAliveTimeout(KEEP_ALIVE_TIMEOUT_MS);
                protocol.setMaxKeepAliveRequests(MAX_KEEP_ALIVE_REQUESTS);
            }
        };
    }

    @Bean
    public WebServerFactoryCustomizer<TomcatServletWebServerFactory> lsftpTomcatCustomizer(
            TomcatConnectorCustomizer lsftpConnectorCustomizer) {
        return factory -> factory.addConnectorCustomizers(lsftpConnectorCustomizer);
    }
}