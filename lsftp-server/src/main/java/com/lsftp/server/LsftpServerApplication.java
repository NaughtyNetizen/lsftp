package com.lsftp.server;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.autoconfigure.security.servlet.UserDetailsServiceAutoConfiguration;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/**
 * LSFTP server entry point (Software and System Security, experiment 1B).
 *
 * <p>Transport security: HTTPS with TLS 1.3 and mandatory client certificates (mTLS),
 * configured in {@code application.yml}. Long lived HTTP/1.1 connections are enforced by
 * {@link com.lsftp.server.config.TomcatConfig} (PDF p36 requirement).</p>
 *
 * <p>{@link UserDetailsServiceAutoConfiguration} is excluded: authentication is password + Token
 * against the database (AuthService), so Boot must not create a default in-memory user with a
 * generated password.</p>
 */
@SpringBootApplication(exclude = UserDetailsServiceAutoConfiguration.class)
@ConfigurationPropertiesScan
public class LsftpServerApplication {

    public static void main(String[] args) {
        SpringApplication.run(LsftpServerApplication.class, args);
    }
}