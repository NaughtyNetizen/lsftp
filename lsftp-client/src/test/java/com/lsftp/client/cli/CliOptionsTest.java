package com.lsftp.client.cli;

import org.junit.jupiter.api.Test;

import java.nio.file.Path;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** 启动参数与环境变量解析。 */
class CliOptionsTest {

    @Test
    void parsesAllArguments() {
        CliOptions o = CliOptions.parse(new String[]{
                "--server", "https://server:8443",
                "--keystore", "certs/client-a.p12",
                "--keystore-password", "kpw",
                "--truststore", "certs/ca.p12",
                "--truststore-password", "tpw"}, Map.of());
        assertEquals("https://server:8443", o.server());
        assertEquals(Path.of("certs/client-a.p12"), o.keystore());
        assertEquals("kpw", o.keystorePassword());
        assertEquals(Path.of("certs/ca.p12"), o.truststore());
        assertEquals("tpw", o.truststorePassword());
        assertTrue(o.isTls());
    }

    @Test
    void supportsEqualsForm() {
        CliOptions o = CliOptions.parse(new String[]{"--server=https://h:1", "--keystore-password=abc"}, Map.of());
        assertEquals("https://h:1", o.server());
        assertEquals("abc", o.keystorePassword());
    }

    @Test
    void fallsBackToEnvironment() {
        CliOptions o = CliOptions.parse(new String[0], Map.of(
                "LSFTP_SERVER", "https://env:8443",
                "LSFTP_KEYSTORE", "env-client.p12",
                "LSFTP_KEYSTORE_PASSWORD", "ekpw",
                "LSFTP_TRUSTSTORE", "env-ca.p12",
                "LSFTP_TRUSTSTORE_PASSWORD", "etpw"));
        assertEquals("https://env:8443", o.server());
        assertEquals(Path.of("env-client.p12"), o.keystore());
        assertEquals("ekpw", o.keystorePassword());
        assertEquals(Path.of("env-ca.p12"), o.truststore());
        assertEquals("etpw", o.truststorePassword());
    }

    @Test
    void argumentsOverrideEnvironment() {
        CliOptions o = CliOptions.parse(new String[]{"--server", "https://arg:8443"},
                Map.of("LSFTP_SERVER", "https://env:8443"));
        assertEquals("https://arg:8443", o.server());
    }

    @Test
    void defaultsToHttpsLocalhost() {
        CliOptions o = CliOptions.parse(new String[0], Map.of());
        assertEquals("https://localhost:8443", o.server());
        assertNull(o.keystore());
        assertTrue(o.isTls());
    }

    @Test
    void httpServerIsNotTls() {
        CliOptions o = CliOptions.parse(new String[]{"--server", "http://127.0.0.1:9999"}, Map.of());
        assertFalse(o.isTls());
    }

    @Test
    void unknownOptionFails() {
        assertThrows(IllegalArgumentException.class, () -> CliOptions.parse(new String[]{"--bogus", "x"}, Map.of()));
    }

    @Test
    void missingValueFails() {
        assertThrows(IllegalArgumentException.class, () -> CliOptions.parse(new String[]{"--server"}, Map.of()));
    }

    @Test
    void trailingSlashIsTrimmed() {
        CliOptions o = CliOptions.parse(new String[]{"--server", "https://h:8443/"}, Map.of());
        assertEquals("https://h:8443", o.server());
    }
}