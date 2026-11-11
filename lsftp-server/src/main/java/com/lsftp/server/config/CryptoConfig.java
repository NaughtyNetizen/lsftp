package com.lsftp.server.config;

import com.lsftp.server.crypto.CryptoService;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Wires the at-rest encryption service.
 *
 * <p>The master key is read from {@code lsftp.master-key} (tests) or the {@code LSFTP_MASTER_KEY}
 * environment variable (deployment, compose secret). It must be Base64 of exactly 32 random bytes;
 * {@link CryptoService} fails fast at startup when it is missing or malformed.</p>
 */
@Configuration
public class CryptoConfig {

    @Bean
    public CryptoService cryptoService(
            @Value("${lsftp.master-key:${LSFTP_MASTER_KEY:}}") String masterKeyBase64) {
        return new CryptoService(masterKeyBase64);
    }
}