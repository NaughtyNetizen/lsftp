package com.lsftp.server.crypto;

import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.exception.LsftpException;
import org.junit.jupiter.api.Test;

import javax.crypto.SecretKey;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Defensive unit tests for the at-rest encryption layer (design doc §6.2).
 * Verifies AES-256-GCM round trips and that ANY tampering is rejected.
 */
class CryptoServiceTest {

    private static final SecureRandom RANDOM = new SecureRandom();

    private static String randomMasterKeyBase64() {
        byte[] key = new byte[32];
        RANDOM.nextBytes(key);
        return Base64.getEncoder().encodeToString(key);
    }

    private final CryptoService crypto = new CryptoService(randomMasterKeyBase64());

    @Test
    void generateDekProducesDistinct256BitAesKeys() {
        SecretKey first = crypto.generateDek();
        SecretKey second = crypto.generateDek();

        assertThat(first.getAlgorithm()).isEqualTo("AES");
        assertThat(first.getEncoded()).hasSize(32);
        assertThat(second.getEncoded()).hasSize(32);
        assertThat(first.getEncoded()).isNotEqualTo(second.getEncoded());
    }

    @Test
    void chunkRoundTripPreservesPlaintext() {
        SecretKey dek = crypto.generateDek();
        byte[] plaintext = "LSFTP chunk payload".getBytes(StandardCharsets.UTF_8);

        byte[] blob = crypto.encryptChunk(dek, plaintext);

        assertThat(crypto.decryptChunk(dek, blob)).isEqualTo(plaintext);
    }

    @Test
    void chunkRoundTripWorksForEmptyAndFullSizeChunks() {
        SecretKey dek = crypto.generateDek();
        byte[] full = new byte[Protocol.CHUNK_SIZE];
        RANDOM.nextBytes(full);

        assertThat(crypto.decryptChunk(dek, crypto.encryptChunk(dek, new byte[0]))).isEmpty();
        assertThat(crypto.decryptChunk(dek, crypto.encryptChunk(dek, full))).isEqualTo(full);
    }

    @Test
    void chunkBlobLayoutIsNonceThenCiphertextThenTag() {
        SecretKey dek = crypto.generateDek();
        byte[] plaintext = new byte[100];
        RANDOM.nextBytes(plaintext);

        byte[] blob = crypto.encryptChunk(dek, plaintext);

        // 12 byte nonce + ciphertext (same length as plaintext) + 16 byte GCM tag
        assertThat(blob).hasSize(12 + plaintext.length + 16);
    }

    @Test
    void everyChunkUsesAFreshRandomNonce() {
        SecretKey dek = crypto.generateDek();
        byte[] plaintext = "same plaintext".getBytes(StandardCharsets.UTF_8);

        byte[] first = crypto.encryptChunk(dek, plaintext);
        byte[] second = crypto.encryptChunk(dek, plaintext);

        assertThat(first).isNotEqualTo(second);
        assertThat(java.util.Arrays.copyOfRange(first, 0, 12))
                .isNotEqualTo(java.util.Arrays.copyOfRange(second, 0, 12));
    }

    @Test
    void tamperedCiphertextIsRejected() {
        SecretKey dek = crypto.generateDek();
        byte[] blob = crypto.encryptChunk(dek, "attack me".getBytes(StandardCharsets.UTF_8));
        blob[12 + 3] ^= 0x01;

        assertThatThrownBy(() -> crypto.decryptChunk(dek, blob))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void tamperedNonceIsRejected() {
        SecretKey dek = crypto.generateDek();
        byte[] blob = crypto.encryptChunk(dek, "attack me".getBytes(StandardCharsets.UTF_8));
        blob[0] ^= 0x01;

        assertThatThrownBy(() -> crypto.decryptChunk(dek, blob))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void tamperedTagIsRejected() {
        SecretKey dek = crypto.generateDek();
        byte[] blob = crypto.encryptChunk(dek, "attack me".getBytes(StandardCharsets.UTF_8));
        blob[blob.length - 1] ^= 0x01;

        assertThatThrownBy(() -> crypto.decryptChunk(dek, blob))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void truncatedBlobIsRejected() {
        SecretKey dek = crypto.generateDek();

        assertThatThrownBy(() -> crypto.decryptChunk(dek, new byte[20]))
                .isInstanceOf(LsftpException.class);
        assertThatThrownBy(() -> crypto.decryptChunk(dek, new byte[0]))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void wrongDekIsRejected() {
        byte[] blob = crypto.encryptChunk(crypto.generateDek(), "secret".getBytes(StandardCharsets.UTF_8));
        SecretKey otherDek = crypto.generateDek();

        assertThatThrownBy(() -> crypto.decryptChunk(otherDek, blob))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void wrapUnwrapRoundTripPreservesDek() {
        SecretKey dek = crypto.generateDek();

        String wrapped = crypto.wrapDek(dek);
        SecretKey unwrapped = crypto.unwrapDek(wrapped);

        assertThat(unwrapped.getAlgorithm()).isEqualTo("AES");
        assertThat(unwrapped.getEncoded()).isEqualTo(dek.getEncoded());
        // Base64(nonce12 || ciphertext32 || tag16) = Base64(60 bytes)
        assertThat(Base64.getDecoder().decode(wrapped)).hasSize(60);
    }

    @Test
    void wrappedDekIsRandomisedPerCall() {
        SecretKey dek = crypto.generateDek();

        assertThat(crypto.wrapDek(dek)).isNotEqualTo(crypto.wrapDek(dek));
    }

    @Test
    void tamperedWrappedDekIsRejected() {
        String wrapped = crypto.wrapDek(crypto.generateDek());
        byte[] raw = Base64.getDecoder().decode(wrapped);
        raw[raw.length - 1] ^= 0x01;
        String tampered = Base64.getEncoder().encodeToString(raw);

        assertThatThrownBy(() -> crypto.unwrapDek(tampered))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void unwrapWithWrongMasterKeyIsRejected() {
        String wrapped = crypto.wrapDek(crypto.generateDek());
        CryptoService other = new CryptoService(randomMasterKeyBase64());

        assertThatThrownBy(() -> other.unwrapDek(wrapped))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void unwrapRejectsMalformedBase64AndShortInput() {
        assertThatThrownBy(() -> crypto.unwrapDek("not-base64!!"))
                .isInstanceOf(LsftpException.class);
        assertThatThrownBy(() -> crypto.unwrapDek(Base64.getEncoder().encodeToString(new byte[10])))
                .isInstanceOf(LsftpException.class);
    }

    @Test
    void masterKeyMustBePresentAndExactly32Bytes() {
        assertThatThrownBy(() -> new CryptoService(null)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService("")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService("   ")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService("!!!not-base64!!!")).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService(Base64.getEncoder().encodeToString(new byte[16])))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService(Base64.getEncoder().encodeToString(new byte[31])))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> new CryptoService(Base64.getEncoder().encodeToString(new byte[33])))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void validMasterKeyIsAccepted() {
        CryptoService service = new CryptoService(randomMasterKeyBase64());

        assertThat(service.generateDek()).isNotNull();
    }
}