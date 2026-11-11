package com.lsftp.server.crypto;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.exception.LsftpException;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * At-rest encryption (design doc §6.2).
 *
 * <p>Every file gets a random AES-256 data encryption key (DEK). The DEK is wrapped with the
 * master key using AES-256-GCM and stored in {@code files.dek_wrapped}. File content is stored as
 * a sequence of independently encrypted 64 KiB chunks: {@code nonce(12) || ciphertext || tag(16)},
 * which allows chunk-aligned random access for download resume.</p>
 *
 * <p>The master key is supplied as Base64 of exactly 32 bytes (environment variable
 * {@code LSFTP_MASTER_KEY}); an absent or malformed key fails fast at construction time.</p>
 */
public class CryptoService {

    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String KEY_ALGORITHM = "AES";
    private static final int MASTER_KEY_BYTES = 32;
    private static final int DEK_BITS = 256;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;

    private final SecureRandom random = new SecureRandom();
    private final SecretKey masterKey;

    public CryptoService(String masterKeyBase64) {
        if (masterKeyBase64 == null || masterKeyBase64.isBlank()) {
            throw new IllegalStateException(
                    "LSFTP master key missing: set LSFTP_MASTER_KEY (Base64 of 32 random bytes)");
        }
        byte[] decoded;
        try {
            decoded = Base64.getDecoder().decode(masterKeyBase64.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalStateException("LSFTP master key is not valid Base64", e);
        }
        if (decoded.length != MASTER_KEY_BYTES) {
            throw new IllegalStateException(
                    "LSFTP master key must decode to exactly 32 bytes (got " + decoded.length + ")");
        }
        this.masterKey = new SecretKeySpec(decoded, KEY_ALGORITHM);
    }

    /** Generates a fresh per-file AES-256 data encryption key. */
    public SecretKey generateDek() {
        try {
            KeyGenerator generator = KeyGenerator.getInstance(KEY_ALGORITHM);
            generator.init(DEK_BITS, random);
            return generator.generateKey();
        } catch (GeneralSecurityException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "DEK generation failed", e);
        }
    }

    /** Wraps a DEK with the master key: {@code Base64(nonce12 || ciphertext || tag16)}. */
    public String wrapDek(SecretKey dek) {
        byte[] blob = encrypt(masterKey, dek.getEncoded());
        return Base64.getEncoder().encodeToString(blob);
    }

    /** Reverses {@link #wrapDek(SecretKey)}; any tampering or wrong master key is rejected. */
    public SecretKey unwrapDek(String wrapped) {
        byte[] blob;
        try {
            blob = Base64.getDecoder().decode(wrapped);
        } catch (IllegalArgumentException | NullPointerException e) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "wrapped DEK is not valid Base64", e);
        }
        return new SecretKeySpec(decrypt(masterKey, blob), KEY_ALGORITHM);
    }

    /** Encrypts one chunk with a fresh random nonce: {@code nonce12 || ciphertext || tag16}. */
    public byte[] encryptChunk(SecretKey dek, byte[] plaintext) {
        return encrypt(dek, plaintext);
    }

    /** Decrypts one chunk; GCM authentication failure (tampering) always throws. */
    public byte[] decryptChunk(SecretKey dek, byte[] blob) {
        return decrypt(dek, blob);
    }

    private byte[] encrypt(SecretKey key, byte[] plaintext) {
        try {
            byte[] nonce = new byte[NONCE_BYTES];
            random.nextBytes(nonce);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            byte[] ciphertext = cipher.doFinal(plaintext);
            return ByteBuffer.allocate(nonce.length + ciphertext.length)
                    .put(nonce)
                    .put(ciphertext)
                    .array();
        } catch (GeneralSecurityException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "encryption failed", e);
        }
    }

    private byte[] decrypt(SecretKey key, byte[] blob) {
        if (blob == null || blob.length < NONCE_BYTES + TAG_BYTES) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "encrypted blob is truncated");
        }
        try {
            byte[] nonce = new byte[NONCE_BYTES];
            System.arraycopy(blob, 0, nonce, 0, NONCE_BYTES);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, nonce));
            return cipher.doFinal(blob, NONCE_BYTES, blob.length - NONCE_BYTES);
        } catch (GeneralSecurityException e) {
            // AEADBadTagException: ciphertext, nonce or tag was modified -> refuse to release plaintext
            throw new LsftpException(ErrorCode.INTERNAL, "decryption failed: integrity check rejected data", e);
        }
    }
}