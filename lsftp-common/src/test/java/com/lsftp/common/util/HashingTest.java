package com.lsftp.common.util;

import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;

import static org.junit.jupiter.api.Assertions.*;

class HashingTest {

    @Test
    void sha256HexMatchesKnownVectorForAbc() {
        assertEquals("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
                Hashing.sha256Hex("abc".getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void sha256HexMatchesKnownVectorForEmptyInput() {
        assertEquals("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                Hashing.sha256Hex(new byte[0]));
    }

    @Test
    void streamingHashEqualsByteArrayHash() throws Exception {
        byte[] data = new byte[300_000];
        for (int i = 0; i < data.length; i++) {
            data[i] = (byte) (i % 251);
        }
        String fromStream = Hashing.sha256Hex(new ByteArrayInputStream(data));
        assertEquals(Hashing.sha256Hex(data), fromStream);
    }

    @Test
    void hexEqualsIsTrueForSameHashIgnoringCase() {
        String h = Hashing.sha256Hex("abc".getBytes(StandardCharsets.UTF_8));
        assertTrue(Hashing.hexEquals(h, h.toUpperCase()));
    }

    @Test
    void hexEqualsIsFalseForDifferentOrNullHash() {
        String h = Hashing.sha256Hex("abc".getBytes(StandardCharsets.UTF_8));
        assertFalse(Hashing.hexEquals(h, null));
        assertFalse(Hashing.hexEquals(h, h.substring(1) + "0"));
    }
}