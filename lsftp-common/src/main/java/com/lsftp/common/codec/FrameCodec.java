package com.lsftp.common.codec;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.io.IOException;
import java.io.InputStream;

public final class FrameCodec {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private FrameCodec() {
    }

    public static byte[] encode(Object dto) {
        try {
            return MAPPER.writeValueAsBytes(dto);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("frame encode failed: " + dto.getClass().getSimpleName(), e);
        }
    }

    public static String encodeToString(Object dto) {
        try {
            return MAPPER.writeValueAsString(dto);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("frame encode failed: " + dto.getClass().getSimpleName(), e);
        }
    }

    public static <T> T decode(byte[] body, Class<T> type) {
        try {
            return MAPPER.readValue(body, type);
        } catch (IOException e) {
            throw new FrameDecodeException("frame decode failed for " + type.getSimpleName(), e);
        }
    }

    public static <T> T decode(InputStream body, Class<T> type) {
        try {
            return MAPPER.readValue(body, type);
        } catch (IOException e) {
            throw new FrameDecodeException("frame decode failed for " + type.getSimpleName(), e);
        }
    }
}