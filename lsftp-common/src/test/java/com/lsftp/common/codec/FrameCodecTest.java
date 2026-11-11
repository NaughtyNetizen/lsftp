package com.lsftp.common.codec;

import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.ErrorFrame;
import com.lsftp.common.dto.FileEntry;
import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.UploadInitRequest;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class FrameCodecTest {

    @Test
    void loginRequestRoundTrips() {
        LoginRequest req = new LoginRequest("alice", "abcd1234");
        byte[] encoded = FrameCodec.encode(req);
        LoginRequest decoded = FrameCodec.decode(encoded, LoginRequest.class);
        assertEquals(req, decoded);
    }

    @Test
    void uploadInitRoundTrips() {
        UploadInitRequest req = new UploadInitRequest("报告.pdf", 1_048_576L,
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assertEquals(req, FrameCodec.decode(FrameCodec.encode(req), UploadInitRequest.class));
    }

    @Test
    void nestedCatalogResponseRoundTrips() {
        CatalogResponse resp = new CatalogResponse(List.of(
                new FileEntry("f-1", "a.txt", 10L, "aa", "2026-11-11T10:00:00Z"),
                new FileEntry("f-2", "b.txt", 20L, "bb", "2026-11-11T11:00:00Z")));
        assertEquals(resp, FrameCodec.decode(FrameCodec.encode(resp), CatalogResponse.class));
    }

    @Test
    void errorFrameRoundTrips() {
        ErrorFrame err = new ErrorFrame(4031, "forbidden");
        assertEquals(err, FrameCodec.decode(FrameCodec.encode(err), ErrorFrame.class));
    }

    @Test
    void unknownJsonPropertiesAreIgnored() {
        String json = "{\"username\":\"alice\",\"password\":\"abcd1234\",\"extra\":123}";
        LoginRequest decoded = FrameCodec.decode(json.getBytes(StandardCharsets.UTF_8), LoginRequest.class);
        assertEquals(new LoginRequest("alice", "abcd1234"), decoded);
    }

    @Test
    void malformedJsonThrowsFrameDecodeException() {
        assertThrows(FrameDecodeException.class,
                () -> FrameCodec.decode("{not json".getBytes(StandardCharsets.UTF_8), LoginRequest.class));
    }

    @Test
    void encodeToStringProducesUtf8Json() {
        String json = FrameCodec.encodeToString(new ErrorFrame(4001, "非法文件名"));
        assertTrue(json.contains("非法文件名"));
        assertTrue(json.contains("4001"));
    }
}