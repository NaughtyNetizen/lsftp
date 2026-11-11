package com.lsftp.server.web;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.DeleteRequest;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.domain.Role;
import com.lsftp.server.service.AuditService;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Defensive rejection tests (design doc §4 threat mapping): replay, timestamp window, version,
 * bounded bodies, path traversal, quota, ownership/RBAC and malformed input. These verify the
 * server REFUSES illegal input — no attack code, only protocol-level negative cases.
 */
class FrameValidationIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void replayedSequenceIsRejectedAndAudited() throws Exception {
        TestSession session = newSession("replay_user");
        assertThat(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), 5L, null, null)
                .getResponse().getStatus()).isEqualTo(200);

        assertError(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), 5L, null, null), ErrorCode.REPLAY);
        assertError(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), 4L, null, null), ErrorCode.REPLAY);

        assertThat(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), 6L, null, null)
                .getResponse().getStatus()).isEqualTo(200);
        assertThat(auditEntryRepository.findByEvent(AuditService.REPLAY)).hasSize(2);
    }

    @Test
    void timestampOutsideWindowIsRejected() throws Exception {
        TestSession session = newSession("clock_user");
        long now = System.currentTimeMillis();
        assertError(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), null,
                now - Protocol.TIMESTAMP_WINDOW_MS - 1000, null), ErrorCode.BAD_REQUEST);
        assertError(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), null,
                now + Protocol.TIMESTAMP_WINDOW_MS + 1000, null), ErrorCode.BAD_REQUEST);
        assertThat(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), null,
                now - Protocol.TIMESTAMP_WINDOW_MS + 2000, null)
                .getResponse().getStatus()).isEqualTo(200);
    }

    @Test
    void wrongVersionIsRejected() throws Exception {
        TestSession session = newSession("version_user");
        assertError(rawFrame(session, MessageType.CATALOG_REQUEST, FrameCodec.encode(new CatalogRequest()),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), null, null, "2"), ErrorCode.BAD_REQUEST);
    }

    @Test
    void unknownMessageTypeIsRejected() throws Exception {
        TestSession session = newSession("type_user");
        var result = mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                .with(request -> {
                    request.setRemoteAddr(session.ip);
                    return request;
                })
                .header(Protocol.H_VERSION, "1")
                .header(Protocol.H_TYPE, "ZZ")
                .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                .header(Protocol.H_TOKEN, session.token)
                .header(Protocol.H_SEQ, "1")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}")).andReturn();
        assertError(result, ErrorCode.BAD_REQUEST);
    }

    @Test
    void missingSequenceIsRejected() throws Exception {
        TestSession session = newSession("noseq_user");
        var result = mockMvc.perform(post(Protocol.FRAME_ENDPOINT)
                .with(request -> {
                    request.setRemoteAddr(session.ip);
                    return request;
                })
                .header(Protocol.H_VERSION, "1")
                .header(Protocol.H_TYPE, MessageType.CATALOG_REQUEST.code())
                .header(Protocol.H_TIMESTAMP, Long.toString(System.currentTimeMillis()))
                .header(Protocol.H_TOKEN, session.token)
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}")).andReturn();
        assertError(result, ErrorCode.BAD_REQUEST);
    }

    @Test
    void chunkBodyOver64KiBIsRejected() throws Exception {
        TestSession session = newSession("bigchunk_user");
        byte[] data = randomBytes(200 * 1024);
        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("big.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);

        byte[] oversized = new byte[Protocol.CHUNK_SIZE + 1];
        assertError(rawFrame(session, MessageType.UPLOAD_CHUNK, oversized,
                MediaType.APPLICATION_OCTET_STREAM_VALUE,
                Map.of(Protocol.H_UPLOAD_ID, init.uploadId(),
                        Protocol.H_OFFSET, "0",
                        Protocol.H_CHUNK_SHA256, Hashing.sha256Hex(oversized)),
                null, null, null), ErrorCode.TOO_LARGE);
    }

    @Test
    void controlFrameOver64KiBIsRejected() throws Exception {
        TestSession session = newSession("bigcontrol_user");
        UploadInitRequest request = new UploadInitRequest(
                "a".repeat(70_000), 10, Hashing.sha256Hex(new byte[10]));
        assertError(frame(session, MessageType.UPLOAD_INIT, request), ErrorCode.TOO_LARGE);
    }

    @Test
    void traversalFilenamesAreRejectedAndAudited() throws Exception {
        TestSession session = newSession("traversal_user");
        String sha = Hashing.sha256Hex(new byte[10]);
        for (String name : new String[]{"../evil", "a/b", "..\\x", "CON", "", "nul.txt"}) {
            assertError(frame(session, MessageType.UPLOAD_INIT, new UploadInitRequest(name, 10, sha)),
                    ErrorCode.BAD_REQUEST);
        }
        assertThat(auditEntryRepository.findByEvent(AuditService.TRAVERSAL)).isNotEmpty();
    }

    @Test
    void quotaExceededIsRejectedAndAudited() throws Exception {
        TestSession session = newSession("quota_user");
        long tooBig = serverProperties.getQuotaPerUserBytes() + 1;
        assertError(frame(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("huge.bin", tooBig, Hashing.sha256Hex(new byte[1]))),
                ErrorCode.TOO_LARGE);
        assertThat(auditEntryRepository.findByEvent(AuditService.QUOTA_EXCEEDED)).isNotEmpty();
    }

    @Test
    void unauthenticatedFrameIsRejected() throws Exception {
        assertError(frame(null, MessageType.CATALOG_REQUEST, new CatalogRequest()),
                ErrorCode.UNAUTHORIZED);
    }

    @Test
    void crossUserDownloadAndDeleteAreForbidden() throws Exception {
        TestSession alice = newSession("owner_a");
        TestSession bob = newSession("intruder_b");
        byte[] data = randomBytes(10 * 1024);
        var done = uploadFully(alice, "secret.bin", data);

        assertError(frame(bob, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), 0)),
                ErrorCode.FORBIDDEN);
        assertError(frame(bob, MessageType.DELETE_REQUEST, new DeleteRequest(done.fileId())),
                ErrorCode.FORBIDDEN);
        assertThat(auditEntryRepository.findByEvent(AuditService.FORBIDDEN)).hasSizeGreaterThanOrEqualTo(2);

        // owner still has the file untouched
        assertThat(download(alice, done.fileId(), 0)).isEqualTo(data);
    }

    @Test
    void adminCanDownloadAndDeleteAnyFile() throws Exception {
        TestSession alice = newSession("admin_owner");
        TestSession admin = newSession("root_admin", Role.ADMIN);
        byte[] data = randomBytes(10 * 1024);
        var done = uploadFully(alice, "shared.bin", data);

        assertThat(download(admin, done.fileId(), 0)).isEqualTo(data);
        var deleted = control(admin, MessageType.DELETE_REQUEST, new DeleteRequest(done.fileId()),
                MessageType.DELETE_RESPONSE, com.lsftp.common.dto.DeleteResponse.class);
        assertThat(deleted.deleted()).isTrue();
    }

    @Test
    void invalidInitParametersAreRejected() throws Exception {
        TestSession session = newSession("params_user");
        String sha = Hashing.sha256Hex(new byte[10]);
        assertError(frame(session, MessageType.UPLOAD_INIT, new UploadInitRequest("ok.bin", 0, sha)),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.UPLOAD_INIT, new UploadInitRequest("ok.bin", -5, sha)),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.UPLOAD_INIT, new UploadInitRequest("ok.bin", 10, "zz")),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("ok.bin", 10, "a".repeat(63))), ErrorCode.BAD_REQUEST);
    }

    @Test
    void crossUserChunkIsForbidden() throws Exception {
        TestSession alice = newSession("chunk_owner");
        TestSession bob = newSession("chunk_intruder");
        byte[] data = randomBytes(100);
        UploadInitResponse init = control(alice, MessageType.UPLOAD_INIT,
                new UploadInitRequest("mine.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);

        assertError(rawFrame(bob, MessageType.UPLOAD_CHUNK, data,
                MediaType.APPLICATION_OCTET_STREAM_VALUE,
                Map.of(Protocol.H_UPLOAD_ID, init.uploadId(),
                        Protocol.H_OFFSET, "0",
                        Protocol.H_CHUNK_SHA256, Hashing.sha256Hex(data)),
                null, null, null), ErrorCode.FORBIDDEN);
    }

    @Test
    void unknownUploadIdIsNotFound() throws Exception {
        TestSession session = newSession("ghost_upload");
        byte[] data = randomBytes(10);
        assertError(rawFrame(session, MessageType.UPLOAD_CHUNK, data,
                MediaType.APPLICATION_OCTET_STREAM_VALUE,
                Map.of(Protocol.H_UPLOAD_ID, UUID.randomUUID().toString(),
                        Protocol.H_OFFSET, "0",
                        Protocol.H_CHUNK_SHA256, Hashing.sha256Hex(data)),
                null, null, null), ErrorCode.NOT_FOUND);
    }

    @Test
    void malformedJsonBodyIsRejected() throws Exception {
        TestSession session = newSession("json_user");
        assertError(rawFrame(session, MessageType.UPLOAD_INIT,
                "{not valid json".getBytes(StandardCharsets.UTF_8),
                MediaType.APPLICATION_JSON_VALUE, Map.of(), null, null, null), ErrorCode.BAD_REQUEST);
    }
}