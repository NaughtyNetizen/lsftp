package com.lsftp.server.web;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.DeleteRequest;
import com.lsftp.common.dto.DeleteResponse;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.HeartbeatRequest;
import com.lsftp.common.dto.HeartbeatResponse;
import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.LogoutRequest;
import com.lsftp.common.dto.LogoutResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.RegisterResponse;
import com.lsftp.common.dto.ResumeQueryRequest;
import com.lsftp.common.dto.ResumeQueryResponse;
import com.lsftp.common.dto.UploadCompleteRequest;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.service.AuditService;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Frame endpoint lifecycle: register/login frames, full upload (INIT/CHUNK/COMPLETE), catalog,
 * streaming download with metadata headers, delete, heartbeat, logout — exactly the wire
 * contract the Java CLI client (LsftpClient) relies on.
 */
class FrameEndpointIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void registerLoginCatalogLogoutCycle() throws Exception {
        RegisterResponse registered = FrameCodec.decode(
                frame(null, MessageType.REGISTER_REQUEST, new RegisterRequest("fresh_user", PASSWORD))
                        .getResponse().getContentAsByteArray(), RegisterResponse.class);
        assertThat(registered.username()).isEqualTo("fresh_user");

        var loginResult = frame(null, MessageType.LOGIN_REQUEST, new LoginRequest("fresh_user", PASSWORD));
        assertThat(loginResult.getResponse().getStatus()).isEqualTo(200);
        assertThat(loginResult.getResponse().getHeader(Protocol.H_TYPE))
                .isEqualTo(MessageType.LOGIN_RESPONSE.code());
        LoginResponse login = FrameCodec.decode(
                loginResult.getResponse().getContentAsByteArray(), LoginResponse.class);
        assertThat(login.token()).isNotBlank();
        assertThat(login.role()).isEqualTo("USER");
        assertThat(login.expiresInSeconds()).isEqualTo(Protocol.TOKEN_TTL_SECONDS);

        TestSession session = new TestSession("fresh_user", login.token(), uniqueIp());
        CatalogResponse catalog = control(session, MessageType.CATALOG_REQUEST, new CatalogRequest(),
                MessageType.CATALOG_RESPONSE, CatalogResponse.class);
        assertThat(catalog.files()).isEmpty();

        LogoutResponse logout = control(session, MessageType.LOGOUT_REQUEST, new LogoutRequest(),
                MessageType.LOGOUT_RESPONSE, LogoutResponse.class);
        assertThat(logout.ok()).isTrue();

        assertError(frame(session, MessageType.CATALOG_REQUEST, new CatalogRequest()),
                ErrorCode.UNAUTHORIZED);
    }

    @Test
    void fullUploadCatalogDownloadDeleteCycle() throws Exception {
        TestSession alice = newSession("alice");
        byte[] data = randomBytes(200 * 1024); // 3 full chunks + 8 KiB tail
        String sha = Hashing.sha256Hex(data);

        UploadInitResponse init = control(alice, MessageType.UPLOAD_INIT,
                new UploadInitRequest("report.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(init.uploadId()).isNotBlank();
        assertThat(init.receivedOffset()).isZero();

        sendChunks(alice, init.uploadId(), data, 0);

        UploadCompleteResponse done = control(alice, MessageType.UPLOAD_COMPLETE,
                new UploadCompleteRequest(init.uploadId()),
                MessageType.UPLOAD_COMPLETE_RESPONSE, UploadCompleteResponse.class);
        assertThat(done.size()).isEqualTo(data.length);
        assertThat(done.sha256()).isEqualTo(sha);
        assertThat(done.fileId()).isNotBlank();

        CatalogResponse catalog = control(alice, MessageType.CATALOG_REQUEST, new CatalogRequest(),
                MessageType.CATALOG_RESPONSE, CatalogResponse.class);
        assertThat(catalog.files()).hasSize(1);
        assertThat(catalog.files().get(0).fileId()).isEqualTo(done.fileId());
        assertThat(catalog.files().get(0).filename()).isEqualTo("report.bin");
        assertThat(catalog.files().get(0).size()).isEqualTo(data.length);
        assertThat(catalog.files().get(0).sha256()).isEqualTo(sha);
        assertThat(catalog.files().get(0).createdAt()).isNotBlank();

        var downloadResult = frame(alice, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), 0));
        assertThat(downloadResult.getResponse().getStatus()).isEqualTo(200);
        assertThat(downloadResult.getResponse().getHeader(Protocol.H_TYPE))
                .isEqualTo(MessageType.FILE_CONTENT.code());
        assertThat(downloadResult.getResponse().getHeader(Protocol.H_FILE_NAME))
                .isEqualTo(URLEncoder.encode("report.bin", StandardCharsets.UTF_8));
        assertThat(downloadResult.getResponse().getHeader(Protocol.H_FILE_SIZE))
                .isEqualTo(Long.toString(data.length));
        assertThat(downloadResult.getResponse().getHeader(Protocol.H_FILE_SHA256)).isEqualTo(sha);
        assertThat(downloadResult.getResponse().getContentType())
                .isEqualTo(MediaType.APPLICATION_OCTET_STREAM_VALUE);
        assertThat(downloadResult.getResponse().getContentLength()).isEqualTo(data.length);
        byte[] downloaded = downloadResult.getResponse().getContentAsByteArray();
        assertThat(downloaded).isEqualTo(data);
        assertThat(Hashing.sha256Hex(downloaded)).isEqualTo(sha);

        DeleteResponse deleted = control(alice, MessageType.DELETE_REQUEST, new DeleteRequest(done.fileId()),
                MessageType.DELETE_RESPONSE, DeleteResponse.class);
        assertThat(deleted.deleted()).isTrue();
        assertThat(deleted.fileId()).isEqualTo(done.fileId());

        assertError(frame(alice, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), 0)),
                ErrorCode.NOT_FOUND);
        CatalogResponse afterDelete = control(alice, MessageType.CATALOG_REQUEST, new CatalogRequest(),
                MessageType.CATALOG_RESPONSE, CatalogResponse.class);
        assertThat(afterDelete.files()).isEmpty();
    }

    @Test
    void heartbeatReturnsServerTime() throws Exception {
        TestSession session = newSession("hb_user");
        long before = System.currentTimeMillis();
        HeartbeatResponse heartbeat = control(session, MessageType.HEARTBEAT_REQUEST, new HeartbeatRequest(),
                MessageType.HEARTBEAT_RESPONSE, HeartbeatResponse.class);
        long after = System.currentTimeMillis();
        assertThat(heartbeat.serverTime()).isBetween(before, after);
    }

    @Test
    void chunkHashMismatchIsRejectedAndUploadStaysResumable() throws Exception {
        TestSession session = newSession("hash_user");
        byte[] data = randomBytes(100);
        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("h.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);

        var result = rawFrame(session, MessageType.UPLOAD_CHUNK, data,
                MediaType.APPLICATION_OCTET_STREAM_VALUE,
                Map.of(Protocol.H_UPLOAD_ID, init.uploadId(),
                        Protocol.H_OFFSET, "0",
                        Protocol.H_CHUNK_SHA256, Hashing.sha256Hex("tampered".getBytes(StandardCharsets.UTF_8))),
                null, null, null);
        assertError(result, ErrorCode.BAD_REQUEST);

        UploadInitResponse again = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("h.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(again.uploadId()).isEqualTo(init.uploadId());
        assertThat(again.receivedOffset()).isZero();
    }

    @Test
    void chunkOffsetGapIsRejected() throws Exception {
        TestSession session = newSession("gap_user");
        byte[] data = randomBytes(200 * 1024);
        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("g.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);

        byte[] secondChunk = new byte[CHUNK];
        System.arraycopy(data, CHUNK, secondChunk, 0, CHUNK);
        var result = rawFrame(session, MessageType.UPLOAD_CHUNK, secondChunk,
                MediaType.APPLICATION_OCTET_STREAM_VALUE,
                Map.of(Protocol.H_UPLOAD_ID, init.uploadId(),
                        Protocol.H_OFFSET, Long.toString(CHUNK),
                        Protocol.H_CHUNK_SHA256, Hashing.sha256Hex(secondChunk)),
                null, null, null);
        assertError(result, ErrorCode.BAD_REQUEST);
    }

    @Test
    void completeWithWrongWholeHashFailsTaskAndDeletesTemp() throws Exception {
        TestSession session = newSession("integrity_user");
        byte[] declared = new byte[100];
        java.util.Arrays.fill(declared, (byte) 'A');
        byte[] actual = new byte[100];
        java.util.Arrays.fill(actual, (byte) 'B');

        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("bad.bin", declared.length, Hashing.sha256Hex(declared)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        sendChunks(session, init.uploadId(), actual, 0);

        assertError(frame(session, MessageType.UPLOAD_COMPLETE, new UploadCompleteRequest(init.uploadId())),
                ErrorCode.BAD_REQUEST);
        assertThat(auditEntryRepository.findByEvent(AuditService.INTEGRITY_FAIL)).isNotEmpty();
        assertThat(storageService.tempSize(init.uploadId())).isZero();

        ResumeQueryResponse resume = control(session, MessageType.RESUME_QUERY,
                new ResumeQueryRequest("bad.bin", declared.length, Hashing.sha256Hex(declared)),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
        assertThat(resume.found()).isFalse();

        UploadInitResponse fresh = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("bad.bin", declared.length, Hashing.sha256Hex(declared)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(fresh.uploadId()).isNotEqualTo(init.uploadId());
        assertThat(fresh.receivedOffset()).isZero();
    }

    @Test
    void completeBeforeAllBytesIsRejectedButTaskStaysResumable() throws Exception {
        TestSession session = newSession("partial_user");
        byte[] data = randomBytes(200);
        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("p.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        sendChunks(session, init.uploadId(), java.util.Arrays.copyOf(data, 100), 0);

        assertError(frame(session, MessageType.UPLOAD_COMPLETE, new UploadCompleteRequest(init.uploadId())),
                ErrorCode.BAD_REQUEST);

        ResumeQueryResponse resume = control(session, MessageType.RESUME_QUERY,
                new ResumeQueryRequest("p.bin", data.length, Hashing.sha256Hex(data)),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
        assertThat(resume.found()).isTrue();
        assertThat(resume.receivedOffset()).isEqualTo(100);
    }

    @Test
    void thirdConcurrentUploadIsRateLimited() throws Exception {
        TestSession session = newSession("sem_user");
        byte[] data = randomBytes(10);
        String sha = Hashing.sha256Hex(data);
        UploadInitResponse a = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("a.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        control(session, MessageType.UPLOAD_INIT, new UploadInitRequest("b.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);

        assertError(frame(session, MessageType.UPLOAD_INIT, new UploadInitRequest("c.bin", data.length, sha)),
                ErrorCode.RATE_LIMITED);

        sendChunks(session, a.uploadId(), data, 0);
        control(session, MessageType.UPLOAD_COMPLETE, new UploadCompleteRequest(a.uploadId()),
                MessageType.UPLOAD_COMPLETE_RESPONSE, UploadCompleteResponse.class);

        UploadInitResponse c = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest("c.bin", data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        assertThat(c.uploadId()).isNotBlank();
    }

    @Test
    void downloadOffsetMustBeChunkAlignedAndWithinSize() throws Exception {
        TestSession session = newSession("align_user");
        byte[] data = randomBytes(200 * 1024);
        UploadCompleteResponse done = uploadFully(session, "aligned.bin", data);

        assertError(frame(session, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), 100)),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.FILE_REQUEST,
                        new FileRequest(done.fileId(), data.length + CHUNK)),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.FILE_REQUEST, new FileRequest(done.fileId(), -CHUNK)),
                ErrorCode.BAD_REQUEST);
    }

    @Test
    void unknownOrMalformedFileIdIsRejected() throws Exception {
        TestSession session = newSession("lookup_user");
        assertError(frame(session, MessageType.FILE_REQUEST,
                new FileRequest(UUID.randomUUID().toString(), 0)), ErrorCode.NOT_FOUND);
        assertError(frame(session, MessageType.FILE_REQUEST, new FileRequest("not-a-uuid", 0)),
                ErrorCode.BAD_REQUEST);
        assertError(frame(session, MessageType.DELETE_REQUEST,
                new DeleteRequest(UUID.randomUUID().toString())), ErrorCode.NOT_FOUND);
    }
}