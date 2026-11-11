package com.lsftp.server.web;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.ErrorFrame;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.UploadChunkResponse;
import com.lsftp.common.dto.UploadCompleteRequest;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.repo.FileMetaRepository;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.TransferTaskRepository;
import com.lsftp.server.repo.UserAccountRepository;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import com.lsftp.server.storage.StorageService;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.Arrays;
import java.util.Map;
import java.util.Random;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Shared harness for LSFTP frame endpoint integration tests: H2 + MockMvc + isolated storage
 * (test profile), real AuthService sessions, per-test unique source IPs so the IP rate limit
 * buckets never interfere, and helpers that speak the exact client wire contract.
 */
@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
abstract class AbstractFrameIntegrationTest {

    protected static final String PASSWORD = "Passw0rd!23";
    protected static final int CHUNK = Protocol.CHUNK_SIZE;
    private static final AtomicInteger IP_COUNTER = new AtomicInteger();

    @Autowired
    protected MockMvc mockMvc;
    @Autowired
    protected AuthService authService;
    @Autowired
    protected AuditService auditService;
    @Autowired
    protected UserAccountRepository userRepository;
    @Autowired
    protected SessionTokenRepository sessionRepository;
    @Autowired
    protected FileMetaRepository fileMetaRepository;
    @Autowired
    protected TransferTaskRepository transferTaskRepository;
    @Autowired
    protected AuditEntryRepository auditEntryRepository;
    @Autowired
    protected ServerProperties serverProperties;
    @Autowired
    protected StorageService storageService;

    @BeforeEach
    void cleanDatabase() {
        auditEntryRepository.deleteAll();
        fileMetaRepository.deleteAll();
        transferTaskRepository.deleteAll();
        sessionRepository.deleteAll();
        userRepository.deleteAll();
    }

    /** Unique source IP per session: RateLimitFilter buckets are per IP. */
    protected static String uniqueIp() {
        int n = IP_COUNTER.incrementAndGet();
        return "10.88." + (n / 250) + "." + (n % 250 + 1);
    }

    /** Client side session state: token + strictly monotonic sequence counter. */
    protected static final class TestSession {
        final String username;
        final String token;
        final String ip;
        final AtomicLong seq = new AtomicLong();

        TestSession(String username, String token, String ip) {
            this.username = username;
            this.token = token;
            this.ip = ip;
        }
    }

    protected TestSession newSession(String username) {
        return newSession(username, Role.USER);
    }

    protected TestSession newSession(String username, Role role) {
        String ip = uniqueIp();
        authService.register(new RegisterRequest(username, PASSWORD), ip);
        if (role != Role.USER) {
            UserAccount user = userRepository.findByUsername(username).orElseThrow();
            user.setRole(role);
            userRepository.saveAndFlush(user);
        }
        LoginResponse login = authService.login(new LoginRequest(username, PASSWORD), ip);
        return new TestSession(username, login.token(), ip);
    }

    /** JSON control frame with a fresh sequence number. */
    protected MvcResult frame(TestSession session, MessageType type, Object dto) throws Exception {
        return rawFrame(session, type, FrameCodec.encode(dto), MediaType.APPLICATION_JSON_VALUE,
                Map.of(), null, null, null);
    }

    /**
     * Full wire-level frame sender. {@code session == null} sends an anonymous frame
     * (no Token/Seq). Overrides allow deliberate protocol violations in defensive tests.
     */
    protected MvcResult rawFrame(TestSession session, MessageType type, byte[] body, String contentType,
                                 Map<String, String> extraHeaders, Long seqOverride,
                                 Long timestampOverride, String versionOverride) throws Exception {
        MockHttpServletRequestBuilder builder = post(Protocol.FRAME_ENDPOINT)
                .with(request -> {
                    request.setRemoteAddr(session == null ? uniqueIp() : session.ip);
                    return request;
                })
                .header(Protocol.H_VERSION, versionOverride == null ? "1" : versionOverride)
                .header(Protocol.H_TYPE, type.code())
                .header(Protocol.H_TIMESTAMP, Long.toString(
                        timestampOverride == null ? System.currentTimeMillis() : timestampOverride))
                .contentType(contentType)
                .content(body);
        if (session != null) {
            builder.header(Protocol.H_TOKEN, session.token);
            builder.header(Protocol.H_SEQ, Long.toString(
                    seqOverride == null ? session.seq.incrementAndGet() : seqOverride));
        }
        extraHeaders.forEach(builder::header);
        return mockMvc.perform(builder).andReturn();
    }

    /** Sends a control frame and decodes the successful response, asserting the type code. */
    protected <T> T control(TestSession session, MessageType type, Object dto,
                            MessageType expected, Class<T> responseType) throws Exception {
        MvcResult result = frame(session, type, dto);
        assertThat(result.getResponse().getStatus())
                .as("response body: %s", result.getResponse().getContentAsString())
                .isEqualTo(200);
        assertThat(result.getResponse().getHeader(Protocol.H_TYPE)).isEqualTo(expected.code());
        assertThat(result.getResponse().getHeader(Protocol.H_VERSION)).isEqualTo("1");
        return FrameCodec.decode(result.getResponse().getContentAsByteArray(), responseType);
    }

    protected void assertError(MvcResult result, ErrorCode code) throws Exception {
        assertThat(result.getResponse().getStatus())
                .as("response body: %s", result.getResponse().getContentAsString())
                .isEqualTo(code.httpStatus());
        assertThat(result.getResponse().getHeader(Protocol.H_TYPE)).isEqualTo(MessageType.ERROR.code());
        ErrorFrame error = FrameCodec.decode(result.getResponse().getContentAsByteArray(), ErrorFrame.class);
        assertThat(error.code()).isEqualTo(code.code());
    }

    /** Complete upload over the wire: INIT -> CHUNK x N -> COMPLETE. */
    protected UploadCompleteResponse uploadFully(TestSession session, String filename, byte[] data)
            throws Exception {
        String sha = Hashing.sha256Hex(data);
        UploadInitResponse init = control(session, MessageType.UPLOAD_INIT,
                new UploadInitRequest(filename, data.length, sha),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
        sendChunks(session, init.uploadId(), data, init.receivedOffset());
        return control(session, MessageType.UPLOAD_COMPLETE, new UploadCompleteRequest(init.uploadId()),
                MessageType.UPLOAD_COMPLETE_RESPONSE, UploadCompleteResponse.class);
    }

    /** Sends 64 KiB data frames from {@code fromOffset} to the end, checking every ack. */
    protected void sendChunks(TestSession session, String uploadId, byte[] data, long fromOffset)
            throws Exception {
        long offset = fromOffset;
        while (offset < data.length) {
            int len = (int) Math.min(CHUNK, data.length - offset);
            byte[] chunk = Arrays.copyOfRange(data, (int) offset, (int) offset + len);
            MvcResult result = rawFrame(session, MessageType.UPLOAD_CHUNK, chunk,
                    MediaType.APPLICATION_OCTET_STREAM_VALUE,
                    Map.of(Protocol.H_UPLOAD_ID, uploadId,
                            Protocol.H_OFFSET, Long.toString(offset),
                            Protocol.H_CHUNK_SHA256, Hashing.sha256Hex(chunk)),
                    null, null, null);
            assertThat(result.getResponse().getStatus())
                    .as("chunk at %s: %s", offset, result.getResponse().getContentAsString())
                    .isEqualTo(200);
            assertThat(result.getResponse().getHeader(Protocol.H_TYPE))
                    .isEqualTo(MessageType.UPLOAD_CHUNK_RESPONSE.code());
            UploadChunkResponse ack = FrameCodec.decode(
                    result.getResponse().getContentAsByteArray(), UploadChunkResponse.class);
            assertThat(ack.receivedOffset()).isEqualTo(offset + len);
            offset = ack.receivedOffset();
        }
    }

    /** Successful FILE_REQUEST: asserts FILE_CONTENT type and returns the raw body bytes. */
    protected byte[] download(TestSession session, String fileId, long offset) throws Exception {
        MvcResult result = frame(session, MessageType.FILE_REQUEST, new FileRequest(fileId, offset));
        assertThat(result.getResponse().getStatus())
                .as("response body: %s", result.getResponse().getContentAsString())
                .isEqualTo(200);
        assertThat(result.getResponse().getHeader(Protocol.H_TYPE))
                .isEqualTo(MessageType.FILE_CONTENT.code());
        return result.getResponse().getContentAsByteArray();
    }

    /** Deterministic pseudo random payload (seeded by size) for byte-exact comparisons. */
    protected static byte[] randomBytes(int size) {
        byte[] data = new byte[size];
        new Random(size).nextBytes(data);
        return data;
    }
}