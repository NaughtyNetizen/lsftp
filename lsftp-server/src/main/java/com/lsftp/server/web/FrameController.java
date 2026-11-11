package com.lsftp.server.web;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.codec.FrameDecodeException;
import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.DeleteRequest;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.HeartbeatResponse;
import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LogoutResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.ResumeQueryRequest;
import com.lsftp.common.dto.UploadCompleteRequest;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.security.FrameErrorWriter;
import com.lsftp.server.security.TokenAuthFilter;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import com.lsftp.server.service.SessionContext;
import com.lsftp.server.transfer.TransferService;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.web.HttpMediaTypeNotSupportedException;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.io.IOException;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * The single LSFTP protocol endpoint (design doc §3): every frame is POSTed to
 * {@code /lsftp/v1/frame} and dispatched by the {@code LSFTP-Type} header.
 *
 * <p>Validation order: Version → Timestamp window (±30 s) → Type → bounded body read
 * (≤64 KiB, never {@code readAllBytes}) → anonymous REGISTER/LOGIN or authenticated dispatch.
 * Authenticated frames must carry a strictly monotonic {@code LSFTP-Seq}; the new value is
 * persisted <b>before</b> processing under a per-session lock, so replays are rejected with
 * 4091 and audited as REPLAY. Token authentication itself happens upstream in
 * {@link TokenAuthFilter}.</p>
 */
@RestController
public class FrameController {

    private static final Logger log = LoggerFactory.getLogger(FrameController.class);

    private final AuthService authService;
    private final TransferService transferService;
    private final SessionTokenRepository sessionRepository;
    private final AuditService auditService;
    /** Per-session monitors serializing the Seq check-and-persist (clients send frames serially). */
    private final Map<String, Object> seqLocks = new ConcurrentHashMap<>();

    public FrameController(AuthService authService,
                           TransferService transferService,
                           SessionTokenRepository sessionRepository,
                           AuditService auditService) {
        this.authService = authService;
        this.transferService = transferService;
        this.sessionRepository = sessionRepository;
        this.auditService = auditService;
    }

    @PostMapping(path = Protocol.FRAME_ENDPOINT,
            consumes = {MediaType.APPLICATION_JSON_VALUE, MediaType.APPLICATION_OCTET_STREAM_VALUE})
    public void frame(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String ip = request.getRemoteAddr();
        requireVersion(request);
        requireTimestamp(request);
        MessageType type = parseType(request);
        byte[] body = readBounded(request);

        switch (type) {
            case REGISTER_REQUEST -> respond(response, MessageType.REGISTER_RESPONSE,
                    authService.register(FrameCodec.decode(body, RegisterRequest.class), ip));
            case LOGIN_REQUEST -> respond(response, MessageType.LOGIN_RESPONSE,
                    authService.login(FrameCodec.decode(body, LoginRequest.class), ip));
            default -> authenticated(request, response, type, body, ip);
        }
    }

    private void authenticated(HttpServletRequest request, HttpServletResponse response,
                               MessageType type, byte[] body, String ip) throws IOException {
        SessionContext ctx = (SessionContext) request.getAttribute(TokenAuthFilter.SESSION_ATTRIBUTE);
        if (ctx == null) {
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "authentication required");
        }
        long seq = parseSeq(request);
        advanceSeq(ctx, seq, ip);

        switch (type) {
            case LOGOUT_REQUEST -> {
                authService.logout(request.getHeader(Protocol.H_TOKEN), ip);
                seqLocks.remove(ctx.session().getTokenHash());
                respond(response, MessageType.LOGOUT_RESPONSE, new LogoutResponse(true));
            }
            case CATALOG_REQUEST -> {
                FrameCodec.decode(body, CatalogRequest.class);
                respond(response, MessageType.CATALOG_RESPONSE, transferService.catalog(ctx));
            }
            case DELETE_REQUEST -> respond(response, MessageType.DELETE_RESPONSE,
                    transferService.delete(ctx, FrameCodec.decode(body, DeleteRequest.class).fileId(), ip));
            case HEARTBEAT_REQUEST -> respond(response, MessageType.HEARTBEAT_RESPONSE,
                    new HeartbeatResponse(System.currentTimeMillis()));
            case UPLOAD_INIT -> respond(response, MessageType.UPLOAD_INIT_RESPONSE,
                    transferService.uploadInit(ctx, FrameCodec.decode(body, UploadInitRequest.class), ip));
            case UPLOAD_CHUNK -> {
                String uploadId = request.getHeader(Protocol.H_UPLOAD_ID);
                long offset = parseOffset(request);
                String chunkSha256 = request.getHeader(Protocol.H_CHUNK_SHA256);
                respond(response, MessageType.UPLOAD_CHUNK_RESPONSE,
                        transferService.uploadChunk(ctx, uploadId, offset, chunkSha256, body, ip));
            }
            case UPLOAD_COMPLETE -> respond(response, MessageType.UPLOAD_COMPLETE_RESPONSE,
                    transferService.uploadComplete(ctx,
                            FrameCodec.decode(body, UploadCompleteRequest.class).uploadId(), ip));
            case RESUME_QUERY -> respond(response, MessageType.RESUME_RESPONSE,
                    transferService.resumeQuery(ctx, FrameCodec.decode(body, ResumeQueryRequest.class), ip));
            case FILE_REQUEST -> transferService.download(ctx,
                    FrameCodec.decode(body, FileRequest.class), response, ip);
            default -> throw new LsftpException(ErrorCode.BAD_REQUEST, "not a request frame type");
        }
    }

    // ------------------------------------------------------------------
    // Protocol validation
    // ------------------------------------------------------------------

    private static void requireVersion(HttpServletRequest request) {
        String version = request.getHeader(Protocol.H_VERSION);
        if (version == null || !Integer.toString(Protocol.VERSION).equals(version.trim())) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "unsupported LSFTP-Version (expected 1)");
        }
    }

    private static void requireTimestamp(HttpServletRequest request) {
        long timestamp = parseLong(request.getHeader(Protocol.H_TIMESTAMP), "LSFTP-Timestamp");
        long drift = Math.abs(System.currentTimeMillis() - timestamp);
        if (drift > Protocol.TIMESTAMP_WINDOW_MS) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "timestamp outside the ±30s window");
        }
    }

    private static MessageType parseType(HttpServletRequest request) {
        try {
            return MessageType.fromCode(request.getHeader(Protocol.H_TYPE));
        } catch (IllegalArgumentException e) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "unknown LSFTP-Type");
        }
    }

    private static long parseSeq(HttpServletRequest request) {
        return parseLong(request.getHeader(Protocol.H_SEQ), "LSFTP-Seq");
    }

    private static long parseOffset(HttpServletRequest request) {
        return parseLong(request.getHeader(Protocol.H_OFFSET), "LSFTP-Offset");
    }

    private static long parseLong(String value, String header) {
        if (value == null || value.isBlank()) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "missing " + header);
        }
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "malformed " + header);
        }
    }

    /** Bounded read: at most 64 KiB for both control and data frames; larger bodies get 4131. */
    private static byte[] readBounded(HttpServletRequest request) throws IOException {
        int limit = Protocol.MAX_CONTROL_FRAME_BYTES;
        if (request.getContentLengthLong() > limit) {
            throw new LsftpException(ErrorCode.TOO_LARGE, "frame body exceeds the 64 KiB limit");
        }
        byte[] body = request.getInputStream().readNBytes(limit + 1);
        if (body.length > limit) {
            throw new LsftpException(ErrorCode.TOO_LARGE, "frame body exceeds the 64 KiB limit");
        }
        return body;
    }

    /**
     * Anti replay: Seq must be strictly greater than the persisted lastSeq. The check and the
     * persist run under a per-session monitor and the new value is stored BEFORE dispatch, so a
     * crashed/replayed frame can never be processed twice.
     */
    private void advanceSeq(SessionContext ctx, long seq, String ip) {
        String tokenHash = ctx.session().getTokenHash();
        Object lock = seqLocks.computeIfAbsent(tokenHash, key -> new Object());
        synchronized (lock) {
            SessionToken session = sessionRepository.findById(tokenHash)
                    .orElseThrow(() -> new LsftpException(ErrorCode.UNAUTHORIZED, "invalid or revoked token"));
            if (seq <= session.getLastSeq()) {
                auditService.log(ctx.user().getId(), ip, AuditService.REPLAY,
                        "seq " + seq + " <= lastSeq " + session.getLastSeq(), false);
                throw new LsftpException(ErrorCode.REPLAY, "sequence number replay detected");
            }
            session.setLastSeq(seq);
            sessionRepository.saveAndFlush(session);
        }
    }

    private static void respond(HttpServletResponse response, MessageType type, Object dto)
            throws IOException {
        response.setStatus(HttpServletResponse.SC_OK);
        response.setContentType("application/json;charset=UTF-8");
        response.setHeader(Protocol.H_VERSION, Integer.toString(Protocol.VERSION));
        response.setHeader(Protocol.H_TYPE, type.code());
        response.getOutputStream().write(FrameCodec.encode(dto));
        response.flushBuffer();
    }

    // ------------------------------------------------------------------
    // Unified error mapping (design doc §3.7)
    // ------------------------------------------------------------------

    @ExceptionHandler(LsftpException.class)
    public void handleLsftp(LsftpException e, HttpServletResponse response) throws IOException {
        if (!response.isCommitted()) {
            FrameErrorWriter.write(response, e.getErrorCode(), e.getMessage());
        }
    }

    @ExceptionHandler(FrameDecodeException.class)
    public void handleDecode(FrameDecodeException e, HttpServletResponse response) throws IOException {
        if (!response.isCommitted()) {
            FrameErrorWriter.write(response, ErrorCode.BAD_REQUEST, "malformed frame body");
        }
    }

    @ExceptionHandler({HttpMediaTypeNotSupportedException.class, HttpRequestMethodNotSupportedException.class})
    public void handleUnsupported(Exception e, HttpServletResponse response) throws IOException {
        if (!response.isCommitted()) {
            FrameErrorWriter.write(response, ErrorCode.BAD_REQUEST, "unsupported frame request");
        }
    }

    @ExceptionHandler(Exception.class)
    public void handleUnexpected(Exception e, HttpServletRequest request, HttpServletResponse response)
            throws IOException {
        log.error("unexpected frame processing failure", e);
        auditService.log(null, request.getRemoteAddr(), AuditService.INTERNAL_ERROR,
                e.getClass().getSimpleName(), false);
        if (!response.isCommitted()) {
            // generic message only: internal details never reach the client
            FrameErrorWriter.write(response, ErrorCode.INTERNAL, "internal server error");
        }
    }
}