package com.lsftp.client.stub;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.DeleteRequest;
import com.lsftp.common.dto.DeleteResponse;
import com.lsftp.common.dto.ErrorFrame;
import com.lsftp.common.dto.FileEntry;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.HeartbeatResponse;
import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.LogoutResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.RegisterResponse;
import com.lsftp.common.dto.ResumeQueryRequest;
import com.lsftp.common.dto.ResumeQueryResponse;
import com.lsftp.common.dto.UploadChunkResponse;
import com.lsftp.common.dto.UploadCompleteRequest;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.FileNames;
import com.lsftp.common.util.Hashing;
import com.lsftp.common.util.Validators;
import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLParameters;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 测试替身（test double）：用 JDK 内置 HttpServer 实现最小 LSFTP 语义，文件存内存。
 * 仅用于客户端单元测试，不是攻击工具，也不做任何漏洞利用。
 */
public final class StubLsftpServer implements AutoCloseable {

    /** 记录一次请求的报头与载荷，供测试断言协议契约。remotePort 用于验证长连接复用。 */
    public record RecordedRequest(String type, long seq, String token, String connection, String contentType,
                                  String uploadId, long offset, String chunkSha256, long timestamp, byte[] body,
                                  int remotePort) {
    }

    public record StoredFile(String fileId, String owner, String filename, byte[] data, String sha256) {
    }

    private static final class Session {
        final String username;
        long lastSeq;

        Session(String username) {
            this.username = username;
        }
    }

    private static final class Upload {
        final String owner;
        final String filename;
        final long size;
        final String sha256;
        final ByteArrayOutputStream data = new ByteArrayOutputStream();

        Upload(String owner, String filename, long size, String sha256) {
            this.owner = owner;
            this.filename = filename;
            this.size = size;
            this.sha256 = sha256;
        }
    }

    private final HttpServer server;
    private final boolean tls;
    private final ExecutorService executor;
    private final List<RecordedRequest> requests = Collections.synchronizedList(new ArrayList<>());
    private final Map<String, String> users = new ConcurrentHashMap<>();
    private final Map<String, Session> sessions = new ConcurrentHashMap<>();
    private final Map<String, StoredFile> files = new ConcurrentHashMap<>();
    private final Map<String, Upload> uploads = new ConcurrentHashMap<>();

    // ---- 测试用故障注入开关（只影响替身自身行为） ----
    /** 上传完成响应里返回错误的整体哈希，验证客户端端到端校验。 */
    public volatile boolean tamperUploadCompleteSha;
    /** 下载响应头里返回错误的文件哈希，验证客户端删除半成品并报错。 */
    public volatile boolean tamperDownloadSha;
    /** 下载时只发送前 N 字节（LSFTP-File-Size 仍为完整大小），模拟传输中断。 */
    public volatile long truncateDownloadAfterBytes = -1;
    /** 指定偏移的分块返回一次 5001，随后自动恢复（验证断点续传）。 */
    public volatile long failChunkAtOffset = -1;
    /** 所有分块已收齐后 UPLOAD_COMPLETE 失败一次 5001（验证 offset==size 的续传收尾）。 */
    public volatile boolean failCompleteOnce;
    /** 分块响应里谎报 receivedOffset（验证客户端偏移校验）。 */
    public volatile boolean lieAboutChunkOffset;
    /** 对指定消息类型强制返回错误帧。 */
    public volatile String forcedErrorType;
    public volatile int forcedErrorCode = ErrorCode.FORBIDDEN.code();
    /** 登录总是失败（验证 ErrorFrame → 异常）。 */
    public volatile boolean rejectLogin;

    public StubLsftpServer() throws IOException {
        this(null);
    }

    /**
     * @param serverTls 非 null 时以 HTTPS + mTLS（needClientAuth）启动，用于验证客户端证书校验路径
     */
    public StubLsftpServer(SSLContext serverTls) throws IOException {
        InetSocketAddress address = new InetSocketAddress("127.0.0.1", 0);
        if (serverTls == null) {
            server = HttpServer.create(address, 0);
        } else {
            HttpsServer https = HttpsServer.create(address, 0);
            https.setHttpsConfigurator(new HttpsConfigurator(serverTls) {
                @Override
                public void configure(HttpsParameters params) {
                    // 双向证书：服务端必须校验客户端证书（mTLS）
                    SSLParameters sslParams = getSSLContext().getDefaultSSLParameters();
                    sslParams.setNeedClientAuth(true);
                    params.setSSLParameters(sslParams);
                }
            });
            server = https;
        }
        tls = serverTls != null;
        executor = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "stub-lsftp");
            t.setDaemon(true);
            return t;
        });
        server.setExecutor(executor);
        server.createContext(Protocol.FRAME_ENDPOINT, this::handle);
        server.start();
    }

    public String baseUrl() {
        return (tls ? "https://" : "http://") + "127.0.0.1:" + server.getAddress().getPort();
    }

    public List<RecordedRequest> requests() {
        synchronized (requests) {
            return List.copyOf(requests);
        }
    }

    public long count(String typeCode) {
        return requests().stream().filter(r -> r.type().equalsIgnoreCase(typeCode)).count();
    }

    /** 等待某类型请求达到 n 次（异步任务测试用）。 */
    public boolean awaitCount(String typeCode, int n, long timeoutMillis) throws InterruptedException {
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis);
        while (System.nanoTime() < deadline) {
            if (count(typeCode) >= n) {
                return true;
            }
            Thread.sleep(20);
        }
        return count(typeCode) >= n;
    }

    public void seedUser(String username, String password) {
        users.put(username, password);
    }

    /** 直接放入一个已存储文件，返回 fileId（下载测试用）。 */
    public String seedFile(String owner, String filename, byte[] data) {
        String fileId = UUID.randomUUID().toString();
        files.put(fileId, new StoredFile(fileId, owner, filename, data.clone(), Hashing.sha256Hex(data)));
        return fileId;
    }

    public StoredFile file(String fileId) {
        return files.get(fileId);
    }

    public StoredFile fileByName(String owner, String filename) {
        return files.values().stream()
                .filter(f -> f.owner().equals(owner) && f.filename().equals(filename))
                .findFirst()
                .orElse(null);
    }

    public int fileCount() {
        return files.size();
    }

    public int pendingUploadCount() {
        return uploads.size();
    }

    @Override
    public void close() {
        server.stop(0);
        executor.shutdownNow();
    }

    // ------------------------------------------------------------------

    private void handle(HttpExchange ex) throws IOException {
        try {
            if (!"POST".equalsIgnoreCase(ex.getRequestMethod())) {
                error(ex, ErrorCode.BAD_REQUEST, "only POST is allowed");
                return;
            }
            Headers h = ex.getRequestHeaders();
            byte[] body = ex.getRequestBody().readAllBytes();
            String typeCode = h.getFirst(Protocol.H_TYPE);
            long seq = parseLong(h.getFirst(Protocol.H_SEQ), -1);
            long ts = parseLong(h.getFirst(Protocol.H_TIMESTAMP), -1);
            String token = h.getFirst(Protocol.H_TOKEN);
            requests.add(new RecordedRequest(typeCode, seq, token, h.getFirst("Connection"),
                    h.getFirst("Content-Type"), h.getFirst(Protocol.H_UPLOAD_ID),
                    parseLong(h.getFirst(Protocol.H_OFFSET), -1), h.getFirst(Protocol.H_CHUNK_SHA256), ts, body,
                    ex.getRemoteAddress().getPort()));

            if (!String.valueOf(Protocol.VERSION).equals(h.getFirst(Protocol.H_VERSION))) {
                error(ex, ErrorCode.BAD_REQUEST, "unsupported LSFTP version");
                return;
            }
            MessageType type;
            try {
                type = MessageType.fromCode(typeCode);
            } catch (RuntimeException e) {
                error(ex, ErrorCode.BAD_REQUEST, "unknown message type: " + typeCode);
                return;
            }
            if (typeCode != null && typeCode.equalsIgnoreCase(forcedErrorType)) {
                error(ex, ErrorCode.fromCode(forcedErrorCode), "forced stub error");
                return;
            }
            if (ts < 0 || Math.abs(System.currentTimeMillis() - ts) > Protocol.TIMESTAMP_WINDOW_MS) {
                error(ex, ErrorCode.BAD_REQUEST, "timestamp outside window");
                return;
            }

            boolean sessionFree = type == MessageType.REGISTER_REQUEST || type == MessageType.LOGIN_REQUEST;
            Session session = null;
            if (!sessionFree) {
                session = token == null ? null : sessions.get(token);
                if (session == null) {
                    error(ex, ErrorCode.UNAUTHORIZED, "missing or invalid token");
                    return;
                }
                synchronized (session) {
                    if (seq <= session.lastSeq) {
                        error(ex, ErrorCode.REPLAY, "seq must strictly increase: " + seq + " <= " + session.lastSeq);
                        return;
                    }
                    session.lastSeq = seq;
                }
            }

            switch (type) {
                case REGISTER_REQUEST -> register(ex, body);
                case LOGIN_REQUEST -> login(ex, body);
                case LOGOUT_REQUEST -> logout(ex, token);
                case CATALOG_REQUEST -> catalog(ex, body, session);
                case DELETE_REQUEST -> delete(ex, body, session);
                case HEARTBEAT_REQUEST -> respond(ex, MessageType.HEARTBEAT_RESPONSE,
                        new HeartbeatResponse(System.currentTimeMillis()));
                case UPLOAD_INIT -> uploadInit(ex, body, session);
                case RESUME_QUERY -> resumeQuery(ex, body, session);
                case UPLOAD_CHUNK -> uploadChunk(ex, h, body, session);
                case UPLOAD_COMPLETE -> uploadComplete(ex, body, session);
                case FILE_REQUEST -> fileRequest(ex, body, session);
                default -> error(ex, ErrorCode.BAD_REQUEST, "unexpected request type " + type);
            }
        } catch (RuntimeException e) {
            error(ex, ErrorCode.INTERNAL, "stub failure: " + e);
        } finally {
            ex.close();
        }
    }

    private void register(HttpExchange ex, byte[] body) throws IOException {
        RegisterRequest req = FrameCodec.decode(body, RegisterRequest.class);
        if (!Validators.isValidUsername(req.username()) || !Validators.isValidPassword(req.password())) {
            error(ex, ErrorCode.BAD_REQUEST, "invalid username or password");
            return;
        }
        if (users.putIfAbsent(req.username(), req.password()) != null) {
            error(ex, ErrorCode.BAD_REQUEST, "username already exists");
            return;
        }
        respond(ex, MessageType.REGISTER_RESPONSE, new RegisterResponse(req.username()));
    }

    private void login(HttpExchange ex, byte[] body) throws IOException {
        LoginRequest req = FrameCodec.decode(body, LoginRequest.class);
        String pw = users.get(req.username());
        if (rejectLogin || pw == null || !pw.equals(req.password())) {
            error(ex, ErrorCode.UNAUTHORIZED, "bad credentials");
            return;
        }
        String token = UUID.randomUUID().toString().replace("-", "")
                + UUID.randomUUID().toString().replace("-", "");
        sessions.put(token, new Session(req.username()));
        respond(ex, MessageType.LOGIN_RESPONSE, new LoginResponse(token, "USER", Protocol.TOKEN_TTL_SECONDS));
    }

    private void logout(HttpExchange ex, String token) throws IOException {
        sessions.remove(token);
        respond(ex, MessageType.LOGOUT_RESPONSE, new LogoutResponse(true));
    }

    private void catalog(HttpExchange ex, byte[] body, Session session) throws IOException {
        FrameCodec.decode(body, CatalogRequest.class);
        List<FileEntry> entries = new ArrayList<>();
        for (StoredFile f : files.values()) {
            if (f.owner().equals(session.username)) {
                entries.add(new FileEntry(f.fileId(), f.filename(), f.data().length, f.sha256(), Instant.now().toString()));
            }
        }
        respond(ex, MessageType.CATALOG_RESPONSE, new CatalogResponse(entries));
    }

    private void delete(HttpExchange ex, byte[] body, Session session) throws IOException {
        DeleteRequest req = FrameCodec.decode(body, DeleteRequest.class);
        StoredFile f = files.get(req.fileId());
        if (f == null) {
            error(ex, ErrorCode.NOT_FOUND, "no such file");
            return;
        }
        if (!f.owner().equals(session.username)) {
            error(ex, ErrorCode.FORBIDDEN, "not your file");
            return;
        }
        files.remove(req.fileId());
        respond(ex, MessageType.DELETE_RESPONSE, new DeleteResponse(req.fileId(), true));
    }

    private void uploadInit(HttpExchange ex, byte[] body, Session session) throws IOException {
        UploadInitRequest req = FrameCodec.decode(body, UploadInitRequest.class);
        if (!FileNames.isValid(req.filename()) || req.size() < 0) {
            error(ex, ErrorCode.BAD_REQUEST, "invalid filename or size");
            return;
        }
        String uploadId = UUID.randomUUID().toString();
        uploads.put(uploadId, new Upload(session.username, req.filename(), req.size(), req.sha256()));
        respond(ex, MessageType.UPLOAD_INIT_RESPONSE, new UploadInitResponse(uploadId, 0));
    }

    private void resumeQuery(HttpExchange ex, byte[] body, Session session) throws IOException {
        ResumeQueryRequest req = FrameCodec.decode(body, ResumeQueryRequest.class);
        for (Map.Entry<String, Upload> e : uploads.entrySet()) {
            Upload u = e.getValue();
            if (u.owner.equals(session.username) && u.filename.equals(req.filename())
                    && u.size == req.size() && Hashing.hexEquals(u.sha256, req.sha256())) {
                respond(ex, MessageType.RESUME_RESPONSE,
                        new ResumeQueryResponse(true, e.getKey(), u.data.size()));
                return;
            }
        }
        respond(ex, MessageType.RESUME_RESPONSE, new ResumeQueryResponse(false, null, 0));
    }

    private void uploadChunk(HttpExchange ex, Headers h, byte[] body, Session session) throws IOException {
        String uploadId = h.getFirst(Protocol.H_UPLOAD_ID);
        long offset = parseLong(h.getFirst(Protocol.H_OFFSET), -1);
        String chunkSha = h.getFirst(Protocol.H_CHUNK_SHA256);
        Upload u = uploadId == null ? null : uploads.get(uploadId);
        if (u == null || !u.owner.equals(session.username)) {
            error(ex, ErrorCode.NOT_FOUND, "no such upload");
            return;
        }
        if (offset == failChunkAtOffset) {
            failChunkAtOffset = -1;
            error(ex, ErrorCode.INTERNAL, "stub dropped chunk at offset " + offset);
            return;
        }
        if (body.length == 0 || body.length > Protocol.CHUNK_SIZE) {
            error(ex, ErrorCode.TOO_LARGE, "chunk size must be 1.." + Protocol.CHUNK_SIZE);
            return;
        }
        if (offset != u.data.size()) {
            error(ex, ErrorCode.BAD_REQUEST, "non-contiguous offset " + offset + " != " + u.data.size());
            return;
        }
        if (!Hashing.hexEquals(Hashing.sha256Hex(body), chunkSha)) {
            error(ex, ErrorCode.BAD_REQUEST, "chunk sha256 mismatch");
            return;
        }
        u.data.write(body);
        long reported = lieAboutChunkOffset ? u.data.size() + 1 : u.data.size();
        respond(ex, MessageType.UPLOAD_CHUNK_RESPONSE, new UploadChunkResponse(uploadId, reported));
    }

    private void uploadComplete(HttpExchange ex, byte[] body, Session session) throws IOException {
        UploadCompleteRequest req = FrameCodec.decode(body, UploadCompleteRequest.class);
        Upload u = uploads.get(req.uploadId());
        if (u == null || !u.owner.equals(session.username)) {
            error(ex, ErrorCode.NOT_FOUND, "no such upload");
            return;
        }
        if (failCompleteOnce) {
            failCompleteOnce = false;
            error(ex, ErrorCode.INTERNAL, "stub dropped complete");
            return;
        }
        byte[] data = u.data.toByteArray();
        String actual = Hashing.sha256Hex(data);
        if (data.length != u.size || !Hashing.hexEquals(actual, u.sha256)) {
            error(ex, ErrorCode.BAD_REQUEST, "whole file sha256/size mismatch");
            return;
        }
        String fileId = UUID.randomUUID().toString();
        files.put(fileId, new StoredFile(fileId, u.owner, u.filename, data, actual));
        uploads.remove(req.uploadId());
        String reported = tamperUploadCompleteSha ? Hashing.sha256Hex(new byte[]{1, 2, 3}) : actual;
        respond(ex, MessageType.UPLOAD_COMPLETE_RESPONSE, new UploadCompleteResponse(fileId, data.length, reported));
    }

    private void fileRequest(HttpExchange ex, byte[] body, Session session) throws IOException {
        FileRequest req = FrameCodec.decode(body, FileRequest.class);
        StoredFile f = files.get(req.fileId());
        if (f == null) {
            error(ex, ErrorCode.NOT_FOUND, "no such file");
            return;
        }
        if (!f.owner().equals(session.username)) {
            error(ex, ErrorCode.FORBIDDEN, "not your file");
            return;
        }
        if (req.offset() < 0 || req.offset() % Protocol.CHUNK_SIZE != 0 || req.offset() > f.data().length) {
            error(ex, ErrorCode.BAD_REQUEST, "offset must be a multiple of " + Protocol.CHUNK_SIZE);
            return;
        }
        byte[] slice = Arrays.copyOfRange(f.data(), (int) req.offset(), f.data().length);
        if (truncateDownloadAfterBytes >= 0) {
            slice = Arrays.copyOf(slice, (int) Math.min(slice.length, truncateDownloadAfterBytes));
        }
        Headers h = ex.getResponseHeaders();
        h.set(Protocol.H_TYPE, MessageType.FILE_CONTENT.code());
        h.set(Protocol.H_FILE_NAME, URLEncoder.encode(f.filename(), StandardCharsets.UTF_8));
        h.set(Protocol.H_FILE_SIZE, String.valueOf(f.data().length));
        h.set(Protocol.H_FILE_SHA256, tamperDownloadSha ? Hashing.sha256Hex(new byte[]{9, 9}) : f.sha256());
        h.set("Content-Type", "application/octet-stream");
        ex.sendResponseHeaders(200, slice.length == 0 ? -1 : slice.length);
        if (slice.length > 0) {
            try (OutputStream os = ex.getResponseBody()) {
                os.write(slice);
            }
        }
    }

    // ------------------------------------------------------------------

    private void respond(HttpExchange ex, MessageType type, Object dto) throws IOException {
        byte[] body = FrameCodec.encode(dto);
        Headers h = ex.getResponseHeaders();
        h.set(Protocol.H_TYPE, type.code());
        h.set("Content-Type", "application/json");
        ex.sendResponseHeaders(200, body.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(body);
        }
    }

    private void error(HttpExchange ex, ErrorCode code, String message) throws IOException {
        byte[] body = FrameCodec.encode(new ErrorFrame(code.code(), message));
        Headers h = ex.getResponseHeaders();
        h.set(Protocol.H_TYPE, MessageType.ERROR.code());
        h.set("Content-Type", "application/json");
        ex.sendResponseHeaders(code.httpStatus(), body.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(body);
        }
    }

    private static long parseLong(String value, long fallback) {
        if (value == null) {
            return fallback;
        }
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}