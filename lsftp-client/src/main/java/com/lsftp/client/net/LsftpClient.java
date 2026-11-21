package com.lsftp.client.net;

import com.lsftp.common.codec.FrameCodec;
import com.lsftp.common.dto.CatalogRequest;
import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.DeleteRequest;
import com.lsftp.common.dto.DeleteResponse;
import com.lsftp.common.dto.ErrorFrame;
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

import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URI;
import java.net.URLDecoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.HexFormat;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.LongConsumer;
import java.util.function.Supplier;

/**
 * LSFTP 客户端传输层：单个共享 {@link HttpClient}（HTTP/1.1，连接池复用 = 长连接）。
 *
 * <p>课程 PDF p36 硬性要求：长连接、显式 {@code Connection: keep-alive}、守护线程维护连接直至手动关闭。
 * 因此这里<b>禁止</b>一次请求即关闭连接：所有帧共用同一个 HttpClient，连接由 JDK 连接池保持，
 * 由 {@link HeartbeatDaemon} 每 {@link Protocol#HEARTBEAT_INTERVAL_SECONDS} 秒发心跳保活，
 * 只有用户 exit / logout 时才停止。</p>
 *
 * <p>所有业务帧 POST 到 {@code {baseUrl}/lsftp/v1/frame}，控制帧 application/json，数据帧 application/octet-stream。</p>
 */
public final class LsftpClient implements AutoCloseable {

    /** 连接超时 10s。 */
    public static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    /** 单请求超时 60s（与服务端 keepAliveTimeout 对齐）。 */
    public static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(60);

    private static final String ALLOW_RESTRICTED = "jdk.httpclient.allowRestrictedHeaders";
    private static final AtomicBoolean KEEP_ALIVE_WARNED = new AtomicBoolean();

    static {
        // JDK HttpClient 默认把 Connection 视为受限报头；必须在 jdk.internal.net.http 初始化前放开，
        // 才能满足 PDF p36「每个请求显式 Connection: keep-alive」的硬性要求。
        String current = System.getProperty(ALLOW_RESTRICTED, "");
        boolean has = false;
        for (String part : current.split(",")) {
            if (part.trim().equalsIgnoreCase("connection")) {
                has = true;
                break;
            }
        }
        if (!has) {
            System.setProperty(ALLOW_RESTRICTED, current.isBlank() ? "connection" : current + ",connection");
        }
    }

    private final HttpClient http;
    private final URI frameUri;
    /** 会话内序号，从 1 严格单调递增；login 成功后重置为 0。 */
    private final AtomicLong seq = new AtomicLong();
    /** 帧发送顺序锁：保证 Seq 分配顺序 == 到达服务端顺序（防重放校验要求严格单调）。 */
    private final ReentrantLock dispatchLock = new ReentrantLock(true);
    /** 会话令牌，仅存内存。 */
    private volatile String token;

    /** 明文 HTTP 构造器：仅供本地测试替身 / 开发 stub 使用。 */
    public LsftpClient(String baseUrl) {
        this(baseUrl, null);
    }

    /** mTLS 构造器：客户端证书 + CA truststore（PKCS12）。 */
    public LsftpClient(String baseUrl, Path keystore, String keystorePassword,
                       Path truststore, String truststorePassword) throws IOException {
        this(baseUrl, TlsContexts.fromPkcs12(keystore,
                keystorePassword == null ? null : keystorePassword.toCharArray(),
                truststore,
                truststorePassword == null ? null : truststorePassword.toCharArray()));
    }

    public LsftpClient(String baseUrl, SSLContext sslContext) {
        URI base = URI.create(baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl);
        String scheme = base.getScheme() == null ? "" : base.getScheme().toLowerCase();
        if (!scheme.equals("http") && !scheme.equals("https")) {
            throw new IllegalArgumentException("server URL must be http(s): " + baseUrl);
        }
        if (scheme.equals("https") && sslContext == null) {
            throw new IllegalArgumentException("https requires --keystore/--truststore (mTLS); plain client is http-only");
        }
        this.frameUri = base.resolve(Protocol.FRAME_ENDPOINT);
        HttpClient.Builder builder = HttpClient.newBuilder()
                // HTTP/1.1 持久连接：连接池复用，禁止一次请求即关连接（PDF p36）
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(CONNECT_TIMEOUT)
                .followRedirects(HttpClient.Redirect.NEVER);
        if (sslContext != null) {
            builder.sslContext(sslContext);
        }
        this.http = builder.build();
    }

    public String token() {
        return token;
    }

    public long lastSeq() {
        return seq.get();
    }

    public String baseUrl() {
        String uri = frameUri.toString();
        return uri.substring(0, uri.length() - Protocol.FRAME_ENDPOINT.length());
    }

    // ------------------------------------------------------------------
    // 会话与目录
    // ------------------------------------------------------------------

    public RegisterResponse register(String username, String password) throws IOException {
        return sessionFreeControl(MessageType.REGISTER_REQUEST, new RegisterRequest(username, password),
                MessageType.REGISTER_RESPONSE, RegisterResponse.class);
    }

    public LoginResponse login(String username, String password) throws IOException {
        LoginResponse resp = sessionFreeControl(MessageType.LOGIN_REQUEST, new LoginRequest(username, password),
                MessageType.LOGIN_RESPONSE, LoginResponse.class);
        // 新会话：Seq 重置为 0，之后每帧 incrementAndGet() 从 1 开始
        seq.set(0);
        token = resp.token();
        return resp;
    }

    public LogoutResponse logout() throws IOException {
        try {
            return control(MessageType.LOGOUT_REQUEST, new LogoutRequest(),
                    MessageType.LOGOUT_RESPONSE, LogoutResponse.class);
        } finally {
            token = null;
        }
    }

    public CatalogResponse catalog() throws IOException {
        return control(MessageType.CATALOG_REQUEST, new CatalogRequest(),
                MessageType.CATALOG_RESPONSE, CatalogResponse.class);
    }

    public DeleteResponse delete(String fileId) throws IOException {
        return control(MessageType.DELETE_REQUEST, new DeleteRequest(fileId),
                MessageType.DELETE_RESPONSE, DeleteResponse.class);
    }

    public HeartbeatResponse heartbeat() throws IOException {
        return control(MessageType.HEARTBEAT_REQUEST, new HeartbeatRequest(),
                MessageType.HEARTBEAT_RESPONSE, HeartbeatResponse.class);
    }

    // ------------------------------------------------------------------
    // 上传（含断点续传）
    // ------------------------------------------------------------------

    public UploadInitResponse uploadInit(String filename, long size, String sha256) throws IOException {
        return control(MessageType.UPLOAD_INIT, new UploadInitRequest(filename, size, sha256),
                MessageType.UPLOAD_INIT_RESPONSE, UploadInitResponse.class);
    }

    public ResumeQueryResponse resumeQuery(String filename, long size, String sha256) throws IOException {
        return control(MessageType.RESUME_QUERY, new ResumeQueryRequest(filename, size, sha256),
                MessageType.RESUME_RESPONSE, ResumeQueryResponse.class);
    }

    /** 数据帧：application/octet-stream，头带 Upload-Id / Offset / Chunk-Sha256（本块明文 SHA-256）。 */
    public UploadChunkResponse uploadChunk(String uploadId, long offset, byte[] chunk) throws IOException {
        String chunkSha = Hashing.sha256Hex(chunk);
        HttpResponse<byte[]> resp = sendOrdered(() -> newRequest(MessageType.UPLOAD_CHUNK, true)
                .header(Protocol.H_UPLOAD_ID, uploadId)
                .header(Protocol.H_OFFSET, String.valueOf(offset))
                .header(Protocol.H_CHUNK_SHA256, chunkSha)
                .header("Content-Type", "application/octet-stream")
                .POST(HttpRequest.BodyPublishers.ofByteArray(chunk))
                .build(), HttpResponse.BodyHandlers.ofByteArray());
        return decodeControl(resp, MessageType.UPLOAD_CHUNK_RESPONSE, UploadChunkResponse.class);
    }

    public UploadCompleteResponse uploadComplete(String uploadId) throws IOException {
        return control(MessageType.UPLOAD_COMPLETE, new UploadCompleteRequest(uploadId),
                MessageType.UPLOAD_COMPLETE_RESPONSE, UploadCompleteResponse.class);
    }

    public UploadCompleteResponse upload(Path file) throws IOException {
        return upload(file, bytes -> {
        });
    }

    /**
     * 完整上传流程：流式算整文件 SHA-256 → RESUME_QUERY（命中则续传）→ 否则 UPLOAD_INIT →
     * 循环 UPLOAD_CHUNK（64KiB）→ UPLOAD_COMPLETE 并比对整体哈希。
     *
     * @param progress 已发送字节数回调（含续传起点），用于任务进度
     */
    public UploadCompleteResponse upload(Path file, LongConsumer progress) throws IOException {
        String filename = file.getFileName().toString();
        if (!FileNames.isValid(filename)) {
            throw new IOException("invalid file name for LSFTP: " + filename);
        }
        long size = Files.size(file);
        String sha256;
        try (InputStream in = Files.newInputStream(file)) {
            sha256 = Hashing.sha256Hex(in);
        }

        String uploadId;
        long offset;
        ResumeQueryResponse resume = resumeQuery(filename, size, sha256);
        if (resume.found()) {
            uploadId = resume.uploadId();
            offset = resume.receivedOffset();
        } else {
            UploadInitResponse init = uploadInit(filename, size, sha256);
            uploadId = init.uploadId();
            offset = init.receivedOffset();
        }
        if (uploadId == null || uploadId.isBlank()) {
            throw new IOException("server returned no uploadId");
        }
        // offset == size 表示服务端已收齐全部字节（上次 COMPLETE 失败），直接收尾；
        // 其余偏移必须块对齐，否则无法从 chunk 边界续传
        if (offset < 0 || offset > size || (offset != size && offset % Protocol.CHUNK_SIZE != 0)) {
            throw new IOException("server returned invalid resume offset " + offset + " for size " + size);
        }
        progress.accept(offset);

        try (InputStream in = Files.newInputStream(file)) {
            in.skipNBytes(offset);
            while (offset < size) {
                byte[] chunk = in.readNBytes(Protocol.CHUNK_SIZE);
                if (chunk.length == 0) {
                    throw new IOException("file shrank during upload: unexpected EOF at offset " + offset);
                }
                UploadChunkResponse ack = uploadChunk(uploadId, offset, chunk);
                long expected = offset + chunk.length;
                if (ack.receivedOffset() != expected) {
                    throw new IOException("upload offset mismatch: server receivedOffset " + ack.receivedOffset()
                            + " != expected " + expected);
                }
                offset = ack.receivedOffset();
                progress.accept(offset);
            }
        }

        UploadCompleteResponse done = uploadComplete(uploadId);
        if (done.size() != size || !Hashing.hexEquals(done.sha256(), sha256)) {
            throw new IOException("upload SHA-256 verification failed for " + filename
                    + ": server reported " + done.sha256() + " (" + done.size() + " bytes), local " + sha256
                    + " (" + size + " bytes)");
        }
        return done;
    }

    // ------------------------------------------------------------------
    // 下载（含断点续传）
    // ------------------------------------------------------------------

    /**
     * 发起 FILE_REQUEST，返回 LSFTP-Type=33(FILE_CONTENT) 的流式响应，调用方负责关闭 body。
     * offset 必须是 {@link Protocol#CHUNK_SIZE} 的整数倍（0 表示从头）。
     */
    public HttpResponse<InputStream> fileRequest(String fileId, long offset) throws IOException {
        requireAlignedOffset(offset);
        byte[] body = FrameCodec.encode(new FileRequest(fileId, offset));
        HttpResponse<InputStream> resp = sendOrdered(() -> newRequest(MessageType.FILE_REQUEST, true)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build(), HttpResponse.BodyHandlers.ofInputStream());
        MessageType actual = responseType(resp);
        if (actual == MessageType.ERROR || resp.statusCode() / 100 != 2) {
            try (InputStream in = resp.body()) {
                throw errorFromStream(resp.statusCode(), in);
            }
        }
        if (actual != MessageType.FILE_CONTENT) {
            try (InputStream in = resp.body()) {
                throw new IOException("unexpected LSFTP-Type " + actual.code() + ", expected "
                        + MessageType.FILE_CONTENT.code());
            }
        }
        return resp;
    }

    public DownloadResult download(String fileId, long offset, Path destination) throws IOException {
        return download(fileId, offset, destination, bytes -> {
        });
    }

    /** 只关心字节进度的下载重载。 */
    public DownloadResult download(String fileId, long offset, Path destination, LongConsumer progress)
            throws IOException {
        return download(fileId, offset, destination, DownloadListener.ofBytes(progress));
    }

    /**
     * 流式下载：边收边写本地文件边算 SHA-256；offset&gt;0 时先哈希本地已有前缀再继续追加。
     * 完成后与响应头 LSFTP-File-Sha256 比对，不一致则删除半成品并抛 IOException；
     * 若只是字节数不足（传输中断），保留部分文件以便块对齐续传。
     *
     * @param offset      块对齐的续传偏移；&gt;0 时 destination 必须已存在且长度恰好等于 offset
     * @param destination 本地目标文件
     * @param listener    元数据与字节进度回调
     */
    public DownloadResult download(String fileId, long offset, Path destination, DownloadListener listener)
            throws IOException {
        requireAlignedOffset(offset);
        if (offset > 0) {
            if (!Files.exists(destination)) {
                throw new IOException("resume download needs the existing partial file: " + destination);
            }
            long local = Files.size(destination);
            if (local != offset) {
                throw new IOException("partial file size " + local + " != requested offset " + offset
                        + " (offset must be block aligned)");
            }
        }
        Path parent = destination.toAbsolutePath().getParent();
        if (parent != null) {
            Files.createDirectories(parent);
        }

        HttpResponse<InputStream> resp = fileRequest(fileId, offset);
        try (InputStream in = resp.body()) {
            String filename = URLDecoder.decode(requiredHeader(resp, Protocol.H_FILE_NAME), StandardCharsets.UTF_8);
            long size = parseSize(requiredHeader(resp, Protocol.H_FILE_SIZE));
            String expectedSha = requiredHeader(resp, Protocol.H_FILE_SHA256);
            if (size < offset) {
                throw new IOException("server file size " + size + " is smaller than resume offset " + offset);
            }
            listener.onMetadata(filename, size, expectedSha);

            MessageDigest digest = newDigest();
            if (offset > 0) {
                // 续传：先把本地已有前缀喂进哈希，再继续累计下载字节
                try (InputStream prefix = Files.newInputStream(destination)) {
                    byte[] buf = new byte[Protocol.CHUNK_SIZE];
                    int n;
                    while ((n = prefix.read(buf)) != -1) {
                        digest.update(buf, 0, n);
                    }
                }
            }

            long received = 0;
            listener.onBytes(offset);
            StandardOpenOption[] options = offset > 0
                    ? new StandardOpenOption[]{StandardOpenOption.WRITE, StandardOpenOption.APPEND}
                    : new StandardOpenOption[]{StandardOpenOption.CREATE, StandardOpenOption.WRITE,
                            StandardOpenOption.TRUNCATE_EXISTING};
            try (OutputStream out = Files.newOutputStream(destination, options)) {
                byte[] buf = new byte[Protocol.CHUNK_SIZE];
                int n;
                while ((n = in.read(buf)) != -1) {
                    out.write(buf, 0, n);
                    digest.update(buf, 0, n);
                    received += n;
                    listener.onBytes(offset + received);
                }
            }

            if (offset + received != size) {
                // 传输中断：保留部分文件（可能非块对齐），由 TransferManager 截断到块边界后续传
                throw new IOException("download incomplete for " + filename + ": got " + (offset + received)
                        + " bytes, server declared " + size);
            }
            String actualSha = HexFormat.of().formatHex(digest.digest());
            if (!Hashing.hexEquals(actualSha, expectedSha)) {
                // 完整性校验失败：删除半成品，绝不留下不可信文件
                Files.deleteIfExists(destination);
                throw new IOException("download SHA-256 verification failed for " + filename
                        + ": server " + expectedSha + ", local " + actualSha);
            }
            return new DownloadResult(fileId, filename, size, expectedSha, destination);
        }
    }

    private static void requireAlignedOffset(long offset) throws IOException {
        if (offset < 0 || offset % Protocol.CHUNK_SIZE != 0) {
            throw new IOException("download offset must be a non-negative multiple of "
                    + Protocol.CHUNK_SIZE + ", got " + offset);
        }
    }

    private static String requiredHeader(HttpResponse<?> resp, String name) throws IOException {
        return resp.headers().firstValue(name)
                .orElseThrow(() -> new IOException("response missing " + name + " header"));
    }

    private static long parseSize(String value) throws IOException {
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            throw new IOException("invalid " + Protocol.H_FILE_SIZE + " header: " + value, e);
        }
    }

    private static MessageDigest newDigest() throws IOException {
        try {
            return MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 unavailable", e);
        }
    }

    // ------------------------------------------------------------------
    // 帧收发基础设施
    // ------------------------------------------------------------------

    private <T> T sessionFreeControl(MessageType requestType, Object request,
                                     MessageType responseType, Class<T> responseClass) throws IOException {
        byte[] body = FrameCodec.encode(request);
        HttpResponse<byte[]> resp = sendOrdered(() -> newRequest(requestType, false)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build(), HttpResponse.BodyHandlers.ofByteArray());
        return decodeControl(resp, responseType, responseClass);
    }

    private <T> T control(MessageType requestType, Object request,
                          MessageType responseType, Class<T> responseClass) throws IOException {
        byte[] body = FrameCodec.encode(request);
        HttpResponse<byte[]> resp = sendOrdered(() -> newRequest(requestType, true)
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                .build(), HttpResponse.BodyHandlers.ofByteArray());
        return decodeControl(resp, responseType, responseClass);
    }

    private HttpRequest.Builder newRequest(MessageType type, boolean session) {
        HttpRequest.Builder builder = HttpRequest.newBuilder(frameUri)
                .timeout(REQUEST_TIMEOUT)
                .header(Protocol.H_VERSION, String.valueOf(Protocol.VERSION))
                .header(Protocol.H_TYPE, type.code())
                .header(Protocol.H_TIMESTAMP, String.valueOf(System.currentTimeMillis()));
        keepAlive(builder);
        if (session) {
            String current = token;
            if (current != null) {
                builder.header(Protocol.H_TOKEN, current);
                builder.header(Protocol.H_SEQ, String.valueOf(seq.incrementAndGet()));
            }
        }
        return builder;
    }

    /**
     * 课程 PDF p36 硬性要求：每个请求显式 {@code Connection: keep-alive}，长连接由共享 HttpClient 连接池维持，
     * 禁止一次请求即关闭连接。
     */
    private static void keepAlive(HttpRequest.Builder builder) {
        try {
            builder.header("Connection", "keep-alive");
        } catch (IllegalArgumentException e) {
            // 仅当 JVM 中 jdk.internal.net.http 已被提前初始化时才会发生；HTTP/1.1 默认仍是持久连接。
            if (KEEP_ALIVE_WARNED.compareAndSet(false, true)) {
                System.err.println("[lsftp] warning: JDK restricted-header policy already initialised; "
                        + "explicit Connection: keep-alive unavailable (HTTP/1.1 persistence still in effect)");
            }
        }
    }

    /**
     * 按序发送一帧：Seq 分配与发送在同一把会话锁内完成，保证服务端「Seq 严格单调递增」的防重放校验
     * 在多线程并发传输下也成立（否则并发请求可能乱序到达而被判 4091）。
     *
     * <p>锁只覆盖到「收到响应头」为止：下载响应体在锁外流式读取，因此大文件下载不会阻塞其他任务。
     * 任务级并发（整文件哈希、分块准备、磁盘写入）仍由 TransferManager 的 4 线程池并行执行。</p>
     */
    private <T> HttpResponse<T> sendOrdered(Supplier<HttpRequest> requestFactory,
                                            HttpResponse.BodyHandler<T> handler) throws IOException {
        dispatchLock.lock();
        try {
            return http.send(requestFactory.get(), handler);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted while sending LSFTP frame", e);
        } finally {
            dispatchLock.unlock();
        }
    }

    private <T> T decodeControl(HttpResponse<byte[]> resp, MessageType expected, Class<T> responseClass)
            throws IOException {
        MessageType actual = responseType(resp);
        if (actual == MessageType.ERROR || resp.statusCode() / 100 != 2) {
            throw errorFrom(resp.statusCode(), resp.body());
        }
        if (actual != expected) {
            throw new IOException("unexpected LSFTP-Type " + actual.code() + ", expected " + expected.code());
        }
        return FrameCodec.decode(resp.body(), responseClass);
    }

    private static MessageType responseType(HttpResponse<?> resp) throws IOException {
        String code = resp.headers().firstValue(Protocol.H_TYPE).orElse(null);
        if (code == null) {
            throw new IOException("response missing " + Protocol.H_TYPE + " header (HTTP " + resp.statusCode() + ")");
        }
        try {
            return MessageType.fromCode(code);
        } catch (IllegalArgumentException e) {
            throw new IOException("response has unknown " + Protocol.H_TYPE + ": " + code, e);
        }
    }

    /** 尽量把响应体解析成 ErrorFrame；HTTP 非 2xx 且无错误帧时退化为 5001。 */
    private static LsftpServerException errorFrom(int httpStatus, byte[] body) {
        if (body != null && body.length > 0) {
            try {
                ErrorFrame frame = FrameCodec.decode(body, ErrorFrame.class);
                if (frame != null && frame.code() != 0) {
                    return new LsftpServerException(frame.code(), frame.message());
                }
            } catch (RuntimeException ignored) {
                // 不是合法 ErrorFrame，落到下面的兜底
            }
        }
        return new LsftpServerException(ErrorCode.INTERNAL.code(), "HTTP " + httpStatus + " without ErrorFrame");
    }

    private static LsftpServerException errorFromStream(int httpStatus, InputStream body) throws IOException {
        byte[] bytes = body == null ? new byte[0] : body.readAllBytes();
        return errorFrom(httpStatus, bytes);
    }

    @Override
    public void close() {
        // 只有用户手动 exit / 客户端关闭时才释放连接池（PDF p36：守护至手动关闭）
        http.close();
    }
}