package com.lsftp.server.transfer;

import com.lsftp.common.dto.CatalogResponse;
import com.lsftp.common.dto.DeleteResponse;
import com.lsftp.common.dto.FileEntry;
import com.lsftp.common.dto.FileRequest;
import com.lsftp.common.dto.ResumeQueryRequest;
import com.lsftp.common.dto.ResumeQueryResponse;
import com.lsftp.common.dto.UploadChunkResponse;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.FileNames;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.crypto.CryptoService;
import com.lsftp.server.domain.FileMeta;
import com.lsftp.server.domain.FileStatus;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.TransferDirection;
import com.lsftp.server.domain.TransferStatus;
import com.lsftp.server.domain.TransferTask;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.FileMetaRepository;
import com.lsftp.server.repo.TransferTaskRepository;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.SessionContext;
import com.lsftp.server.storage.StorageService;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.MediaType;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URLEncoder;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Semaphore;
import java.util.regex.Pattern;

/**
 * Upload / download / resume engine (design doc §3.4, §3.5, §6).
 *
 * <ul>
 *   <li>uploads land in an isolated {@code tmp/{uploadId}.part}; a matching ACTIVE task
 *       (user, filename, size, whole SHA-256) is the resume anchor;</li>
 *   <li>every chunk is hash-checked and must continue the received offset exactly;</li>
 *   <li>UPLOAD_COMPLETE re-hashes the whole .part streaming, then encrypts it chunk by chunk
 *       (AES-256-GCM, fresh per-file DEK) into {@code {fileId}.enc.tmp} and atomically commits;</li>
 *   <li>downloads decrypt chunk-aligned from the requested offset, streaming — never the whole
 *       file in memory — and pace every written chunk through the bandwidth bucket;</li>
 *   <li>per-user Semaphores bound concurrent uploads/downloads; heavy work runs on the bounded
 *       {@link TransferExecutor} so Tomcat threads are never exhausted.</li>
 * </ul>
 */
@Service
public class TransferService {

    private static final Logger log = LoggerFactory.getLogger(TransferService.class);

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern HEX64 = Pattern.compile("^[0-9a-fA-F]{64}$");
    /** nonce(12) + tag(16) added to every encrypted chunk. */
    private static final int GCM_OVERHEAD = 28;

    private final FileMetaRepository fileMetaRepository;
    private final TransferTaskRepository transferTaskRepository;
    private final StorageService storage;
    private final CryptoService crypto;
    private final AuditService audit;
    private final ServerProperties properties;
    private final BandwidthLimiter bandwidth;
    private final TransferExecutor executor;

    private final Map<Long, Semaphore> uploadSlots = new ConcurrentHashMap<>();
    private final Map<Long, Semaphore> downloadSlots = new ConcurrentHashMap<>();
    /** uploadId -> owning userId of tasks holding an upload permit (exactly-once release). */
    private final Map<String, Long> heldUploads = new ConcurrentHashMap<>();
    /** Serializes COMPLETE per upload so the ACTIVE check and the commit are one atomic step. */
    private final Map<String, Object> completeLocks = new ConcurrentHashMap<>();

    public TransferService(FileMetaRepository fileMetaRepository,
                           TransferTaskRepository transferTaskRepository,
                           StorageService storage,
                           CryptoService crypto,
                           AuditService audit,
                           ServerProperties properties,
                           BandwidthLimiter bandwidth,
                           TransferExecutor executor) {
        this.fileMetaRepository = fileMetaRepository;
        this.transferTaskRepository = transferTaskRepository;
        this.storage = storage;
        this.crypto = crypto;
        this.audit = audit;
        this.properties = properties;
        this.bandwidth = bandwidth;
        this.executor = executor;
    }

    // ------------------------------------------------------------------
    // Catalog / delete
    // ------------------------------------------------------------------

    /** The caller's own ACTIVE files only. */
    public CatalogResponse catalog(SessionContext ctx) {
        List<FileEntry> entries = fileMetaRepository
                .findByOwnerIdAndStatus(ctx.user().getId(), FileStatus.ACTIVE).stream()
                .map(f -> new FileEntry(f.getId(), f.getFilename(), f.getSize(), f.getSha256(),
                        f.getCreatedAt().toString()))
                .toList();
        return new CatalogResponse(entries);
    }

    public DeleteResponse delete(SessionContext ctx, String fileId, String ip) {
        requireUuid(fileId);
        FileMeta meta = fileMetaRepository.findByIdAndStatus(fileId, FileStatus.ACTIVE)
                .orElseThrow(() -> new LsftpException(ErrorCode.NOT_FOUND, "file not found"));
        requireOwnerOrAdmin(ctx, meta.getOwnerId(), ip, "delete file " + fileId);
        meta.setStatus(FileStatus.DELETED);
        fileMetaRepository.save(meta);
        storage.deleteFile(meta.getOwnerId(), fileId);
        audit.log(ctx.user().getId(), ip, AuditService.DELETE, "fileId=" + fileId, true);
        return new DeleteResponse(fileId, true);
    }

    // ------------------------------------------------------------------
    // Upload
    // ------------------------------------------------------------------

    public UploadInitResponse uploadInit(SessionContext ctx, UploadInitRequest request, String ip) {
        long userId = ctx.user().getId();
        String filename = request == null ? null : request.filename();
        if (!FileNames.isValid(filename)) {
            audit.log(userId, ip, AuditService.TRAVERSAL, "illegal upload filename: " + filename, false);
            throw new LsftpException(ErrorCode.BAD_REQUEST, "illegal file name");
        }
        long size = request.size();
        if (size <= 0) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "file size must be positive");
        }
        String sha256 = normalizeHash(request.sha256());
        if (sha256 == null) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "sha256 must be 64 hex characters");
        }
        long used = fileMetaRepository.sumSizeByOwnerIdAndStatus(userId, FileStatus.ACTIVE);
        if (size > properties.getQuotaPerUserBytes() - used) {
            audit.log(userId, ip, AuditService.QUOTA_EXCEEDED,
                    "used=" + used + " requested=" + size, false);
            throw new LsftpException(ErrorCode.TOO_LARGE, "storage quota exceeded");
        }

        Optional<TransferTask> existing = transferTaskRepository
                .findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                        userId, filename, size, sha256, TransferStatus.ACTIVE);
        if (existing.isPresent()) {
            TransferTask task = existing.get();
            audit.log(userId, ip, AuditService.UPLOAD_INIT,
                    "resume uploadId=" + task.getId() + " offset=" + task.getReceivedOffset(), true);
            return new UploadInitResponse(task.getId(), task.getReceivedOffset());
        }

        Semaphore slots = uploadSlots.computeIfAbsent(userId,
                key -> new Semaphore(properties.getTransfer().getMaxConcurrentPerUser()));
        if (!slots.tryAcquire()) {
            audit.log(userId, ip, AuditService.RATE_LIMITED, "too many concurrent uploads", false);
            throw new LsftpException(ErrorCode.RATE_LIMITED, "too many concurrent uploads");
        }
        String uploadId = UUID.randomUUID().toString();
        try {
            transferTaskRepository.save(new TransferTask(
                    uploadId, userId, filename, TransferDirection.UPLOAD, size, sha256));
            storage.appendChunk(uploadId, 0, new byte[0]); // create the empty isolated .part
            heldUploads.put(uploadId, userId);
        } catch (RuntimeException e) {
            slots.release();
            throw e;
        }
        audit.log(userId, ip, AuditService.UPLOAD_INIT,
                "uploadId=" + uploadId + " filename=" + filename + " size=" + size, true);
        return new UploadInitResponse(uploadId, 0);
    }

    public UploadChunkResponse uploadChunk(SessionContext ctx, String uploadId, long offset,
                                           String chunkSha256, byte[] data, String ip) {
        TransferTask task = requireOwnedActiveUpload(ctx, uploadId, ip);
        if (data == null || data.length == 0 || data.length > Protocol.CHUNK_SIZE) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "chunk must be 1.." + Protocol.CHUNK_SIZE + " bytes");
        }
        if (chunkSha256 == null || !Hashing.hexEquals(Hashing.sha256Hex(data), chunkSha256)) {
            audit.log(ctx.user().getId(), ip, AuditService.INTEGRITY_FAIL,
                    "chunk sha256 mismatch uploadId=" + uploadId + " offset=" + offset, false);
            throw new LsftpException(ErrorCode.BAD_REQUEST, "chunk SHA-256 mismatch");
        }
        if (offset != task.getReceivedOffset() || offset + data.length > task.getTotalSize()) {
            throw new LsftpException(ErrorCode.BAD_REQUEST,
                    "chunk offset " + offset + " does not continue the upload at " + task.getReceivedOffset());
        }
        bandwidth.acquire(ctx.user().getId(), ctx.user().getRole(), data.length);
        storage.appendChunk(uploadId, offset, data);
        task.setReceivedOffset(offset + data.length);
        transferTaskRepository.save(task);
        return new UploadChunkResponse(uploadId, task.getReceivedOffset());
    }

    public UploadCompleteResponse uploadComplete(SessionContext ctx, String uploadId, String ip) {
        requireUuid(uploadId);
        Object lock = completeLocks.computeIfAbsent(uploadId, key -> new Object());
        synchronized (lock) {
            try {
                TransferTask task = requireOwnedActiveUpload(ctx, uploadId, ip);
                if (task.getReceivedOffset() != task.getTotalSize()) {
                    throw new LsftpException(ErrorCode.BAD_REQUEST,
                            "upload incomplete: received " + task.getReceivedOffset() + " of " + task.getTotalSize());
                }
                // heavy verification + encryption + commit runs on the bounded transfer pool
                return executor.call(() -> commitUpload(ctx, task, ip));
            } finally {
                // safe to drop: after the first commit the task is terminal, so any later
                // COMPLETE fails the ACTIVE check regardless of which lock instance it holds
                completeLocks.remove(uploadId, lock);
            }
        }
    }

    private UploadCompleteResponse commitUpload(SessionContext ctx, TransferTask task, String ip) {
        String uploadId = task.getId();
        long userId = ctx.user().getId();
        String fileId = null;
        boolean committed = false;
        try {
            String actualSha;
            try (InputStream in = storage.openTemp(uploadId)) {
                actualSha = Hashing.sha256Hex(in);
            }
            if (!Hashing.hexEquals(actualSha, task.getSha256())) {
                failTask(task);
                storage.deleteTemp(uploadId);
                releaseUpload(uploadId);
                audit.log(userId, ip, AuditService.INTEGRITY_FAIL,
                        "whole-file sha256 mismatch uploadId=" + uploadId, false);
                throw new LsftpException(ErrorCode.BAD_REQUEST, "upload SHA-256 verification failed");
            }

            fileId = UUID.randomUUID().toString();
            SecretKey dek = crypto.generateDek();
            Path tmp = storage.encryptedTmpPath(userId, fileId);
            Path target = storage.encryptedPath(userId, fileId);
            try (InputStream in = storage.openTemp(uploadId);
                 OutputStream out = Files.newOutputStream(tmp, StandardOpenOption.CREATE,
                         StandardOpenOption.WRITE, StandardOpenOption.TRUNCATE_EXISTING)) {
                byte[] buffer = new byte[Protocol.CHUNK_SIZE];
                int n;
                while ((n = in.readNBytes(buffer, 0, buffer.length)) > 0) {
                    byte[] plain = n == buffer.length ? buffer : Arrays.copyOf(buffer, n);
                    out.write(crypto.encryptChunk(dek, plain));
                }
            }
            storage.atomicCommit(tmp, target);
            committed = true;

            fileMetaRepository.save(new FileMeta(fileId, userId, task.getFilename(),
                    task.getTotalSize(), task.getSha256(), crypto.wrapDek(dek)));
            task.setStatus(TransferStatus.COMPLETED);
            transferTaskRepository.save(task);
            storage.deleteTemp(uploadId);
            releaseUpload(uploadId);
            audit.log(userId, ip, AuditService.UPLOAD_COMPLETE,
                    "fileId=" + fileId + " size=" + task.getTotalSize(), true);
            return new UploadCompleteResponse(fileId, task.getTotalSize(), task.getSha256());
        } catch (LsftpException e) {
            throw e;
        } catch (IOException | RuntimeException e) {
            log.error("upload commit failed for uploadId={}", uploadId, e);
            failTask(task);
            storage.deleteTemp(uploadId);
            if (committed && fileId != null) {
                storage.deleteFile(userId, fileId);
            }
            releaseUpload(uploadId);
            audit.log(userId, ip, AuditService.INTERNAL_ERROR, "upload commit failed: " + uploadId, false);
            throw new LsftpException(ErrorCode.INTERNAL, "upload commit failed", e);
        }
    }

    public ResumeQueryResponse resumeQuery(SessionContext ctx, ResumeQueryRequest request, String ip) {
        Optional<TransferTask> task = transferTaskRepository
                .findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                        ctx.user().getId(),
                        request == null ? null : request.filename(),
                        request == null ? 0 : request.size(),
                        normalizeHash(request == null ? null : request.sha256()),
                        TransferStatus.ACTIVE);
        audit.log(ctx.user().getId(), ip, AuditService.RESUME_QUERY,
                "found=" + task.isPresent(), true);
        return task.map(t -> new ResumeQueryResponse(true, t.getId(), t.getReceivedOffset()))
                .orElseGet(() -> new ResumeQueryResponse(false, null, 0));
    }

    // ------------------------------------------------------------------
    // Download (streaming, chunk-aligned resume)
    // ------------------------------------------------------------------

    public void download(SessionContext ctx, FileRequest request, HttpServletResponse response, String ip)
            throws IOException {
        String fileId = request == null ? null : request.fileId();
        requireUuid(fileId);
        FileMeta meta = fileMetaRepository.findByIdAndStatus(fileId, FileStatus.ACTIVE)
                .orElseThrow(() -> new LsftpException(ErrorCode.NOT_FOUND, "file not found"));
        requireOwnerOrAdmin(ctx, meta.getOwnerId(), ip, "download file " + fileId);
        long offset = request.offset();
        if (offset < 0 || offset > meta.getSize() || offset % Protocol.CHUNK_SIZE != 0) {
            throw new LsftpException(ErrorCode.BAD_REQUEST,
                    "offset must be a chunk-aligned value within [0, " + meta.getSize() + "]");
        }

        long userId = ctx.user().getId();
        Semaphore slots = downloadSlots.computeIfAbsent(userId,
                key -> new Semaphore(properties.getTransfer().getMaxConcurrentPerUser()));
        if (!slots.tryAcquire()) {
            audit.log(userId, ip, AuditService.RATE_LIMITED, "too many concurrent downloads", false);
            throw new LsftpException(ErrorCode.RATE_LIMITED, "too many concurrent downloads");
        }
        try {
            response.setStatus(HttpServletResponse.SC_OK);
            response.setHeader(Protocol.H_VERSION, Integer.toString(Protocol.VERSION));
            response.setHeader(Protocol.H_TYPE, MessageType.FILE_CONTENT.code());
            response.setHeader(Protocol.H_FILE_NAME, URLEncoder.encode(meta.getFilename(), StandardCharsets.UTF_8));
            response.setHeader(Protocol.H_FILE_SIZE, Long.toString(meta.getSize()));
            response.setHeader(Protocol.H_FILE_SHA256, meta.getSha256());
            response.setContentType(MediaType.APPLICATION_OCTET_STREAM_VALUE);
            response.setContentLengthLong(meta.getSize() - offset);
            OutputStream out = response.getOutputStream();
            executor.call(() -> {
                streamDecrypted(meta, offset, ctx, out);
                return null;
            });
            out.flush();
            audit.log(userId, ip, AuditService.DOWNLOAD,
                    "fileId=" + fileId + " offset=" + offset + " bytes=" + (meta.getSize() - offset), true);
        } catch (RuntimeException e) {
            audit.log(userId, ip, AuditService.DOWNLOAD, "fileId=" + fileId + " failed", false);
            throw e;
        } finally {
            slots.release();
        }
    }

    /** Decrypts from the chunk covering {@code offset} to EOF, one 64 KiB chunk at a time. */
    private void streamDecrypted(FileMeta meta, long offset, SessionContext ctx, OutputStream out)
            throws IOException {
        SecretKey dek = crypto.unwrapDek(meta.getDekWrapped());
        Path encrypted = storage.encryptedPath(meta.getOwnerId(), meta.getId());
        long size = meta.getSize();
        long startChunk = offset / Protocol.CHUNK_SIZE;
        long totalChunks = (size + Protocol.CHUNK_SIZE - 1) / Protocol.CHUNK_SIZE;
        try (FileChannel channel = FileChannel.open(encrypted, StandardOpenOption.READ)) {
            long position = startChunk * (Protocol.CHUNK_SIZE + GCM_OVERHEAD);
            byte[] buffer = new byte[Protocol.CHUNK_SIZE + GCM_OVERHEAD];
            for (long i = startChunk; i < totalChunks; i++) {
                int plainLength = (int) Math.min(Protocol.CHUNK_SIZE, size - i * Protocol.CHUNK_SIZE);
                int encryptedLength = plainLength + GCM_OVERHEAD;
                ByteBuffer chunk = ByteBuffer.wrap(buffer, 0, encryptedLength);
                while (chunk.hasRemaining()) {
                    int read = channel.read(chunk, position + chunk.position());
                    if (read < 0) {
                        throw new LsftpException(ErrorCode.INTERNAL, "encrypted file is truncated");
                    }
                }
                byte[] plain = crypto.decryptChunk(dek, Arrays.copyOf(buffer, encryptedLength));
                bandwidth.acquire(ctx.user().getId(), ctx.user().getRole(), plain.length);
                out.write(plain);
                out.flush();
                position += encryptedLength;
            }
        }
    }

    // ------------------------------------------------------------------
    // Shared guards
    // ------------------------------------------------------------------

    private TransferTask requireOwnedActiveUpload(SessionContext ctx, String uploadId, String ip) {
        requireUuid(uploadId);
        TransferTask task = transferTaskRepository.findById(uploadId)
                .orElseThrow(() -> new LsftpException(ErrorCode.NOT_FOUND, "upload not found"));
        if (!task.getUserId().equals(ctx.user().getId())) {
            audit.log(ctx.user().getId(), ip, AuditService.FORBIDDEN,
                    "upload " + uploadId + " belongs to another user", false);
            throw new LsftpException(ErrorCode.FORBIDDEN, "upload belongs to another user");
        }
        if (task.getStatus() != TransferStatus.ACTIVE || task.getDirection() != TransferDirection.UPLOAD) {
            throw new LsftpException(ErrorCode.NOT_FOUND, "upload is not active");
        }
        return task;
    }

    private void requireOwnerOrAdmin(SessionContext ctx, Long ownerId, String ip, String action) {
        if (ctx.user().getRole() != Role.ADMIN && !ownerId.equals(ctx.user().getId())) {
            audit.log(ctx.user().getId(), ip, AuditService.FORBIDDEN, "attempt to " + action, false);
            throw new LsftpException(ErrorCode.FORBIDDEN, "file belongs to another user");
        }
    }

    private void requireUuid(String value) {
        if (value == null || !UUID_PATTERN.matcher(value).matches()) {
            audit.log(null, null, AuditService.TRAVERSAL, "invalid UUID: " + value, false);
            throw new LsftpException(ErrorCode.BAD_REQUEST, "identifier must be a UUID");
        }
    }

    private void failTask(TransferTask task) {
        try {
            task.setStatus(TransferStatus.FAILED);
            transferTaskRepository.save(task);
        } catch (RuntimeException e) {
            log.warn("could not mark task {} FAILED", task.getId(), e);
        }
    }

    /** Releases the upload permit exactly once (idempotent for unknown/already released ids). */
    private void releaseUpload(String uploadId) {
        Long userId = heldUploads.remove(uploadId);
        if (userId != null) {
            Semaphore slots = uploadSlots.get(userId);
            if (slots != null) {
                slots.release();
            }
        }
    }

    private static String normalizeHash(String sha256) {
        if (sha256 == null || !HEX64.matcher(sha256).matches()) {
            return null;
        }
        return sha256.toLowerCase();
    }
}