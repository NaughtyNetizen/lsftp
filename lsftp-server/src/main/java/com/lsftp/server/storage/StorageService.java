package com.lsftp.server.storage;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.service.AuditService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.util.regex.Pattern;

/**
 * Encrypted file store (design doc §6.1).
 *
 * <p>Layout: {@code {root}/{userId}/{fileId}.enc} for committed files and
 * {@code {root}/tmp/{uploadId}.part} for in-flight uploads (invisible to other users until
 * commit). User supplied filenames never reach the filesystem: they live only in the database.</p>
 *
 * <p>Path safety: user ids must be numeric, file/upload ids must be canonical UUIDs, and every
 * resolved path is normalized and checked to stay inside the storage root. Any violation is
 * rejected with 4001 and audited as TRAVERSAL.</p>
 */
@Service
public class StorageService {

    private static final Logger log = LoggerFactory.getLogger(StorageService.class);

    private static final Pattern UUID_PATTERN = Pattern.compile(
            "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$");
    private static final Pattern USER_ID_PATTERN = Pattern.compile("^[0-9]{1,19}$");

    private static final String TMP_DIR = "tmp";
    private static final String PART_SUFFIX = ".part";
    private static final String ENC_SUFFIX = ".enc";
    private static final String ENC_TMP_SUFFIX = ".enc.tmp";

    private final Path root;
    private final AuditService auditService;

    public StorageService(ServerProperties properties, AuditService auditService) {
        this.root = Path.of(properties.getStorage().getRoot()).toAbsolutePath().normalize();
        this.auditService = auditService;
    }

    /** Absolute, normalized storage root; every other path is guaranteed to stay inside it. */
    public Path root() {
        return root;
    }

    /** Isolated temporary file of an in-flight upload: {@code {root}/tmp/{uploadId}.part}. */
    public Path tempFile(String uploadId) {
        String id = requireUuid(uploadId, "uploadId");
        return checked(root.resolve(TMP_DIR).resolve(id + PART_SUFFIX));
    }

    /**
     * Appends a chunk. The offset must equal the current file length, which rejects reordered,
     * duplicated (overlapping) or gapped writes instead of silently corrupting the upload.
     */
    public void appendChunk(String uploadId, long offset, byte[] data) {
        Path tmp = tempFile(uploadId);
        if (data == null) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "chunk payload is missing");
        }
        if (offset < 0) {
            throw new LsftpException(ErrorCode.BAD_REQUEST, "chunk offset must not be negative");
        }
        long current = tempSize(uploadId);
        if (offset != current) {
            throw new LsftpException(ErrorCode.BAD_REQUEST,
                    "chunk offset " + offset + " does not continue the upload at " + current);
        }
        try {
            createDirectories(tmp.getParent());
            try (OutputStream out = Files.newOutputStream(tmp,
                    StandardOpenOption.CREATE, StandardOpenOption.WRITE, StandardOpenOption.APPEND)) {
                out.write(data);
            }
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to append upload chunk", e);
        }
    }

    /** Bytes received so far for an upload (0 when the temporary file does not exist). */
    public long tempSize(String uploadId) {
        Path tmp = tempFile(uploadId);
        try {
            return Files.exists(tmp) ? Files.size(tmp) : 0L;
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to read upload size", e);
        }
    }

    public InputStream openTemp(String uploadId) {
        Path tmp = tempFile(uploadId);
        if (!Files.exists(tmp)) {
            throw new LsftpException(ErrorCode.NOT_FOUND, "upload not found");
        }
        try {
            return Files.newInputStream(tmp, StandardOpenOption.READ);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to open upload", e);
        }
    }

    /** Per-user directory, created on demand: {@code {root}/{userId}}. */
    public Path userDir(long userId) {
        return userDir(Long.toString(userId));
    }

    /** String form kept explicit so non numeric identifiers are rejected and audited. */
    public Path userDir(String userId) {
        String id = requireUserId(userId);
        Path dir = checked(root.resolve(id));
        createDirectories(dir);
        return dir;
    }

    /** Final on-disk location of a committed file: {@code {root}/{userId}/{fileId}.enc}. */
    public Path encryptedPath(long userId, String fileId) {
        return encryptedFilePath(userId, fileId, ENC_SUFFIX);
    }

    /** Staging location used while encrypting a completed upload. */
    public Path encryptedTmpPath(long userId, String fileId) {
        return encryptedFilePath(userId, fileId, ENC_TMP_SUFFIX);
    }

    /**
     * Publishes a staged file with an atomic rename.
     *
     * <p>If the filesystem does not support {@link StandardCopyOption#ATOMIC_MOVE} (for example a
     * cross-device move or some network mounts), we fall back to {@code REPLACE_EXISTING}: the
     * rename is still a single operation, but it is no longer guaranteed to be atomic, so a
     * concurrent reader could observe the previous file. The fallback is logged.</p>
     */
    public void atomicCommit(Path tmp, Path target) {
        Path source = checked(tmp);
        Path destination = checked(target);
        if (!Files.exists(source)) {
            throw new LsftpException(ErrorCode.NOT_FOUND, "staged file does not exist");
        }
        createDirectories(destination.getParent());
        try {
            Files.move(source, destination, StandardCopyOption.ATOMIC_MOVE);
        } catch (AtomicMoveNotSupportedException e) {
            log.warn("ATOMIC_MOVE unsupported ({} -> {}); falling back to REPLACE_EXISTING",
                    source, destination);
            moveReplacing(source, destination);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "atomic commit failed", e);
        }
    }

    public void deleteFile(long userId, String fileId) {
        Path file = encryptedPath(userId, fileId);
        try {
            Files.deleteIfExists(file);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to delete file", e);
        }
    }

    public void deleteTemp(String uploadId) {
        Path tmp = tempFile(uploadId);
        try {
            Files.deleteIfExists(tmp);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to delete upload", e);
        }
    }

    private Path encryptedFilePath(long userId, String fileId, String suffix) {
        String uid = requireUserId(Long.toString(userId));
        String fid = requireUuid(fileId, "fileId");
        Path dir = checked(root.resolve(uid));
        createDirectories(dir);
        return checked(dir.resolve(fid + suffix));
    }

    private void moveReplacing(Path source, Path destination) {
        try {
            Files.move(source, destination, StandardCopyOption.REPLACE_EXISTING);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "commit failed", e);
        }
    }

    /** Defense in depth: normalize and verify the path is still inside the storage root. */
    private Path checked(Path candidate) {
        Path normalized = candidate.toAbsolutePath().normalize();
        if (!normalized.startsWith(root)) {
            reject("path escapes storage root: " + candidate);
        }
        return normalized;
    }

    private String requireUuid(String value, String label) {
        if (value == null || !UUID_PATTERN.matcher(value).matches()) {
            reject("invalid " + label + " (UUID required): " + value);
        }
        return value;
    }

    private String requireUserId(String value) {
        if (value == null || !USER_ID_PATTERN.matcher(value).matches()) {
            reject("invalid userId (digits required): " + value);
        }
        return value;
    }

    private void reject(String detail) {
        auditService.log(null, null, AuditService.TRAVERSAL, detail, false);
        throw new LsftpException(ErrorCode.BAD_REQUEST, "illegal storage path");
    }

    private void createDirectories(Path dir) {
        try {
            Files.createDirectories(dir);
        } catch (IOException e) {
            throw new LsftpException(ErrorCode.INTERNAL, "failed to create storage directory", e);
        }
    }
}