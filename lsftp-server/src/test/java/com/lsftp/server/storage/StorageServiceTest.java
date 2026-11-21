package com.lsftp.server.storage;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.service.AuditService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Comparator;
import java.util.UUID;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Storage safety (design doc §6.1): UUID-only on-disk names, per-user isolation, strictly
 * sequential chunk appends, atomic commit and rejection of every path traversal attempt.
 */
@SpringBootTest
@ActiveProfiles("test")
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class StorageServiceTest {

    @Autowired
    private StorageService storage;

    @Autowired
    private AuditEntryRepository auditRepository;

    @BeforeEach
    void clearAudit() {
        auditRepository.deleteAll();
    }

    @AfterAll
    void removeTestStorage() throws IOException {
        Path root = storage.root();
        if (Files.exists(root)) {
            try (Stream<Path> paths = Files.walk(root)) {
                paths.sorted(Comparator.reverseOrder()).forEach(path -> {
                    try {
                        Files.deleteIfExists(path);
                    } catch (IOException ignored) {
                        // best effort cleanup of the temporary test store
                    }
                });
            }
        }
    }

    private LsftpException catchLsftp(Runnable action) {
        try {
            action.run();
        } catch (LsftpException e) {
            return e;
        }
        throw new AssertionError("expected LsftpException but nothing was thrown");
    }

    @Test
    void tempFileRejectsTraversalAbsoluteAndNonUuidIdentifiers() {
        String[] attacks = {
                "../evil", "..\\evil", "../../etc/passwd", "/etc/passwd", "C:\\windows\\system32",
                "not-a-uuid", "", "   ", null,
                "123e4567-e89b-12d3-a456-426614174000/../x",
                "123e4567-e89b-12d3-a456-426614174000.part"
        };
        for (String attack : attacks) {
            LsftpException error = catchLsftp(() -> storage.tempFile(attack));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        }
        assertThat(auditRepository.findByEvent(AuditService.TRAVERSAL)).hasSize(attacks.length);
    }

    @Test
    void userDirRejectsNonNumericIdentifiers() {
        for (String attack : new String[]{"../1", "1/../../etc", "abc", "-1", "1;DROP TABLE users", "1 ", null}) {
            LsftpException error = catchLsftp(() -> storage.userDir(attack));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        }
        assertThat(auditRepository.findByEvent(AuditService.TRAVERSAL)).isNotEmpty();
    }

    @Test
    void encryptedPathRejectsBadFileIds() {
        for (String attack : new String[]{"../../etc/passwd", "/absolute", "a/b", "not-a-uuid", null}) {
            LsftpException error = catchLsftp(() -> storage.encryptedPath(1L, attack));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
            LsftpException tmpError = catchLsftp(() -> storage.encryptedTmpPath(1L, attack));
            assertThat(tmpError.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        }
        assertThat(auditRepository.findByEvent(AuditService.TRAVERSAL)).isNotEmpty();
    }

    @Test
    void appendChunkRequiresExactOffsetContinuity() throws IOException {
        String uploadId = UUID.randomUUID().toString();

        storage.appendChunk(uploadId, 0L, "hello".getBytes(StandardCharsets.UTF_8));
        assertThat(storage.tempSize(uploadId)).isEqualTo(5L);

        // overlapping write
        assertThat(catchLsftp(() -> storage.appendChunk(uploadId, 0L, "x".getBytes(StandardCharsets.UTF_8)))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        // gap
        assertThat(catchLsftp(() -> storage.appendChunk(uploadId, 100L, "x".getBytes(StandardCharsets.UTF_8)))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        // negative offset
        assertThat(catchLsftp(() -> storage.appendChunk(uploadId, -1L, "x".getBytes(StandardCharsets.UTF_8)))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        assertThat(storage.tempSize(uploadId)).isEqualTo(5L);

        storage.appendChunk(uploadId, 5L, " world".getBytes(StandardCharsets.UTF_8));
        assertThat(storage.tempSize(uploadId)).isEqualTo(11L);
        try (InputStream in = storage.openTemp(uploadId)) {
            assertThat(new String(in.readAllBytes(), StandardCharsets.UTF_8)).isEqualTo("hello world");
        }
    }

    @Test
    void appendChunkRejectsBadUploadIdAndNullPayload() {
        assertThat(catchLsftp(() -> storage.appendChunk("../evil", 0L, new byte[1]))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        String uploadId = UUID.randomUUID().toString();
        assertThat(catchLsftp(() -> storage.appendChunk(uploadId, 0L, null))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
    }

    @Test
    void unknownUploadHasZeroSizeAndCannotBeOpened() {
        String uploadId = UUID.randomUUID().toString();

        assertThat(storage.tempSize(uploadId)).isZero();
        assertThat(catchLsftp(() -> storage.openTemp(uploadId)).getErrorCode())
                .isEqualTo(ErrorCode.NOT_FOUND);
    }

    @Test
    void atomicCommitPublishesTargetAndRemovesTemporaryFile() throws IOException {
        String uploadId = UUID.randomUUID().toString();
        String fileId = UUID.randomUUID().toString();
        byte[] payload = "encrypted payload".getBytes(StandardCharsets.UTF_8);
        storage.appendChunk(uploadId, 0L, payload);
        Path tmp = storage.tempFile(uploadId);
        Path target = storage.encryptedPath(1L, fileId);

        storage.atomicCommit(tmp, target);

        assertThat(target).exists();
        assertThat(Files.readAllBytes(target)).isEqualTo(payload);
        assertThat(tmp).doesNotExist();
        assertThat(storage.tempSize(uploadId)).isZero();
    }

    @Test
    void atomicCommitReplacesAnExistingTarget() throws IOException {
        String uploadId = UUID.randomUUID().toString();
        String fileId = UUID.randomUUID().toString();
        Path target = storage.encryptedPath(2L, fileId);
        Files.createDirectories(target.getParent());
        Files.write(target, "old".getBytes(StandardCharsets.UTF_8));
        storage.appendChunk(uploadId, 0L, "new".getBytes(StandardCharsets.UTF_8));

        storage.atomicCommit(storage.tempFile(uploadId), target);

        assertThat(Files.readString(target)).isEqualTo("new");
    }

    @Test
    void atomicCommitRefusesPathsOutsideTheStorageRoot() throws IOException {
        // a sibling directory of the storage root: outside the store, but writable
        Path outsideDir = Files.createDirectories(
                storage.root().getParent().resolve("lsftp-outside-" + UUID.randomUUID()));
        Path outside = Files.createFile(outsideDir.resolve("outside.bin"));
        String uploadId = UUID.randomUUID().toString();
        storage.appendChunk(uploadId, 0L, "data".getBytes(StandardCharsets.UTF_8));
        Path inside = storage.tempFile(uploadId);
        try {
            assertThat(catchLsftp(() -> storage.atomicCommit(outside, storage.encryptedPath(3L, UUID.randomUUID().toString())))
                    .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
            assertThat(catchLsftp(() -> storage.atomicCommit(inside, outside))
                    .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
            assertThat(catchLsftp(() -> storage.atomicCommit(inside, inside.resolve("../../../../evil.enc")))
                    .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
            assertThat(outside).exists();
            assertThat(inside).exists();
        } finally {
            Files.deleteIfExists(outside);
            Files.deleteIfExists(outsideDir);
        }
    }

    @Test
    void userDirectoriesAreIsolatedAndCreatedUnderTheRoot() {
        Path first = storage.userDir(101L);
        Path second = storage.userDir(202L);

        assertThat(first).isDirectory();
        assertThat(second).isDirectory();
        assertThat(first).isNotEqualTo(second);
        assertThat(first).startsWith(storage.root());
        assertThat(second).startsWith(storage.root());

        String fileId = UUID.randomUUID().toString();
        Path firstFile = storage.encryptedPath(101L, fileId);
        assertThat(firstFile.startsWith(first)).isTrue();
        assertThat(firstFile.startsWith(second)).isFalse();
        assertThat(firstFile.getFileName().toString()).isEqualTo(fileId + ".enc");
        assertThat(storage.encryptedTmpPath(101L, fileId).getFileName().toString())
                .isEqualTo(fileId + ".enc.tmp");
    }

    @Test
    void deleteFileOnlyRemovesTheOwnersFile() throws IOException {
        String fileIdA = UUID.randomUUID().toString();
        String fileIdB = UUID.randomUUID().toString();
        Path fileA = storage.encryptedPath(301L, fileIdA);
        Path fileB = storage.encryptedPath(302L, fileIdB);
        Files.createDirectories(fileA.getParent());
        Files.createDirectories(fileB.getParent());
        Files.write(fileA, "a".getBytes(StandardCharsets.UTF_8));
        Files.write(fileB, "b".getBytes(StandardCharsets.UTF_8));

        storage.deleteFile(301L, fileIdA);

        assertThat(fileA).doesNotExist();
        assertThat(fileB).exists();
        // idempotent and safe against traversal
        storage.deleteFile(301L, fileIdA);
        assertThat(catchLsftp(() -> storage.deleteFile(301L, "../../" + fileIdB))
                .getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        assertThat(fileB).exists();
    }

    @Test
    void deleteTempRemovesThePartFile() {
        String uploadId = UUID.randomUUID().toString();
        storage.appendChunk(uploadId, 0L, "partial".getBytes(StandardCharsets.UTF_8));
        Path tmp = storage.tempFile(uploadId);
        assertThat(tmp).exists();

        storage.deleteTemp(uploadId);

        assertThat(tmp).doesNotExist();
        storage.deleteTemp(uploadId);
        assertThat(catchLsftp(() -> storage.deleteTemp("../evil")).getErrorCode())
                .isEqualTo(ErrorCode.BAD_REQUEST);
    }

    @Test
    void tempFilesLiveInAnIsolatedTemporaryArea() {
        String uploadId = UUID.randomUUID().toString();
        Path tmp = storage.tempFile(uploadId);

        assertThat(tmp.getParent()).isEqualTo(storage.root().resolve("tmp"));
        assertThat(tmp.getFileName().toString()).isEqualTo(uploadId + ".part");
        assertThat(tmp.startsWith(storage.userDir(1L))).isFalse();
    }
}