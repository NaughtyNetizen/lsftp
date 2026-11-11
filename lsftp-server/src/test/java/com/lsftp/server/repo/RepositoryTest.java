package com.lsftp.server.repo;

import com.lsftp.server.domain.FileMeta;
import com.lsftp.server.domain.FileStatus;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.domain.TransferDirection;
import com.lsftp.server.domain.TransferStatus;
import com.lsftp.server.domain.TransferTask;
import com.lsftp.server.domain.UserAccount;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.orm.jpa.DataJpaTest;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Repository behaviour, including the queries the transfer engine relies on
 * (quota sum, ownership scoped lookup, resume matching). All queries are parameterized.
 */
@DataJpaTest
@ActiveProfiles("test")
class RepositoryTest {

    @Autowired
    private UserAccountRepository userAccountRepository;

    @Autowired
    private FileMetaRepository fileMetaRepository;

    @Autowired
    private TransferTaskRepository transferTaskRepository;

    @Autowired
    private SessionTokenRepository sessionTokenRepository;

    @Test
    void findByUsernameReturnsPersistedUser() {
        UserAccount user = userAccountRepository.save(new UserAccount("alice", "$2a$12$hash", Role.USER));

        Optional<UserAccount> found = userAccountRepository.findByUsername("alice");

        assertThat(found).isPresent();
        assertThat(found.get().getId()).isNotNull();
        assertThat(found.get().getRole()).isEqualTo(Role.USER);
        assertThat(found.get().getFailedAttempts()).isZero();
        assertThat(found.get().getCreatedAt()).isNotNull();
        assertThat(userAccountRepository.findByUsername("nobody")).isEmpty();
    }

    @Test
    void usernameIsUnique() {
        userAccountRepository.saveAndFlush(new UserAccount("bob", "hash", Role.USER));

        assertThatThrownBy(() -> userAccountRepository
                .saveAndFlush(new UserAccount("bob", "hash2", Role.USER)))
                .isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    void quotaSumOnlyCountsActiveFilesOfTheOwner() {
        Long owner = 1L;
        Long other = 2L;
        fileMetaRepository.save(new FileMeta(UUID.randomUUID().toString(), owner, "a.txt", 100L, "h1", "w1"));
        fileMetaRepository.save(new FileMeta(UUID.randomUUID().toString(), owner, "b.txt", 250L, "h2", "w2"));
        FileMeta deleted = new FileMeta(UUID.randomUUID().toString(), owner, "c.txt", 900L, "h3", "w3");
        deleted.setStatus(FileStatus.DELETED);
        fileMetaRepository.save(deleted);
        fileMetaRepository.save(new FileMeta(UUID.randomUUID().toString(), other, "d.txt", 5000L, "h4", "w4"));

        assertThat(fileMetaRepository.sumSizeByOwnerIdAndStatus(owner, FileStatus.ACTIVE)).isEqualTo(350L);
        assertThat(fileMetaRepository.sumSizeByOwnerIdAndStatus(other, FileStatus.ACTIVE)).isEqualTo(5000L);
        assertThat(fileMetaRepository.sumSizeByOwnerIdAndStatus(999L, FileStatus.ACTIVE)).isZero();
    }

    @Test
    void fileLookupIsScopedByOwnerAndStatus() {
        Long owner = 11L;
        FileMeta active = fileMetaRepository.save(
                new FileMeta(UUID.randomUUID().toString(), owner, "a.txt", 10L, "h", "w"));
        FileMeta deleted = new FileMeta(UUID.randomUUID().toString(), owner, "b.txt", 10L, "h", "w");
        deleted.setStatus(FileStatus.DELETED);
        fileMetaRepository.save(deleted);

        List<FileMeta> visible = fileMetaRepository.findByOwnerIdAndStatus(owner, FileStatus.ACTIVE);
        assertThat(visible).extracting(FileMeta::getFilename).containsExactly("a.txt");
        assertThat(fileMetaRepository.findByIdAndStatus(active.getId(), FileStatus.ACTIVE)).isPresent();
        assertThat(fileMetaRepository.findByIdAndStatus(deleted.getId(), FileStatus.ACTIVE)).isEmpty();
        assertThat(fileMetaRepository.findByIdAndStatus(active.getId(), FileStatus.DELETED)).isEmpty();
    }

    @Test
    void resumeQueryMatchesUserFilenameSizeHashAndActiveStatus() {
        Long userId = 21L;
        String id = UUID.randomUUID().toString();
        TransferTask task = new TransferTask(id, userId, "big.bin", TransferDirection.UPLOAD, 4096L, "sha");
        task.setReceivedOffset(1024L);
        transferTaskRepository.save(task);

        Optional<TransferTask> match = transferTaskRepository
                .findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                        userId, "big.bin", 4096L, "sha", TransferStatus.ACTIVE);

        assertThat(match).isPresent();
        assertThat(match.get().getReceivedOffset()).isEqualTo(1024L);
        assertThat(transferTaskRepository.findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                userId, "big.bin", 4096L, "different", TransferStatus.ACTIVE)).isEmpty();
        assertThat(transferTaskRepository.findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                999L, "big.bin", 4096L, "sha", TransferStatus.ACTIVE)).isEmpty();
        assertThat(transferTaskRepository.findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
                userId, "big.bin", 4096L, "sha", TransferStatus.COMPLETED)).isEmpty();
    }

    @Test
    void sessionTokenIsStoredByHashAndTracksSequence() {
        String tokenHash = "a".repeat(64);
        Instant expires = Instant.now().plus(30, ChronoUnit.MINUTES);
        sessionTokenRepository.save(new SessionToken(tokenHash, 31L, expires));

        Optional<SessionToken> found = sessionTokenRepository.findById(tokenHash);

        assertThat(found).isPresent();
        assertThat(found.get().getUserId()).isEqualTo(31L);
        assertThat(found.get().getLastSeq()).isZero();
        assertThat(found.get().getExpiresAt()).isEqualTo(expires);

        SessionToken session = found.get();
        session.setLastSeq(9L);
        sessionTokenRepository.saveAndFlush(session);
        assertThat(sessionTokenRepository.findById(tokenHash).orElseThrow().getLastSeq()).isEqualTo(9L);
    }

    @Test
    void transferTaskDirectionAndStatusArePersistedAsStrings() {
        TransferTask task = transferTaskRepository.save(new TransferTask(
                UUID.randomUUID().toString(), 41L, "x.bin", TransferDirection.DOWNLOAD, 10L, "sha"));
        task.setStatus(TransferStatus.FAILED);
        transferTaskRepository.saveAndFlush(task);

        TransferTask reloaded = transferTaskRepository.findById(task.getId()).orElseThrow();
        assertThat(reloaded.getDirection()).isEqualTo(TransferDirection.DOWNLOAD);
        assertThat(reloaded.getStatus()).isEqualTo(TransferStatus.FAILED);
        assertThat(reloaded.getUpdatedAt()).isNotNull();
    }
}