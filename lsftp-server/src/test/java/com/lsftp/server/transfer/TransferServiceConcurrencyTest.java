package com.lsftp.server.transfer;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.UploadCompleteResponse;
import com.lsftp.common.dto.UploadInitRequest;
import com.lsftp.common.dto.UploadInitResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.domain.FileStatus;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.TransferStatus;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.repo.FileMetaRepository;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.TransferTaskRepository;
import com.lsftp.server.repo.UserAccountRepository;
import com.lsftp.server.service.AuthService;
import com.lsftp.server.service.SessionContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * UPLOAD_COMPLETE must commit exactly once even when two COMPLETE frames for the same upload
 * arrive concurrently (duplicate request / retry storm): one caller gets the fileId, the other
 * a NOT_FOUND error, and exactly one FileMeta plus a COMPLETED task remain.
 */
@SpringBootTest
@ActiveProfiles("test")
class TransferServiceConcurrencyTest {

    private static final String IP = "10.2.0.1";
    private static final String PASSWORD = "Passw0rd!23";

    @Autowired
    private TransferService transferService;

    @Autowired
    private AuthService authService;

    @Autowired
    private UserAccountRepository userRepository;

    @Autowired
    private SessionTokenRepository sessionRepository;

    @Autowired
    private TransferTaskRepository transferTaskRepository;

    @Autowired
    private FileMetaRepository fileMetaRepository;

    @Autowired
    private AuditEntryRepository auditRepository;

    @BeforeEach
    void resetState() {
        sessionRepository.deleteAll();
        auditRepository.deleteAll();
        transferTaskRepository.deleteAll();
        fileMetaRepository.deleteAll();
        userRepository.deleteAll();
    }

    @Test
    void concurrentUploadCompleteCommitsExactlyOnce() throws Exception {
        authService.register(new RegisterRequest("double_commit", PASSWORD), IP);
        UserAccount user = userRepository.findByUsername("double_commit").orElseThrow();
        user.setRole(Role.ADMIN); // unlimited bandwidth: keep the upload phase short
        userRepository.saveAndFlush(user);
        String token = authService.login(new LoginRequest("double_commit", PASSWORD), IP).token();
        SessionContext ctx = authService.authenticate(token, IP);

        int size = 4 * 1024 * 1024;
        byte[] data = new byte[size];
        new Random(7).nextBytes(data);
        String sha = Hashing.sha256Hex(data);
        UploadInitResponse init = transferService.uploadInit(ctx,
                new UploadInitRequest("double.bin", size, sha), IP);
        for (int offset = 0; offset < size; offset += Protocol.CHUNK_SIZE) {
            byte[] chunk = Arrays.copyOfRange(data, offset, Math.min(offset + Protocol.CHUNK_SIZE, size));
            transferService.uploadChunk(ctx, init.uploadId(), offset, Hashing.sha256Hex(chunk), chunk, IP);
        }

        CyclicBarrier barrier = new CyclicBarrier(2);
        Callable<UploadCompleteResponse> complete = () -> {
            barrier.await(10, TimeUnit.SECONDS);
            return transferService.uploadComplete(ctx, init.uploadId(), IP);
        };
        List<Object> outcomes = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(2)) {
            Future<UploadCompleteResponse> f1 = pool.submit(complete);
            Future<UploadCompleteResponse> f2 = pool.submit(complete);
            for (Future<UploadCompleteResponse> f : List.of(f1, f2)) {
                try {
                    outcomes.add(f.get(60, TimeUnit.SECONDS));
                } catch (ExecutionException e) {
                    outcomes.add(e.getCause());
                }
            }
        }

        assertThat(outcomes).filteredOn(o -> o instanceof UploadCompleteResponse).hasSize(1);
        assertThat(outcomes).anySatisfy(o -> {
            assertThat(o).isInstanceOf(LsftpException.class);
            assertThat(((LsftpException) o).getErrorCode()).isEqualTo(ErrorCode.NOT_FOUND);
        });
        assertThat(fileMetaRepository.findByOwnerIdAndStatus(user.getId(), FileStatus.ACTIVE)).hasSize(1);
        assertThat(transferTaskRepository.findById(init.uploadId()).orElseThrow().getStatus())
                .isEqualTo(TransferStatus.COMPLETED);
    }
}