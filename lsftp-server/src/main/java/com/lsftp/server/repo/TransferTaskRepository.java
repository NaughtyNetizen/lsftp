package com.lsftp.server.repo;

import com.lsftp.server.domain.TransferStatus;
import com.lsftp.server.domain.TransferTask;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface TransferTaskRepository extends JpaRepository<TransferTask, String> {

    /**
     * Resume anchor (design doc §3.4): an interrupted upload is identified by the tuple
     * (user, filename, total size, whole-file SHA-256) while still ACTIVE.
     */
    Optional<TransferTask> findByUserIdAndFilenameAndTotalSizeAndSha256AndStatus(
            @Param("userId") Long userId,
            @Param("filename") String filename,
            @Param("totalSize") long totalSize,
            @Param("sha256") String sha256,
            @Param("status") TransferStatus status);

    List<TransferTask> findByUserIdAndStatus(@Param("userId") Long userId,
                                             @Param("status") TransferStatus status);
}