package com.lsftp.server.repo;

import com.lsftp.server.domain.FileMeta;
import com.lsftp.server.domain.FileStatus;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.List;
import java.util.Optional;

public interface FileMetaRepository extends JpaRepository<FileMeta, String> {

    /** Quota usage: total bytes of the owner's ACTIVE files (0 when none). */
    @Query("select coalesce(sum(f.size), 0) from FileMeta f where f.ownerId = :ownerId and f.status = :status")
    long sumSizeByOwnerIdAndStatus(@Param("ownerId") Long ownerId, @Param("status") FileStatus status);

    List<FileMeta> findByOwnerIdAndStatus(@Param("ownerId") Long ownerId, @Param("status") FileStatus status);

    /** Ownership/status scoped lookup used before download and delete. */
    Optional<FileMeta> findByIdAndStatus(@Param("id") String id, @Param("status") FileStatus status);
}