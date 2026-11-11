package com.lsftp.server.repo;

import com.lsftp.server.domain.AuditEntry;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.query.Param;

import java.util.List;

public interface AuditEntryRepository extends JpaRepository<AuditEntry, Long> {

    List<AuditEntry> findByEvent(@Param("event") String event);

    List<AuditEntry> findByUserIdOrderByIdAsc(@Param("userId") Long userId);

    /** Newest first, paged: used by the ADMIN audit view. */
    Page<AuditEntry> findAllByOrderByIdDesc(Pageable pageable);

    /** Latest 200 records, newest first: backs GET /admin/api/audit. */
    List<AuditEntry> findTop200ByOrderByIdDesc();
}