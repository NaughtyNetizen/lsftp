package com.lsftp.server.web;

import com.lsftp.server.domain.AuditEntry;
import com.lsftp.server.repo.AuditEntryRepository;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;

/**
 * ADMIN audit API (design doc §7.4): the audit page shell is public, the data is not.
 * Authentication uses the same {@code LSFTP-Token} header via the extended TokenAuthFilter;
 * authorization requires ROLE_ADMIN (SecurityConfig {@code /admin/api/**}).
 */
@RestController
@RequestMapping("/admin/api")
public class AuditApiController {

    /** Wire shape of one audit record (immutable projection, no entity exposure). */
    public record AuditRow(long id, String ts, Long userId, String ip,
                           String event, String detail, boolean success) {
    }

    private final AuditEntryRepository auditEntryRepository;

    public AuditApiController(AuditEntryRepository auditEntryRepository) {
        this.auditEntryRepository = auditEntryRepository;
    }

    /** Latest 200 audit records, newest first. */
    @GetMapping("/audit")
    public List<AuditRow> latest() {
        return auditEntryRepository.findTop200ByOrderByIdDesc().stream()
                .map(AuditApiController::toRow)
                .toList();
    }

    private static AuditRow toRow(AuditEntry entry) {
        return new AuditRow(entry.getId(), entry.getTs().toString(), entry.getUserId(),
                entry.getIp(), entry.getEvent(), entry.getDetail(), entry.isSuccess());
    }
}