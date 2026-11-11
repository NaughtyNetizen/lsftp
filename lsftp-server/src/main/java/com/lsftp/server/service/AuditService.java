package com.lsftp.server.service;

import com.lsftp.server.domain.AuditEntry;
import com.lsftp.server.repo.AuditEntryRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

/**
 * Append-only security audit trail (design doc §5 {@code audit_log}, §4 threat mapping).
 *
 * <p>Every security relevant decision is recorded: registration, login success/failure, lockout,
 * logout, authentication failure, replay, rate limiting, authorization denial, transfers,
 * deletion and path traversal attempts.</p>
 *
 * <p>{@link Propagation#REQUIRES_NEW} makes the audit record commit even when the calling
 * business transaction rolls back, so failed/denied operations are never lost.</p>
 */
@Service
public class AuditService {

    public static final String REGISTER = "REGISTER";
    public static final String LOGIN_SUCCESS = "LOGIN_SUCCESS";
    public static final String LOGIN_FAIL = "LOGIN_FAIL";
    public static final String LOCKED = "LOCKED";
    public static final String LOGOUT = "LOGOUT";
    public static final String AUTH_FAIL = "AUTH_FAIL";
    public static final String REPLAY = "REPLAY";
    public static final String RATE_LIMITED = "RATE_LIMITED";
    public static final String FORBIDDEN = "FORBIDDEN";
    public static final String UPLOAD_INIT = "UPLOAD_INIT";
    public static final String UPLOAD_CHUNK = "UPLOAD_CHUNK";
    public static final String UPLOAD_COMPLETE = "UPLOAD_COMPLETE";
    public static final String RESUME_QUERY = "RESUME_QUERY";
    public static final String DOWNLOAD = "DOWNLOAD";
    public static final String DELETE = "DELETE";
    public static final String TRAVERSAL = "TRAVERSAL";
    public static final String INTEGRITY_FAIL = "INTEGRITY_FAIL";
    public static final String QUOTA_EXCEEDED = "QUOTA_EXCEEDED";
    public static final String INTERNAL_ERROR = "INTERNAL_ERROR";

    /** Matches the {@code audit_log.detail} column width. */
    private static final int MAX_DETAIL_LENGTH = 512;

    private final AuditEntryRepository auditEntryRepository;

    public AuditService(AuditEntryRepository auditEntryRepository) {
        this.auditEntryRepository = auditEntryRepository;
    }

    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void log(Long userId, String ip, String event, String detail, boolean success) {
        auditEntryRepository.save(new AuditEntry(
                Instant.now(), userId, ip, event, truncate(detail), success));
    }

    private static String truncate(String detail) {
        if (detail == null) {
            return null;
        }
        return detail.length() <= MAX_DETAIL_LENGTH ? detail : detail.substring(0, MAX_DETAIL_LENGTH);
    }
}