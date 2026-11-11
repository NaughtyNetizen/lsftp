package com.lsftp.server.service;

import com.lsftp.server.domain.AuditEntry;
import com.lsftp.server.repo.AuditEntryRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Audit trail must be durable, complete and independent of the caller's transaction outcome. */
@SpringBootTest
@ActiveProfiles("test")
class AuditServiceTest {

    @Autowired
    private AuditService auditService;

    @Autowired
    private AuditEntryRepository auditEntryRepository;

    @Autowired
    private TransactionTemplate transactionTemplate;

    @BeforeEach
    void clearAuditLog() {
        auditEntryRepository.deleteAll();
    }

    @Test
    void logPersistsEveryField() {
        auditService.log(7L, "203.0.113.9", AuditService.LOGIN_FAIL, "bad password", false);

        List<AuditEntry> entries = auditEntryRepository.findByEvent(AuditService.LOGIN_FAIL);
        assertThat(entries).hasSize(1);
        AuditEntry entry = entries.get(0);
        assertThat(entry.getId()).isNotNull();
        assertThat(entry.getTs()).isNotNull();
        assertThat(entry.getUserId()).isEqualTo(7L);
        assertThat(entry.getIp()).isEqualTo("203.0.113.9");
        assertThat(entry.getEvent()).isEqualTo("LOGIN_FAIL");
        assertThat(entry.getDetail()).isEqualTo("bad password");
        assertThat(entry.isSuccess()).isFalse();
    }

    @Test
    void userIdAndIpMayBeNullForAnonymousEvents() {
        auditService.log(null, null, AuditService.AUTH_FAIL, "missing token", false);

        List<AuditEntry> entries = auditEntryRepository.findByEvent(AuditService.AUTH_FAIL);
        assertThat(entries).hasSize(1);
        assertThat(entries.get(0).getUserId()).isNull();
        assertThat(entries.get(0).getIp()).isNull();
    }

    @Test
    void successFlagIsPersisted() {
        auditService.log(1L, "127.0.0.1", AuditService.LOGIN_SUCCESS, "ok", true);

        assertThat(auditEntryRepository.findByEvent(AuditService.LOGIN_SUCCESS).get(0).isSuccess()).isTrue();
    }

    @Test
    void overlongDetailIsTruncatedInsteadOfFailing() {
        String detail = "x".repeat(5000);

        auditService.log(1L, "127.0.0.1", AuditService.TRAVERSAL, detail, false);

        AuditEntry entry = auditEntryRepository.findByEvent(AuditService.TRAVERSAL).get(0);
        assertThat(entry.getDetail()).hasSizeLessThanOrEqualTo(512);
        assertThat(entry.getDetail()).startsWith("xxxx");
    }

    @Test
    void auditSurvivesRollbackOfTheCallingTransaction() {
        assertThatThrownBy(() -> transactionTemplate.execute(status -> {
            auditService.log(42L, "198.51.100.1", AuditService.FORBIDDEN, "rolled back caller", false);
            throw new IllegalStateException("business failure");
        })).isInstanceOf(IllegalStateException.class);

        List<AuditEntry> entries = auditEntryRepository.findByEvent(AuditService.FORBIDDEN);
        assertThat(entries).hasSize(1);
        assertThat(entries.get(0).getUserId()).isEqualTo(42L);
    }

    @Test
    void multipleEntriesAreOrderedAndQueryableByUser() {
        auditService.log(5L, "127.0.0.1", AuditService.UPLOAD_INIT, "a.txt", true);
        auditService.log(5L, "127.0.0.1", AuditService.UPLOAD_COMPLETE, "a.txt", true);
        auditService.log(6L, "127.0.0.1", AuditService.DELETE, "b.txt", true);

        assertThat(auditEntryRepository.findByUserIdOrderByIdAsc(5L)).hasSize(2);
        assertThat(auditEntryRepository.findByUserIdOrderByIdAsc(6L)).hasSize(1);
        assertThat(auditEntryRepository.findAll()).hasSize(3);
    }
}