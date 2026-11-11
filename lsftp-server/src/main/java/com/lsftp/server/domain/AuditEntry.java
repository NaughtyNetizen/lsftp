package com.lsftp.server.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/** Append-only security audit record (design doc §5, table {@code audit_log}). */
@Entity
@Table(name = "audit_log")
public class AuditEntry {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "ts", nullable = false)
    private Instant ts;

    @Column(name = "user_id")
    private Long userId;

    @Column(name = "ip", length = 64)
    private String ip;

    @Column(name = "event", nullable = false, length = 32)
    private String event;

    @Column(name = "detail", length = 512)
    private String detail;

    @Column(name = "success", nullable = false)
    private boolean success;

    protected AuditEntry() {
        // JPA
    }

    public AuditEntry(Instant ts, Long userId, String ip, String event, String detail, boolean success) {
        this.ts = ts;
        this.userId = userId;
        this.ip = ip;
        this.event = event;
        this.detail = detail;
        this.success = success;
    }

    public Long getId() {
        return id;
    }

    public Instant getTs() {
        return ts;
    }

    public Long getUserId() {
        return userId;
    }

    public String getIp() {
        return ip;
    }

    public String getEvent() {
        return event;
    }

    public String getDetail() {
        return detail;
    }

    public boolean isSuccess() {
        return success;
    }
}