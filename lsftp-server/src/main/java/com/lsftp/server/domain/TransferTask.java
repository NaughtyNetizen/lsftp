package com.lsftp.server.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * Upload/download task (design doc §5, table {@code transfer_tasks}).
 * An ACTIVE upload task is the resume anchor: matching (userId, filename, totalSize, sha256)
 * lets a client continue an interrupted transfer at {@code receivedOffset}.
 */
@Entity
@Table(name = "transfer_tasks")
public class TransferTask {

    @Id
    @Column(name = "id", length = 36)
    private String id;

    @Column(name = "user_id", nullable = false)
    private Long userId;

    @Column(name = "filename", nullable = false, length = 255)
    private String filename;

    @Enumerated(EnumType.STRING)
    @Column(name = "direction", nullable = false, length = 16)
    private TransferDirection direction;

    @Column(name = "total_size", nullable = false)
    private long totalSize;

    @Column(name = "received_offset", nullable = false)
    private long receivedOffset;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private TransferStatus status = TransferStatus.ACTIVE;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    protected TransferTask() {
        // JPA
    }

    public TransferTask(String id, Long userId, String filename, TransferDirection direction,
                        long totalSize, String sha256) {
        this.id = id;
        this.userId = userId;
        this.filename = filename;
        this.direction = direction;
        this.totalSize = totalSize;
        this.sha256 = sha256;
        this.receivedOffset = 0L;
        this.status = TransferStatus.ACTIVE;
        Instant now = Instant.now();
        this.createdAt = now;
        this.updatedAt = now;
    }

    public String getId() {
        return id;
    }

    public Long getUserId() {
        return userId;
    }

    public String getFilename() {
        return filename;
    }

    public TransferDirection getDirection() {
        return direction;
    }

    public long getTotalSize() {
        return totalSize;
    }

    public long getReceivedOffset() {
        return receivedOffset;
    }

    public void setReceivedOffset(long receivedOffset) {
        this.receivedOffset = receivedOffset;
        this.updatedAt = Instant.now();
    }

    public String getSha256() {
        return sha256;
    }

    public TransferStatus getStatus() {
        return status;
    }

    public void setStatus(TransferStatus status) {
        this.status = status;
        this.updatedAt = Instant.now();
    }

    public Instant getCreatedAt() {
        return createdAt;
    }

    public Instant getUpdatedAt() {
        return updatedAt;
    }

    public void setUpdatedAt(Instant updatedAt) {
        this.updatedAt = updatedAt;
    }
}