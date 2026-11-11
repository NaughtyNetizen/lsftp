package com.lsftp.server.domain;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.EnumType;
import jakarta.persistence.Enumerated;
import jakarta.persistence.Id;
import jakarta.persistence.Lob;
import jakarta.persistence.Table;

import java.time.Instant;

/**
 * Stored file metadata (design doc §5, table {@code files}).
 * The id is a random UUID used as the on-disk name; the user supplied filename never touches
 * the filesystem. {@code dekWrapped} holds the Base64 AES-GCM wrapped per-file key.
 */
@Entity
@Table(name = "files")
public class FileMeta {

    @Id
    @Column(name = "id", length = 36)
    private String id;

    @Column(name = "owner_id", nullable = false)
    private Long ownerId;

    @Column(name = "filename", nullable = false, length = 255)
    private String filename;

    @Column(name = "size", nullable = false)
    private long size;

    @Column(name = "sha256", nullable = false, length = 64)
    private String sha256;

    @Lob
    @Column(name = "dek_wrapped", nullable = false)
    private String dekWrapped;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 16)
    private FileStatus status = FileStatus.ACTIVE;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    protected FileMeta() {
        // JPA
    }

    public FileMeta(String id, Long ownerId, String filename, long size, String sha256, String dekWrapped) {
        this.id = id;
        this.ownerId = ownerId;
        this.filename = filename;
        this.size = size;
        this.sha256 = sha256;
        this.dekWrapped = dekWrapped;
        this.status = FileStatus.ACTIVE;
        this.createdAt = Instant.now();
    }

    public String getId() {
        return id;
    }

    public Long getOwnerId() {
        return ownerId;
    }

    public String getFilename() {
        return filename;
    }

    public void setFilename(String filename) {
        this.filename = filename;
    }

    public long getSize() {
        return size;
    }

    public void setSize(long size) {
        this.size = size;
    }

    public String getSha256() {
        return sha256;
    }

    public void setSha256(String sha256) {
        this.sha256 = sha256;
    }

    public String getDekWrapped() {
        return dekWrapped;
    }

    public void setDekWrapped(String dekWrapped) {
        this.dekWrapped = dekWrapped;
    }

    public FileStatus getStatus() {
        return status;
    }

    public void setStatus(FileStatus status) {
        this.status = status;
    }

    public Instant getCreatedAt() {
        return createdAt;
    }
}