package com.lsftp.server.domain;

/** Logical file state; deletion is soft so the audit trail and quota stay consistent. */
public enum FileStatus {
    ACTIVE,
    DELETED
}