package com.lsftp.server.domain;

/** RBAC roles (design doc §4: ADMIN / USER / VIP). Persisted as a string column. */
public enum Role {
    USER,
    VIP,
    ADMIN
}