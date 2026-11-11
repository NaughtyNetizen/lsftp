-- LSFTP schema (MySQL 8.4, utf8mb4). Matches com.lsftp.server.domain entities.
-- Applied by spring.sql.init (mode=always); idempotent so restarts are safe.

CREATE TABLE IF NOT EXISTS users (
    id              BIGINT       NOT NULL AUTO_INCREMENT,
    username        VARCHAR(32)  NOT NULL,
    password_hash   VARCHAR(100) NOT NULL,
    role            VARCHAR(16)  NOT NULL,
    failed_attempts INT          NOT NULL DEFAULT 0,
    locked_until    DATETIME(6)  NULL,
    created_at      DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    UNIQUE KEY uk_users_username (username)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS files (
    id          VARCHAR(36)  NOT NULL,
    owner_id    BIGINT       NOT NULL,
    filename    VARCHAR(255) NOT NULL,
    size        BIGINT       NOT NULL,
    sha256      CHAR(64)     NOT NULL,
    dek_wrapped TEXT         NOT NULL,
    status      VARCHAR(16)  NOT NULL,
    created_at  DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    KEY idx_files_owner_status (owner_id, status)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS transfer_tasks (
    id              VARCHAR(36)  NOT NULL,
    user_id         BIGINT       NOT NULL,
    filename        VARCHAR(255) NOT NULL,
    direction       VARCHAR(16)  NOT NULL,
    total_size      BIGINT       NOT NULL,
    received_offset BIGINT       NOT NULL DEFAULT 0,
    sha256          CHAR(64)     NOT NULL,
    status          VARCHAR(16)  NOT NULL,
    created_at      DATETIME(6)  NOT NULL,
    updated_at      DATETIME(6)  NOT NULL,
    PRIMARY KEY (id),
    KEY idx_tasks_resume (user_id, filename, total_size, sha256, status),
    KEY idx_tasks_user_status (user_id, status)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS sessions (
    token_hash CHAR(64)    NOT NULL,
    user_id    BIGINT      NOT NULL,
    last_seq   BIGINT      NOT NULL DEFAULT 0,
    expires_at DATETIME(6) NOT NULL,
    created_at DATETIME(6) NOT NULL,
    PRIMARY KEY (token_hash),
    KEY idx_sessions_user (user_id),
    KEY idx_sessions_expires (expires_at)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;

CREATE TABLE IF NOT EXISTS audit_log (
    id      BIGINT       NOT NULL AUTO_INCREMENT,
    ts      DATETIME(6)  NOT NULL,
    user_id BIGINT       NULL,
    ip      VARCHAR(64)  NULL,
    event   VARCHAR(32)  NOT NULL,
    detail  VARCHAR(512) NULL,
    success BOOLEAN      NOT NULL,
    PRIMARY KEY (id),
    KEY idx_audit_ts (ts),
    KEY idx_audit_user (user_id),
    KEY idx_audit_event (event)
) ENGINE = InnoDB DEFAULT CHARSET = utf8mb4 COLLATE = utf8mb4_0900_ai_ci;