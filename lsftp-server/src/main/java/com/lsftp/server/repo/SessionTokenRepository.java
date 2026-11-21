package com.lsftp.server.repo;

import com.lsftp.server.domain.SessionToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.query.Param;

import java.util.List;

/** Sessions are keyed by the SHA-256 hex digest of the token, never by the token itself. */
public interface SessionTokenRepository extends JpaRepository<SessionToken, String> {

    List<SessionToken> findByUserId(@Param("userId") Long userId);

    /** Revokes every session of an account (used when lockout triggers). */
    void deleteByUserId(@Param("userId") Long userId);
}