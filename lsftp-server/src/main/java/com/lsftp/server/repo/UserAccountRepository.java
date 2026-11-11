package com.lsftp.server.repo;

import com.lsftp.server.domain.UserAccount;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

/** All lookups are derived/parameterized queries: no string concatenation, no SQL injection surface. */
public interface UserAccountRepository extends JpaRepository<UserAccount, Long> {

    Optional<UserAccount> findByUsername(@Param("username") String username);
}