package com.lsftp.server.repo;

import com.lsftp.server.domain.UserAccount;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.util.Optional;

/** All lookups are derived/parameterized queries: no string concatenation, no SQL injection surface. */
public interface UserAccountRepository extends JpaRepository<UserAccount, Long> {

    Optional<UserAccount> findByUsername(@Param("username") String username);

    /**
     * Row-locked lookup for login: holds the account row until the transaction commits, so the
     * failure-counter read-modify-write (and the lockout decision) is serialized per account.
     */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select u from UserAccount u where u.username = :username")
    Optional<UserAccount> findForUpdateByUsername(@Param("username") String username);
}