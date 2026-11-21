package com.lsftp.server.service;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.RegisterResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.server.domain.AuditEntry;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.UserAccountRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.ActiveProfiles;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Authentication behaviour required by design doc §3.6: BCrypt(12) registration, login lockout
 * (5 failures / 15 minutes), 256 bit random tokens stored only as SHA-256, 30 minute sliding
 * sessions, revocation on logout, and an audit record for every outcome.
 */
@SpringBootTest
@ActiveProfiles("test")
class AuthServiceTest {

    private static final String IP = "203.0.113.5";
    private static final String PASSWORD = "Passw0rd!23";

    @Autowired
    private AuthService authService;

    @Autowired
    private UserAccountRepository userRepository;

    @Autowired
    private SessionTokenRepository sessionRepository;

    @Autowired
    private AuditEntryRepository auditRepository;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @BeforeEach
    void resetState() {
        sessionRepository.deleteAll();
        auditRepository.deleteAll();
        userRepository.deleteAll();
    }

    private void register(String username) {
        authService.register(new RegisterRequest(username, PASSWORD), IP);
    }

    private LoginResponse login(String username) {
        return authService.login(new LoginRequest(username, PASSWORD), IP);
    }

    private LsftpException catchLsftp(Runnable action) {
        try {
            action.run();
        } catch (LsftpException e) {
            return e;
        }
        throw new AssertionError("expected LsftpException but nothing was thrown");
    }

    @Test
    void registerStoresBcrypt12HashAndDefaultUserRole() {
        RegisterResponse response = authService.register(new RegisterRequest("alice", PASSWORD), IP);

        assertThat(response.username()).isEqualTo("alice");
        UserAccount user = userRepository.findByUsername("alice").orElseThrow();
        assertThat(user.getId()).isNotNull();
        assertThat(user.getRole()).isEqualTo(Role.USER);
        assertThat(user.getPasswordHash()).startsWith("$2a$12$");
        assertThat(user.getPasswordHash()).isNotEqualTo(PASSWORD);
        assertThat(passwordEncoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
        assertThat(user.getFailedAttempts()).isZero();
        assertThat(user.getLockedUntil()).isNull();
        assertThat(user.getCreatedAt()).isNotNull();

        List<AuditEntry> audits = auditRepository.findByEvent(AuditService.REGISTER);
        assertThat(audits).hasSize(1);
        assertThat(audits.get(0).isSuccess()).isTrue();
        assertThat(audits.get(0).getUserId()).isEqualTo(user.getId());
        assertThat(audits.get(0).getIp()).isEqualTo(IP);
    }

    @Test
    void registerRejectsDuplicateUsername() {
        register("bob");

        LsftpException error = catchLsftp(() -> register("bob"));

        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        assertThat(userRepository.findAll()).hasSize(1);
        assertThat(auditRepository.findByEvent(AuditService.REGISTER))
                .anySatisfy(entry -> assertThat(entry.isSuccess()).isFalse());
    }

    @Test
    void registerRejectsInvalidUsernames() {
        for (String bad : new String[]{null, "", "ab", "x".repeat(33), "has space", "dash-name",
                "user'--", "../etc", "ümlaut"}) {
            LsftpException error = catchLsftp(() ->
                    authService.register(new RegisterRequest(bad, PASSWORD), IP));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        }
        assertThat(userRepository.findAll()).isEmpty();
    }

    @Test
    void registerRejectsWeakPasswords() {
        for (String bad : new String[]{null, "", "Sh0rt", "abcdefgh", "12345678", "x".repeat(129)}) {
            LsftpException error = catchLsftp(() ->
                    authService.register(new RegisterRequest("carol", bad), IP));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.BAD_REQUEST);
        }
        assertThat(userRepository.findAll()).isEmpty();
    }

    @Test
    void loginReturnsRandom256BitTokenAndStoresOnlyItsHash() {
        register("dave");

        LoginResponse response = login("dave");

        assertThat(response.role()).isEqualTo("USER");
        assertThat(response.expiresInSeconds()).isEqualTo(Protocol.TOKEN_TTL_SECONDS);
        assertThat(response.token()).isNotBlank();
        // Base64URL without padding of 32 random bytes
        assertThat(response.token()).doesNotContain("=").doesNotContain("+").doesNotContain("/");
        assertThat(Base64.getUrlDecoder().decode(response.token())).hasSize(32);

        List<SessionToken> sessions = sessionRepository.findAll();
        assertThat(sessions).hasSize(1);
        SessionToken session = sessions.get(0);
        String expectedHash = Hashing.sha256Hex(response.token().getBytes(StandardCharsets.UTF_8));
        assertThat(session.getTokenHash()).isEqualTo(expectedHash);
        assertThat(session.getUserId()).isEqualTo(userRepository.findByUsername("dave").orElseThrow().getId());
        assertThat(session.getLastSeq()).isZero();
        assertThat(session.getExpiresAt()).isBetween(
                Instant.now().plus(29, ChronoUnit.MINUTES), Instant.now().plus(31, ChronoUnit.MINUTES));

        assertThat(auditRepository.findByEvent(AuditService.LOGIN_SUCCESS)).hasSize(1);
    }

    @Test
    void twoLoginsProduceTwoIndependentTokens() {
        register("erin");

        String first = login("erin").token();
        String second = login("erin").token();

        assertThat(first).isNotEqualTo(second);
        assertThat(sessionRepository.findAll()).hasSize(2);
        assertThat(authService.authenticate(first, IP).user().getUsername()).isEqualTo("erin");
        assertThat(authService.authenticate(second, IP).user().getUsername()).isEqualTo("erin");
    }

    @Test
    void loginWithUnknownUserIsUnauthorizedAndAudited() {
        LsftpException error = catchLsftp(() ->
                authService.login(new LoginRequest("ghost", PASSWORD), IP));

        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
        assertThat(auditRepository.findByEvent(AuditService.LOGIN_FAIL)).hasSize(1);
        assertThat(auditRepository.findByEvent(AuditService.LOGIN_FAIL).get(0).getIp()).isEqualTo(IP);
    }

    @Test
    void wrongPasswordIncrementsFailureCounter() {
        register("frank");

        LsftpException error = catchLsftp(() ->
                authService.login(new LoginRequest("frank", "WrongPass1"), IP));

        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
        UserAccount user = userRepository.findByUsername("frank").orElseThrow();
        assertThat(user.getFailedAttempts()).isEqualTo(1);
        assertThat(user.getLockedUntil()).isNull();
        assertThat(auditRepository.findByEvent(AuditService.LOGIN_FAIL)).hasSize(1);
        assertThat(sessionRepository.findAll()).isEmpty();
    }

    @Test
    void fiveWrongPasswordsLockTheAccountForFifteenMinutes() {
        register("grace");

        for (int i = 0; i < 5; i++) {
            LsftpException error = catchLsftp(() ->
                    authService.login(new LoginRequest("grace", "WrongPass1"), IP));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
        }

        UserAccount user = userRepository.findByUsername("grace").orElseThrow();
        assertThat(user.getFailedAttempts()).isEqualTo(5);
        assertThat(user.getLockedUntil()).isBetween(
                Instant.now().plus(14, ChronoUnit.MINUTES), Instant.now().plus(16, ChronoUnit.MINUTES));

        // even the CORRECT password is refused while locked -> 4231
        LsftpException locked = catchLsftp(() -> login("grace"));
        assertThat(locked.getErrorCode()).isEqualTo(ErrorCode.LOCKED);
        assertThat(locked.getHttpStatus()).isEqualTo(423);
        assertThat(sessionRepository.findAll()).isEmpty();
        assertThat(auditRepository.findByEvent(AuditService.LOGIN_FAIL)).hasSize(5);
        assertThat(auditRepository.findByEvent(AuditService.LOCKED)).isNotEmpty();
    }

    @Test
    void lockIsLiftedOnceLockedUntilHasPassed() {
        register("heidi");
        for (int i = 0; i < 5; i++) {
            catchLsftp(() -> authService.login(new LoginRequest("heidi", "WrongPass1"), IP));
        }
        UserAccount user = userRepository.findByUsername("heidi").orElseThrow();
        user.setLockedUntil(Instant.now().minus(1, ChronoUnit.SECONDS));
        userRepository.saveAndFlush(user);

        LoginResponse response = login("heidi");

        assertThat(response.token()).isNotBlank();
        UserAccount reloaded = userRepository.findByUsername("heidi").orElseThrow();
        assertThat(reloaded.getFailedAttempts()).isZero();
        assertThat(reloaded.getLockedUntil()).isNull();
    }

    @Test
    void successfulLoginResetsFailureCounter() {
        register("ivan");
        catchLsftp(() -> authService.login(new LoginRequest("ivan", "WrongPass1"), IP));
        catchLsftp(() -> authService.login(new LoginRequest("ivan", "WrongPass2"), IP));

        login("ivan");

        UserAccount user = userRepository.findByUsername("ivan").orElseThrow();
        assertThat(user.getFailedAttempts()).isZero();
        assertThat(user.getLockedUntil()).isNull();
    }

    @Test
    void authenticateReturnsUserAndSession() {
        register("judy");
        String token = login("judy").token();

        SessionContext context = authService.authenticate(token, IP);

        assertThat(context.user().getUsername()).isEqualTo("judy");
        assertThat(context.user().getRole()).isEqualTo(Role.USER);
        assertThat(context.session().getTokenHash())
                .isEqualTo(Hashing.sha256Hex(token.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    void authenticateRejectsUnknownBlankAndMalformedTokens() {
        register("kate");
        String token = login("kate").token();

        for (String bad : new String[]{null, "", "   ", "not-a-token", token + "x"}) {
            LsftpException error = catchLsftp(() -> authService.authenticate(bad, IP));
            assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
            assertThat(error.getHttpStatus()).isEqualTo(401);
        }
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).hasSize(5);
    }

    @Test
    void authenticateRejectsExpiredSession() {
        register("leo");
        String token = login("leo").token();
        SessionToken session = sessionRepository.findAll().get(0);
        session.setExpiresAt(Instant.now().minus(1, ChronoUnit.SECONDS));
        sessionRepository.saveAndFlush(session);

        LsftpException error = catchLsftp(() -> authService.authenticate(token, IP));

        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
        assertThat(auditRepository.findByEvent(AuditService.AUTH_FAIL)).isNotEmpty();
    }

    @Test
    void authenticateSlidesTheExpiryWindow() {
        register("mia");
        String token = login("mia").token();
        SessionToken session = sessionRepository.findAll().get(0);
        Instant shortened = Instant.now().plus(1, ChronoUnit.MINUTES);
        session.setExpiresAt(shortened);
        sessionRepository.saveAndFlush(session);

        SessionContext context = authService.authenticate(token, IP);

        assertThat(context.session().getExpiresAt()).isAfter(shortened);
        assertThat(sessionRepository.findById(session.getTokenHash()).orElseThrow().getExpiresAt())
                .isBetween(Instant.now().plus(29, ChronoUnit.MINUTES), Instant.now().plus(31, ChronoUnit.MINUTES));
    }

    @Test
    void logoutRevokesTheSession() {
        register("nick");
        String token = login("nick").token();

        authService.logout(token, IP);

        assertThat(sessionRepository.findAll()).isEmpty();
        LsftpException error = catchLsftp(() -> authService.authenticate(token, IP));
        assertThat(error.getErrorCode()).isEqualTo(ErrorCode.UNAUTHORIZED);
        assertThat(auditRepository.findByEvent(AuditService.LOGOUT)).hasSize(1);
        assertThat(auditRepository.findByEvent(AuditService.LOGOUT).get(0).isSuccess()).isTrue();
    }

    @Test
    void logoutOfUnknownTokenIsAuditedAsFailure() {
        authService.logout("unknown-token", IP);

        List<AuditEntry> entries = auditRepository.findByEvent(AuditService.LOGOUT);
        assertThat(entries).hasSize(1);
        assertThat(entries.get(0).isSuccess()).isFalse();
    }

    @Test
    void concurrentWrongPasswordsStillLockAfterExactlyFiveFailures() throws Exception {
        register("concurrent");

        int threads = 8;
        CyclicBarrier barrier = new CyclicBarrier(threads);
        List<Future<ErrorCode>> futures = new ArrayList<>();
        try (ExecutorService pool = Executors.newFixedThreadPool(threads)) {
            for (int i = 0; i < threads; i++) {
                futures.add(pool.submit(() -> {
                    barrier.await(10, TimeUnit.SECONDS);
                    try {
                        authService.login(new LoginRequest("concurrent", "WrongPass1"), IP);
                        return null; // a wrong password must never succeed
                    } catch (LsftpException e) {
                        return e.getErrorCode();
                    }
                }));
            }
            List<ErrorCode> codes = new ArrayList<>();
            for (Future<ErrorCode> f : futures) {
                codes.add(f.get(60, TimeUnit.SECONDS));
            }

            UserAccount user = userRepository.findByUsername("concurrent").orElseThrow();
            assertThat(user.getFailedAttempts()).isEqualTo(AuthService.MAX_FAILED_ATTEMPTS);
            assertThat(user.getLockedUntil()).isNotNull();
            assertThat(codes).doesNotContainNull();
            assertThat(codes).contains(ErrorCode.LOCKED);
        }
    }

    @Test
    void lockingTheAccountRevokesAllExistingSessions() {
        register("revoked");
        String first = login("revoked").token();
        String second = login("revoked").token();
        assertThat(sessionRepository.findAll()).hasSize(2);

        for (int i = 0; i < 5; i++) {
            catchLsftp(() -> authService.login(new LoginRequest("revoked", "WrongPass1"), IP));
        }

        assertThat(sessionRepository.findAll()).isEmpty();
        assertThat(catchLsftp(() -> authService.authenticate(first, IP)).getErrorCode())
                .isEqualTo(ErrorCode.UNAUTHORIZED);
        assertThat(catchLsftp(() -> authService.authenticate(second, IP)).getErrorCode())
                .isEqualTo(ErrorCode.UNAUTHORIZED);
    }

    @Test
    void vipAndAdminRolesAreReturnedOnLogin() {
        register("olivia");
        UserAccount user = userRepository.findByUsername("olivia").orElseThrow();
        user.setRole(Role.VIP);
        userRepository.saveAndFlush(user);

        assertThat(login("olivia").role()).isEqualTo("VIP");

        user.setRole(Role.ADMIN);
        userRepository.saveAndFlush(user);

        assertThat(login("olivia").role()).isEqualTo("ADMIN");
    }
}