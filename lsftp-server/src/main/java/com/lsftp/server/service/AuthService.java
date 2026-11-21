package com.lsftp.server.service;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.LoginResponse;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.dto.RegisterResponse;
import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.Hashing;
import com.lsftp.common.util.Validators;
import com.lsftp.server.domain.Role;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.domain.UserAccount;
import com.lsftp.server.exception.LsftpException;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.UserAccountRepository;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;

/**
 * Registration, login, session authentication and logout (design doc §3.6).
 *
 * <ul>
 *   <li>usernames/passwords validated with the shared whitelist {@link Validators};</li>
 *   <li>passwords stored as BCrypt hashes (strength 12, see SecurityConfig);</li>
 *   <li>5 consecutive failures lock the account for 15 minutes (error 4231) and revoke all its
 *       sessions; the failure counter is updated under a pessimistic row lock so concurrent
 *       logins cannot race past the limit;</li>
 *   <li>login issues a 256 bit {@link SecureRandom} token (Base64URL, no padding); only its
 *       SHA-256 hex digest is persisted, so a database leak yields no usable tokens;</li>
 *   <li>sessions expire after 30 minutes and slide on every authenticated frame;</li>
 *   <li>every outcome (success or failure) is written to the audit log.</li>
 * </ul>
 *
 * <p>{@code noRollbackFor = LsftpException.class} keeps deliberate state changes (failure counters,
 * lockout, audit) while still returning a protocol error to the caller.</p>
 */
@Service
public class AuthService {

    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final Duration LOCK_DURATION = Duration.ofMinutes(15);
    private static final int TOKEN_BYTES = 32;

    private final UserAccountRepository userRepository;
    private final SessionTokenRepository sessionRepository;
    private final PasswordEncoder passwordEncoder;
    private final AuditService auditService;
    private final SecureRandom random = new SecureRandom();

    public AuthService(UserAccountRepository userRepository,
                       SessionTokenRepository sessionRepository,
                       PasswordEncoder passwordEncoder,
                       AuditService auditService) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.passwordEncoder = passwordEncoder;
        this.auditService = auditService;
    }

    @Transactional(noRollbackFor = LsftpException.class)
    public RegisterResponse register(RegisterRequest request, String ip) {
        String username = request == null ? null : request.username();
        String password = request == null ? null : request.password();

        if (!Validators.isValidUsername(username)) {
            auditService.log(null, ip, AuditService.REGISTER, "invalid username", false);
            throw new LsftpException(ErrorCode.BAD_REQUEST,
                    "username must be 3-32 characters of [a-zA-Z0-9_]");
        }
        if (!Validators.isValidPassword(password)) {
            auditService.log(null, ip, AuditService.REGISTER, "weak password", false);
            throw new LsftpException(ErrorCode.BAD_REQUEST,
                    "password must be 8-128 characters and contain letters and digits");
        }
        if (userRepository.findByUsername(username).isPresent()) {
            auditService.log(null, ip, AuditService.REGISTER, "duplicate username", false);
            throw new LsftpException(ErrorCode.BAD_REQUEST, "username already exists");
        }

        UserAccount user = userRepository.save(
                new UserAccount(username, passwordEncoder.encode(password), Role.USER));
        auditService.log(user.getId(), ip, AuditService.REGISTER, "account created", true);
        return new RegisterResponse(user.getUsername());
    }

    @Transactional(noRollbackFor = LsftpException.class)
    public LoginResponse login(LoginRequest request, String ip) {
        String username = request == null ? null : request.username();
        String password = request == null ? null : request.password();

        Optional<UserAccount> found = username == null
                ? Optional.empty() : userRepository.findForUpdateByUsername(username);
        if (found.isEmpty()) {
            // identical error for unknown user and wrong password: no account enumeration
            auditService.log(null, ip, AuditService.LOGIN_FAIL, "unknown username", false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "invalid username or password");
        }
        UserAccount user = found.get();
        Instant now = Instant.now();

        if (user.getFailedAttempts() >= MAX_FAILED_ATTEMPTS
                && user.getLockedUntil() != null && user.getLockedUntil().isAfter(now)) {
            auditService.log(user.getId(), ip, AuditService.LOCKED,
                    "locked until " + user.getLockedUntil(), false);
            throw new LsftpException(ErrorCode.LOCKED,
                    "account locked after repeated failures, try again later");
        }

        if (password == null || !passwordEncoder.matches(password, user.getPasswordHash())) {
            int failures = user.getFailedAttempts() + 1;
            user.setFailedAttempts(failures);
            if (failures >= MAX_FAILED_ATTEMPTS) {
                user.setLockedUntil(now.plus(LOCK_DURATION));
                // a locked account must not keep usable sessions obtained before the lockout
                sessionRepository.deleteByUserId(user.getId());
                auditService.log(user.getId(), ip, AuditService.LOCKED,
                        "locked after " + failures + " failures, sessions revoked", false);
            }
            userRepository.save(user);
            auditService.log(user.getId(), ip, AuditService.LOGIN_FAIL,
                    "bad password, attempt " + failures, false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "invalid username or password");
        }

        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        userRepository.save(user);

        byte[] tokenBytes = new byte[TOKEN_BYTES];
        random.nextBytes(tokenBytes);
        String token = Base64.getUrlEncoder().withoutPadding().encodeToString(tokenBytes);
        SessionToken session = new SessionToken(hashOf(token), user.getId(),
                now.plusSeconds(Protocol.TOKEN_TTL_SECONDS));
        sessionRepository.save(session);

        auditService.log(user.getId(), ip, AuditService.LOGIN_SUCCESS, "session created", true);
        return new LoginResponse(token, user.getRole().name(), Protocol.TOKEN_TTL_SECONDS);
    }

    /**
     * Resolves a bearer token to its account and session, rejecting unknown/expired tokens and
     * sliding the 30 minute expiry window on success.
     */
    @Transactional(noRollbackFor = LsftpException.class)
    public SessionContext authenticate(String token, String ip) {
        if (token == null || token.isBlank()) {
            auditService.log(null, ip, AuditService.AUTH_FAIL, "missing token", false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "missing LSFTP-Token");
        }
        SessionToken session = sessionRepository.findById(hashOf(token)).orElse(null);
        if (session == null) {
            auditService.log(null, ip, AuditService.AUTH_FAIL, "unknown token", false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "invalid or revoked token");
        }
        Instant now = Instant.now();
        if (!session.getExpiresAt().isAfter(now)) {
            auditService.log(session.getUserId(), ip, AuditService.AUTH_FAIL, "expired token", false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "token expired");
        }
        UserAccount user = userRepository.findById(session.getUserId()).orElse(null);
        if (user == null) {
            auditService.log(session.getUserId(), ip, AuditService.AUTH_FAIL, "account removed", false);
            throw new LsftpException(ErrorCode.UNAUTHORIZED, "invalid or revoked token");
        }

        session.setExpiresAt(now.plusSeconds(Protocol.TOKEN_TTL_SECONDS));
        sessionRepository.save(session);
        return new SessionContext(user, session);
    }

    /** Revokes a session; unknown tokens are audited but do not raise an error (idempotent). */
    @Transactional(noRollbackFor = LsftpException.class)
    public void logout(String token, String ip) {
        if (token == null || token.isBlank()) {
            auditService.log(null, ip, AuditService.LOGOUT, "missing token", false);
            return;
        }
        SessionToken session = sessionRepository.findById(hashOf(token)).orElse(null);
        if (session == null) {
            auditService.log(null, ip, AuditService.LOGOUT, "unknown token", false);
            return;
        }
        sessionRepository.delete(session);
        auditService.log(session.getUserId(), ip, AuditService.LOGOUT, "session revoked", true);
    }

    /** SHA-256 hex digest of the raw token: the only form ever written to the database. */
    public static String hashOf(String token) {
        return Hashing.sha256Hex(token.getBytes(StandardCharsets.UTF_8));
    }
}