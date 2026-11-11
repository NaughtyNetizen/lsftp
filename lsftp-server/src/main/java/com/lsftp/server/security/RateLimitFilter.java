package com.lsftp.server.security;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;

/**
 * Application layer DoS protection (design doc §4 / §6.3), first filter of the frame endpoint.
 *
 * <ul>
 *   <li>LOGIN_REQUEST / REGISTER_REQUEST: LOGIN_IP bucket (5 per minute per source IP);</li>
 *   <li>any other frame: GENERAL_IP bucket (60 per second per source IP);</li>
 *   <li>requests carrying a live session token additionally consume the USER bucket
 *       (30 per second per user id), so one account cannot exhaust the server from many IPs.</li>
 * </ul>
 *
 * <p>The client IP is {@code request.getRemoteAddr()} only: X-Forwarded-For / X-Real-IP are
 * attacker controlled and therefore never trusted. Exceeding a limit answers 429 +
 * ErrorFrame(4291) and is audited as RATE_LIMITED.</p>
 */
public class RateLimitFilter extends OncePerRequestFilter {

    private final RateLimiter rateLimiter;
    private final SessionTokenRepository sessionRepository;
    private final AuditService auditService;

    public RateLimitFilter(RateLimiter rateLimiter,
                           SessionTokenRepository sessionRepository,
                           AuditService auditService) {
        this.rateLimiter = rateLimiter;
        this.sessionRepository = sessionRepository;
        this.auditService = auditService;
    }

    @Override
    protected boolean shouldNotFilter(HttpServletRequest request) {
        return !FrameRequests.isFrameEndpoint(request);
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String ip = request.getRemoteAddr();
        String type = request.getHeader(Protocol.H_TYPE);

        RateLimiter.Bucket ipBucket = FrameRequests.isAnonymousFrame(type)
                ? RateLimiter.Bucket.LOGIN_IP : RateLimiter.Bucket.GENERAL_IP;
        if (!rateLimiter.tryAcquire(ip, ipBucket)) {
            reject(response, null, ip, ipBucket);
            return;
        }

        Long userId = resolveUserId(request.getHeader(Protocol.H_TOKEN));
        if (userId != null && !rateLimiter.tryAcquire(Long.toString(userId), RateLimiter.Bucket.USER)) {
            reject(response, userId, ip, RateLimiter.Bucket.USER);
            return;
        }

        chain.doFilter(request, response);
    }

    /**
     * Resolves the owner of a live session without authenticating it (authentication happens in
     * {@link TokenAuthFilter}). Unknown or expired tokens simply do not consume a USER bucket.
     */
    private Long resolveUserId(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        SessionToken session = sessionRepository.findById(AuthService.hashOf(token)).orElse(null);
        if (session == null || !session.getExpiresAt().isAfter(Instant.now())) {
            return null;
        }
        return session.getUserId();
    }

    private void reject(HttpServletResponse response, Long userId, String ip, RateLimiter.Bucket bucket)
            throws IOException {
        auditService.log(userId, ip, AuditService.RATE_LIMITED, "bucket exhausted: " + bucket, false);
        FrameErrorWriter.write(response, ErrorCode.RATE_LIMITED, "rate limit exceeded, slow down");
    }
}