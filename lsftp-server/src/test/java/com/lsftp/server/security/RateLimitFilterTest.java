package com.lsftp.server.security;

import com.lsftp.common.dto.LoginRequest;
import com.lsftp.common.dto.RegisterRequest;
import com.lsftp.common.protocol.MessageType;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.repo.AuditEntryRepository;
import com.lsftp.server.repo.SessionTokenRepository;
import com.lsftp.server.repo.UserAccountRepository;
import com.lsftp.server.service.AuditService;
import com.lsftp.server.service.AuthService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.context.ActiveProfiles;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Rate limiting filter (design doc §6.3): login/register frames use the 5/min LOGIN_IP bucket,
 * other frames the GENERAL_IP bucket, authenticated frames additionally the USER bucket.
 * Burst sizes are derived from ServerProperties so the assertions track configuration changes
 * (the general buckets were resized above the VIP frame rate; hard-coded 60/30 went stale).
 * Exceeding a limit yields HTTP 429 with ErrorFrame(4291) and a RATE_LIMITED audit entry.
 */
@SpringBootTest
@ActiveProfiles("test")
class RateLimitFilterTest {

    private static final String PASSWORD = "Passw0rd!23";

    @Autowired
    private ServerProperties properties;

    @Autowired
    private SessionTokenRepository sessionRepository;

    @Autowired
    private UserAccountRepository userRepository;

    @Autowired
    private AuditEntryRepository auditRepository;

    @Autowired
    private AuthService authService;

    @Autowired
    private AuditService auditService;

    private RateLimiter rateLimiter;
    private RateLimitFilter filter;
    /** Frozen nano clock: no refill happens while a test is sending its burst. */
    private final AtomicLong clock = new AtomicLong(0L);

    @BeforeEach
    void setUp() {
        sessionRepository.deleteAll();
        auditRepository.deleteAll();
        userRepository.deleteAll();
        // fresh limiter per test: no cross-test token leakage
        rateLimiter = new RateLimiter(properties, clock::get);
        filter = new RateLimitFilter(rateLimiter, sessionRepository, auditService);
    }

    private MockHttpServletRequest frameRequest(String typeCode, String ip) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", Protocol.FRAME_ENDPOINT);
        request.setRequestURI(Protocol.FRAME_ENDPOINT);
        request.setRemoteAddr(ip);
        if (typeCode != null) {
            request.addHeader(Protocol.H_TYPE, typeCode);
        }
        return request;
    }

    private int send(String typeCode, String ip, String token, int count) throws Exception {
        int passed = 0;
        for (int i = 0; i < count; i++) {
            MockHttpServletRequest request = frameRequest(typeCode, ip);
            if (token != null) {
                request.addHeader(Protocol.H_TOKEN, token);
            }
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request, response, chain);
            if (chain.getRequest() != null) {
                passed++;
            } else {
                assertThat(response.getStatus()).isEqualTo(429);
            }
        }
        return passed;
    }

    @Test
    void loginFramesAreLimitedToFivePerMinutePerIp() throws Exception {
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.1", null, 5)).isEqualTo(5);

        MockHttpServletRequest request = frameRequest(MessageType.LOGIN_REQUEST.code(), "10.1.0.1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(429);
        assertThat(response.getContentType()).contains("application/json");
        assertThat(response.getContentAsString()).contains("4291");
        assertThat(response.getHeader(Protocol.H_TYPE)).isEqualTo(MessageType.ERROR.code());
        assertThat(auditRepository.findByEvent(AuditService.RATE_LIMITED)).hasSize(1);
        assertThat(auditRepository.findByEvent(AuditService.RATE_LIMITED).get(0).getIp()).isEqualTo("10.1.0.1");
    }

    @Test
    void registerFramesShareTheLoginBucket() throws Exception {
        assertThat(send(MessageType.REGISTER_REQUEST.code(), "10.1.0.2", null, 3)).isEqualTo(3);
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.2", null, 2)).isEqualTo(2);
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.2", null, 3)).isZero();
    }

    @Test
    void otherFramesUseTheGeneralIpBucket() throws Exception {
        int ipCap = properties.getRate().getIpPerSecond();
        assertThat(send(MessageType.CATALOG_REQUEST.code(), "10.1.0.3", null, ipCap)).isEqualTo(ipCap);
        assertThat(send(MessageType.CATALOG_REQUEST.code(), "10.1.0.3", null, 5)).isZero();
        // the login bucket of the same IP is untouched
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.3", null, 5)).isEqualTo(5);
    }

    @Test
    void differentIpsHaveIndependentBuckets() throws Exception {
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.4", null, 5)).isEqualTo(5);
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.5", null, 5)).isEqualTo(5);
    }

    @Test
    void authenticatedFramesAlsoConsumeTheUserBucket() throws Exception {
        authService.register(new RegisterRequest("rate_user", PASSWORD), "10.1.0.6");
        String token = authService.login(new LoginRequest("rate_user", PASSWORD), "10.1.0.6").token();
        auditRepository.deleteAll();

        // USER bucket is stricter than GENERAL_IP
        int userCap = properties.getRate().getUserPerSecond();
        assertThat(send(MessageType.HEARTBEAT_REQUEST.code(), "10.1.0.6", token, userCap)).isEqualTo(userCap);
        assertThat(send(MessageType.HEARTBEAT_REQUEST.code(), "10.1.0.6", token, 5)).isZero();

        assertThat(auditRepository.findByEvent(AuditService.RATE_LIMITED)).isNotEmpty();
        assertThat(auditRepository.findByEvent(AuditService.RATE_LIMITED).get(0).getUserId()).isNotNull();
        // the same user from another IP is still limited (key is the user id, not the IP)
        assertThat(send(MessageType.HEARTBEAT_REQUEST.code(), "10.1.0.7", token, 3)).isZero();
    }

    @Test
    void expiredSessionsDoNotConsumeTheUserBucket() throws Exception {
        authService.register(new RegisterRequest("expired_rate", PASSWORD), "10.1.0.8");
        String token = authService.login(new LoginRequest("expired_rate", PASSWORD), "10.1.0.8").token();
        SessionToken session = sessionRepository.findAll().get(0);
        session.setExpiresAt(Instant.now().minus(1, ChronoUnit.MINUTES));
        sessionRepository.saveAndFlush(session);

        // only the GENERAL_IP bucket applies: a full IP-cap burst still passes even though
        // it exceeds the (untouched) USER bucket capacity
        int ipCap = properties.getRate().getIpPerSecond();
        assertThat(send(MessageType.HEARTBEAT_REQUEST.code(), "10.1.0.8", token, ipCap)).isEqualTo(ipCap);
    }

    @Test
    void clientIpIsTakenFromTheSocketNotFromForwardedHeaders() throws Exception {
        for (int i = 0; i < 5; i++) {
            MockHttpServletRequest request = frameRequest(MessageType.LOGIN_REQUEST.code(), "10.1.0.9");
            request.addHeader("X-Forwarded-For", "203.0.113." + i);
            request.addHeader("X-Real-IP", "203.0.113." + i);
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request, new MockHttpServletResponse(), chain);
            assertThat(chain.getRequest()).isNotNull();
        }

        MockHttpServletRequest spoofed = frameRequest(MessageType.LOGIN_REQUEST.code(), "10.1.0.9");
        spoofed.addHeader("X-Forwarded-For", "192.0.2.1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();
        filter.doFilter(spoofed, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(429);
        assertThat(auditRepository.findByEvent(AuditService.RATE_LIMITED).get(0).getIp()).isEqualTo("10.1.0.9");
    }

    @Test
    void requestsOutsideTheFrameEndpointAreNotLimited() throws Exception {
        for (int i = 0; i < 200; i++) {
            MockHttpServletRequest request = new MockHttpServletRequest("GET", "/login");
            request.setRequestURI("/login");
            request.setRemoteAddr("10.1.0.10");
            MockFilterChain chain = new MockFilterChain();
            filter.doFilter(request, new MockHttpServletResponse(), chain);
            assertThat(chain.getRequest()).isNotNull();
        }
        assertThat(filter.shouldNotFilter(new MockHttpServletRequest("GET", "/login"))).isTrue();
        assertThat(auditRepository.findAll()).isEmpty();
    }

    @Test
    void framesWithoutTypeHeaderStillUseTheGeneralBucket() throws Exception {
        int ipCap = properties.getRate().getIpPerSecond();
        assertThat(send(null, "10.1.0.11", null, ipCap)).isEqualTo(ipCap);
        assertThat(send(null, "10.1.0.11", null, 1)).isZero();
    }

    @Test
    void pathParametersAndEncodedUrisCannotBypassTheLoginLimit() throws Exception {
        assertThat(send(MessageType.LOGIN_REQUEST.code(), "10.1.0.12", null, 5)).isEqualTo(5);

        // ";jsessionid=..." path parameter: Spring MVC still routes this to the frame endpoint,
        // so the filter must recognise it and enforce the exhausted LOGIN_IP bucket.
        MockHttpServletRequest withParam = frameRequest(MessageType.LOGIN_REQUEST.code(), "10.1.0.12");
        withParam.setRequestURI(Protocol.FRAME_ENDPOINT + ";jsessionid=abc");
        MockHttpServletResponse paramResponse = new MockHttpServletResponse();
        MockFilterChain paramChain = new MockFilterChain();
        filter.doFilter(withParam, paramResponse, paramChain);
        assertThat(paramChain.getRequest()).isNull();
        assertThat(paramResponse.getStatus()).isEqualTo(429);

        // percent-encoded path: /lsftp/v1/%66rame decodes to /lsftp/v1/frame
        MockHttpServletRequest encoded = frameRequest(MessageType.LOGIN_REQUEST.code(), "10.1.0.12");
        encoded.setRequestURI("/lsftp/v1/%66rame");
        MockHttpServletResponse encodedResponse = new MockHttpServletResponse();
        MockFilterChain encodedChain = new MockFilterChain();
        filter.doFilter(encoded, encodedResponse, encodedChain);
        assertThat(encodedChain.getRequest()).isNull();
        assertThat(encodedResponse.getStatus()).isEqualTo(429);
    }
}