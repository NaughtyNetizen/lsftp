package com.lsftp.server.web;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.server.domain.Role;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * ADMIN audit API: GET /admin/api/audit is authenticated by the same LSFTP-Token header
 * (TokenAuthFilter extended to /admin/api/**) and restricted to ROLE_ADMIN.
 */
class AuditApiIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void auditApiWithoutTokenIsUnauthorized() throws Exception {
        mockMvc.perform(get("/admin/api/audit").with(request -> {
                    request.setRemoteAddr(uniqueIp());
                    return request;
                }))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(ErrorCode.UNAUTHORIZED.code()));
    }

    @Test
    void auditApiWithUserTokenIsForbidden() throws Exception {
        TestSession user = newSession("plain_user");
        mockMvc.perform(get("/admin/api/audit")
                        .with(request -> {
                            request.setRemoteAddr(user.ip);
                            return request;
                        })
                        .header(Protocol.H_TOKEN, user.token))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value(ErrorCode.FORBIDDEN.code()));
    }

    @Test
    void auditApiWithAdminTokenReturnsLatest200NewestFirst() throws Exception {
        TestSession admin = newSession("audit_admin", Role.ADMIN);
        for (int i = 0; i < 250; i++) {
            auditService.log(null, "10.99.0.1", "TEST_EVENT", "entry-" + i, true);
        }

        String body = mockMvc.perform(get("/admin/api/audit")
                        .with(request -> {
                            request.setRemoteAddr(admin.ip);
                            return request;
                        })
                        .header(Protocol.H_TOKEN, admin.token))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.length()").value(200))
                .andExpect(jsonPath("$[0].event").value("TEST_EVENT"))
                .andExpect(jsonPath("$[0].detail").value("entry-249"))
                .andReturn().getResponse().getContentAsString();
        assertThat(body).contains("\"success\":true");

        // a second call with the same token still works: the API does not consume Seq
        mockMvc.perform(get("/admin/api/audit")
                        .with(request -> {
                            request.setRemoteAddr(admin.ip);
                            return request;
                        })
                        .header(Protocol.H_TOKEN, admin.token))
                .andExpect(status().isOk());
    }

    @Test
    void forgedTokenOnAuditApiIsUnauthorized() throws Exception {
        mockMvc.perform(get("/admin/api/audit")
                        .with(request -> {
                            request.setRemoteAddr(uniqueIp());
                            return request;
                        })
                        .header(Protocol.H_TOKEN, "forged-token"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value(ErrorCode.UNAUTHORIZED.code()));
    }
}