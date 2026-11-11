package com.lsftp.server.web;

import org.junit.jupiter.api.Test;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * Web UI shells (design doc §7.4): pages are public Thymeleaf shells, all data flows through
 * the frame endpoint / admin API with the LSFTP-Token header. Chinese interface.
 */
class WebUiIntegrationTest extends AbstractFrameIntegrationTest {

    @Test
    void loginPageHasLoginAndRegisterForms() throws Exception {
        mockMvc.perform(get("/login"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"login-form\"")))
                .andExpect(content().string(containsString("id=\"register-form\"")))
                .andExpect(content().string(containsString("登录")))
                .andExpect(content().string(containsString("注册")));
    }

    @Test
    void filesPageHasCatalogTableAndUploadControl() throws Exception {
        mockMvc.perform(get("/"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"file-table\"")))
                .andExpect(content().string(containsString("id=\"upload-input\"")))
                .andExpect(content().string(containsString("文件名")))
                .andExpect(content().string(containsString("SHA-256")));
    }

    @Test
    void tasksPageHasProgressTable() throws Exception {
        mockMvc.perform(get("/tasks"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"task-table\"")))
                .andExpect(content().string(containsString("进度")));
    }

    @Test
    void auditPageHasAuditTable() throws Exception {
        mockMvc.perform(get("/admin/audit"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("id=\"audit-table\"")))
                .andExpect(content().string(containsString("审计")));
    }

    @Test
    void staticAssetsAreServed() throws Exception {
        mockMvc.perform(get("/js/lsftp.js"))
                .andExpect(status().isOk())
                .andExpect(content().string(containsString("sendFrame")));
        mockMvc.perform(get("/css/app.css"))
                .andExpect(status().isOk());
    }
}