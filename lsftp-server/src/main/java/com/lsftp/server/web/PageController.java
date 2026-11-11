package com.lsftp.server.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Web UI page shells (design doc §7.4). The pages themselves are public Thymeleaf skeletons;
 * every piece of data is fetched by native JS through the LSFTP frame endpoint (or the ADMIN
 * audit API) with the LSFTP-Token header, so one session system serves CLI and Web alike.
 */
@Controller
public class PageController {

    /** File management: catalog table, multi-file upload, per-row download/delete. */
    @GetMapping("/")
    public String files() {
        return "files";
    }

    /** Login + registration (tabbed, single card). */
    @GetMapping("/login")
    public String login() {
        return "login";
    }

    /** Transfer tasks of this browser session with live progress bars. */
    @GetMapping("/tasks")
    public String tasks() {
        return "tasks";
    }

    /** Audit view shell; the data requires ROLE_ADMIN via /admin/api/audit. */
    @GetMapping("/admin/audit")
    public String audit() {
        return "audit";
    }
}