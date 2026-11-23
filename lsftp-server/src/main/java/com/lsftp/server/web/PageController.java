package com.lsftp.server.web;

import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.GetMapping;

/**
 * Web UI page shells (design doc §7.4). The pages themselves are public Thymeleaf skeletons;
 * every piece of data is fetched by native JS through the LSFTP frame endpoint (or the ADMIN
 * audit API) with the LSFTP-Token header, so one session system serves CLI and Web alike.
 *
 * <p>The whole authenticated UI is a single shell ({@code app.html}) hosting three views
 * (transfer / files / audit). Views are switched client-side with the History API, so the
 * document is never unloaded while a transfer runs and the upload/download pipelines keep
 * their in-memory state. Every route therefore renders the same template; the initial view
 * is derived from the path (and the {@code view} query parameter) by {@code LSFTP.initApp()}.
 */
@Controller
public class PageController {

    /** Default entry after login: the transfer view (start a transfer first, then manage files). */
    @GetMapping("/")
    public String transfer() {
        return "app";
    }

    /** Login + registration (tabbed, single card). */
    @GetMapping("/login")
    public String login() {
        return "login";
    }

    /** Legacy link for the transfer view, kept for bookmarks and the floating dock. */
    @GetMapping("/tasks")
    public String tasks() {
        return "app";
    }

    /** Audit view (data still requires ROLE_ADMIN via /admin/api/audit). */
    @GetMapping("/admin/audit")
    public String audit() {
        return "app";
    }
}
