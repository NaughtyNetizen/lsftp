package com.lsftp.server.service;

import com.lsftp.server.domain.SessionToken;
import com.lsftp.server.domain.UserAccount;

/**
 * Authenticated request context handed to the protocol layer: the account plus its server side
 * session (needed for the monotonic sequence number / anti replay check).
 */
public record SessionContext(UserAccount user, SessionToken session) {
}