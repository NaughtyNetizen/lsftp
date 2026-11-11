package com.lsftp.common.protocol;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class ErrorCodeTest {

    @Test
    void codesMapToHttpStates() {
        assertEquals(400, ErrorCode.BAD_REQUEST.httpStatus());
        assertEquals(401, ErrorCode.UNAUTHORIZED.httpStatus());
        assertEquals(403, ErrorCode.FORBIDDEN.httpStatus());
        assertEquals(404, ErrorCode.NOT_FOUND.httpStatus());
        assertEquals(409, ErrorCode.REPLAY.httpStatus());
        assertEquals(413, ErrorCode.TOO_LARGE.httpStatus());
        assertEquals(423, ErrorCode.LOCKED.httpStatus());
        assertEquals(429, ErrorCode.RATE_LIMITED.httpStatus());
        assertEquals(500, ErrorCode.INTERNAL.httpStatus());
    }

    @Test
    void numericCodesMatchProtocolSpec() {
        assertEquals(4001, ErrorCode.BAD_REQUEST.code());
        assertEquals(4011, ErrorCode.UNAUTHORIZED.code());
        assertEquals(4031, ErrorCode.FORBIDDEN.code());
        assertEquals(4041, ErrorCode.NOT_FOUND.code());
        assertEquals(4091, ErrorCode.REPLAY.code());
        assertEquals(4131, ErrorCode.TOO_LARGE.code());
        assertEquals(4231, ErrorCode.LOCKED.code());
        assertEquals(4291, ErrorCode.RATE_LIMITED.code());
        assertEquals(5001, ErrorCode.INTERNAL.code());
    }

    @Test
    void fromCodeRoundTripsAndRejectsUnknown() {
        for (ErrorCode e : ErrorCode.values()) {
            assertEquals(e, ErrorCode.fromCode(e.code()));
        }
        assertThrows(IllegalArgumentException.class, () -> ErrorCode.fromCode(9999));
    }
}