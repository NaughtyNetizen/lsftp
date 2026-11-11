package com.lsftp.common.protocol;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.*;

class MessageTypeTest {

    @Test
    void everyTypeRoundTripsThroughHexCode() {
        for (MessageType t : MessageType.values()) {
            assertEquals(t, MessageType.fromCode(t.code()));
        }
    }

    @Test
    void codesMatchProtocolSpec() {
        assertEquals("00", MessageType.REGISTER_REQUEST.code());
        assertEquals("11", MessageType.LOGIN_REQUEST.code());
        assertEquals("12", MessageType.LOGIN_RESPONSE.code());
        assertEquals("34", MessageType.UPLOAD_INIT.code());
        assertEquals("35", MessageType.UPLOAD_CHUNK.code());
        assertEquals("36", MessageType.UPLOAD_COMPLETE.code());
        assertEquals("37", MessageType.RESUME_QUERY.code());
        assertEquals("40", MessageType.HEARTBEAT_REQUEST.code());
        assertEquals("7F", MessageType.ERROR.code());
    }

    @Test
    void unknownCodeIsRejected() {
        assertThrows(IllegalArgumentException.class, () -> MessageType.fromCode("FF"));
        assertThrows(IllegalArgumentException.class, () -> MessageType.fromCode(null));
    }

    @Test
    void responseTypesExistForUploadAndResume() {
        assertEquals("42", MessageType.UPLOAD_INIT_RESPONSE.code());
        assertEquals("43", MessageType.UPLOAD_CHUNK_RESPONSE.code());
        assertEquals("44", MessageType.UPLOAD_COMPLETE_RESPONSE.code());
        assertEquals("45", MessageType.RESUME_RESPONSE.code());
    }
}