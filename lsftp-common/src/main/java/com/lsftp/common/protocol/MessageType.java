package com.lsftp.common.protocol;

public enum MessageType {
    REGISTER_REQUEST("00"),
    REGISTER_RESPONSE("01"),
    LOGIN_REQUEST("11"),
    LOGIN_RESPONSE("12"),
    LOGOUT_REQUEST("13"),
    LOGOUT_RESPONSE("14"),
    CATALOG_REQUEST("21"),
    CATALOG_RESPONSE("22"),
    FILE_REQUEST("31"),
    FILE_METADATA("32"),
    FILE_CONTENT("33"),
    UPLOAD_INIT("34"),
    UPLOAD_CHUNK("35"),
    UPLOAD_COMPLETE("36"),
    RESUME_QUERY("37"),
    DELETE_REQUEST("38"),
    DELETE_RESPONSE("39"),
    HEARTBEAT_REQUEST("40"),
    HEARTBEAT_RESPONSE("41"),
    UPLOAD_INIT_RESPONSE("42"),
    UPLOAD_CHUNK_RESPONSE("43"),
    UPLOAD_COMPLETE_RESPONSE("44"),
    RESUME_RESPONSE("45"),
    ERROR("7F");

    private final String code;

    MessageType(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    public static MessageType fromCode(String code) {
        if (code != null) {
            for (MessageType t : values()) {
                if (t.code.equalsIgnoreCase(code)) {
                    return t;
                }
            }
        }
        throw new IllegalArgumentException("unknown LSFTP message type: " + code);
    }
}