package com.lsftp.common.protocol;

public final class Protocol {

    public static final int VERSION = 1;
    public static final int CHUNK_SIZE = 64 * 1024;
    public static final int MAX_CONTROL_FRAME_BYTES = 64 * 1024;
    public static final long TIMESTAMP_WINDOW_MS = 30_000L;
    public static final long TOKEN_TTL_SECONDS = 30 * 60L;
    public static final int HEARTBEAT_INTERVAL_SECONDS = 15;
    public static final int MAX_FILENAME_LENGTH = 255;
    public static final String FRAME_ENDPOINT = "/lsftp/v1/frame";

    public static final String H_VERSION = "LSFTP-Version";
    public static final String H_TYPE = "LSFTP-Type";
    public static final String H_SEQ = "LSFTP-Seq";
    public static final String H_TIMESTAMP = "LSFTP-Timestamp";
    public static final String H_TOKEN = "LSFTP-Token";
    public static final String H_UPLOAD_ID = "LSFTP-Upload-Id";
    public static final String H_OFFSET = "LSFTP-Offset";
    public static final String H_CHUNK_SHA256 = "LSFTP-Chunk-Sha256";
    public static final String H_FILE_NAME = "LSFTP-File-Name";
    public static final String H_FILE_SIZE = "LSFTP-File-Size";
    public static final String H_FILE_SHA256 = "LSFTP-File-Sha256";

    private Protocol() {
    }
}