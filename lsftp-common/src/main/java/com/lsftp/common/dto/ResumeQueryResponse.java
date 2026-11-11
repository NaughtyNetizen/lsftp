package com.lsftp.common.dto;

public record ResumeQueryResponse(boolean found, String uploadId, long receivedOffset) {
}