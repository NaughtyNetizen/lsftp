package com.lsftp.common.dto;

public record UploadInitResponse(String uploadId, long receivedOffset) {
}