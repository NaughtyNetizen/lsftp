package com.lsftp.common.dto;

public record UploadChunkResponse(String uploadId, long receivedOffset) {
}