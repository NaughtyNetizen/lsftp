package com.lsftp.common.dto;

public record UploadCompleteResponse(String fileId, long size, String sha256) {
}