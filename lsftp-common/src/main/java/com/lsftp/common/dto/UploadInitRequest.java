package com.lsftp.common.dto;

public record UploadInitRequest(String filename, long size, String sha256) {
}