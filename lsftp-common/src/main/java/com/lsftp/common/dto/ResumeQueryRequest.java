package com.lsftp.common.dto;

public record ResumeQueryRequest(String filename, long size, String sha256) {
}