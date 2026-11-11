package com.lsftp.common.dto;

public record FileEntry(String fileId, String filename, long size, String sha256, String createdAt) {
}