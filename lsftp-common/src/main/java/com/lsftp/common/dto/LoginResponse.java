package com.lsftp.common.dto;

public record LoginResponse(String token, String role, long expiresInSeconds) {
}