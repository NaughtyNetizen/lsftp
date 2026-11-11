package com.lsftp.common.dto;

import java.util.List;

public record CatalogResponse(List<FileEntry> files) {
}