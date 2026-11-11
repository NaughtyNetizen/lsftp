package com.lsftp.client.net;

import java.nio.file.Path;

/**
 * 一次成功下载的结果（已通过端到端 SHA-256 校验）。
 *
 * @param fileId   远端文件 id
 * @param filename 服务端元数据里的文件名（已 URL 解码，UTF-8）
 * @param size     文件总字节数
 * @param sha256   服务端元数据里的明文 SHA-256（与本地计算结果一致）
 * @param path     本地落盘路径
 */
public record DownloadResult(String fileId, String filename, long size, String sha256, Path path) {
}