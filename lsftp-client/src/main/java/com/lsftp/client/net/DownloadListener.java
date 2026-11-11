package com.lsftp.client.net;

/**
 * 下载进度回调：元数据到达时通知一次（文件名/总大小/哈希），随后每收到一段字节通知累计进度。
 * TransferManager 用它实时更新任务表。
 */
public interface DownloadListener {

    void onMetadata(String filename, long size, String sha256);

    /** @param bytesDone 已完成字节数（续传偏移 + 本次已接收字节） */
    void onBytes(long bytesDone);

    /** 只关心字节进度的简单回调。 */
    static DownloadListener ofBytes(java.util.function.LongConsumer progress) {
        return new DownloadListener() {
            @Override
            public void onMetadata(String filename, long size, String sha256) {
                // 不需要元数据
            }

            @Override
            public void onBytes(long bytesDone) {
                progress.accept(bytesDone);
            }
        };
    }
}