package com.lsftp.client.transfer;

import java.nio.file.Path;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 传输任务表条目：id / 文件名 / 方向 / 进度 / 状态 / 错误。
 *
 * <p>活动任务由 TransferManager 的工作线程更新（volatile + AtomicLong，读侧无锁）；
 * {@link #snapshot()} 返回一份不再变化的副本，供 CLI 打印与测试断言。</p>
 */
public final class TransferTask {

    public enum Direction { UPLOAD, DOWNLOAD }

    public enum Status { RUNNING, COMPLETED, FAILED }

    private final String id;
    private final Direction direction;
    private final long order;

    // 重提（resume）所需的上下文，仅包内使用
    final Path source;
    final String fileId;
    final Path destDir;

    private final AtomicLong bytesDone = new AtomicLong();
    private volatile String filename;
    private volatile long totalBytes;
    private volatile Status status = Status.RUNNING;
    private volatile String error;

    TransferTask(String id, Direction direction, long order, String filename, long totalBytes,
                 Path source, String fileId, Path destDir) {
        this.id = id;
        this.direction = direction;
        this.order = order;
        this.filename = filename;
        this.totalBytes = totalBytes;
        this.source = source;
        this.fileId = fileId;
        this.destDir = destDir;
    }

    public String id() {
        return id;
    }

    public Direction direction() {
        return direction;
    }

    public String filename() {
        return filename;
    }

    public long bytesDone() {
        return bytesDone.get();
    }

    public long totalBytes() {
        return totalBytes;
    }

    public Status status() {
        return status;
    }

    public String error() {
        return error;
    }

    /** 进度百分比；总大小未知（下载元数据未到）时为 0，空文件完成时为 100。 */
    public int progressPercent() {
        long total = totalBytes;
        if (total <= 0) {
            return status == Status.COMPLETED ? 100 : 0;
        }
        return (int) Math.min(100L, bytesDone.get() * 100L / total);
    }

    long order() {
        return order;
    }

    void filename(String value) {
        this.filename = value;
    }

    void totalBytes(long value) {
        this.totalBytes = value;
    }

    void bytesDone(long value) {
        this.bytesDone.set(value);
    }

    void status(Status value) {
        this.status = value;
    }

    void error(String value) {
        this.error = value;
    }

    /** 不可变快照（拷贝当前值）。 */
    public TransferTask snapshot() {
        TransferTask copy = new TransferTask(id, direction, order, filename, totalBytes, source, fileId, destDir);
        copy.bytesDone.set(bytesDone.get());
        copy.status = status;
        copy.error = error;
        return copy;
    }

    @Override
    public String toString() {
        return id + " " + direction + " " + filename + " " + progressPercent() + "% " + status
                + (error == null ? "" : " (" + error + ")");
    }
}