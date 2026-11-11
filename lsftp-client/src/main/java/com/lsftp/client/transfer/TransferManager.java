package com.lsftp.client.transfer;

import com.lsftp.client.net.DownloadListener;
import com.lsftp.client.net.DownloadResult;
import com.lsftp.client.net.LsftpClient;
import com.lsftp.client.net.LsftpServerException;
import com.lsftp.common.protocol.Protocol;
import com.lsftp.common.util.FileNames;

import java.io.IOException;
import java.nio.channels.FileChannel;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.Comparator;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

/**
 * 并发传输管理器：固定 4 线程池同时跑多文件上传/下载（课程加分项：多文件并发）。
 *
 * <p>任务表 {@code ConcurrentHashMap<String, TransferTask>}；失败任务可 {@link #resume(String)} 重提：
 * 上传走 RESUME_QUERY 从服务端已收偏移续传，下载把本地部分文件截断到 64KiB 块边界后按该 offset 续传。</p>
 *
 * <p>下载先写 {@code .lsftp-<fileId>.part}，完整性校验通过后原子改名为真实文件名，
 * 因此半成品永远不会以最终文件名出现。</p>
 */
public final class TransferManager implements AutoCloseable {

    public static final int POOL_SIZE = 4;
    private static final String PART_PREFIX = ".lsftp-";
    private static final String PART_SUFFIX = ".part";

    private final LsftpClient client;
    private final ExecutorService pool;
    private final ConcurrentHashMap<String, TransferTask> tasks = new ConcurrentHashMap<>();
    private final AtomicLong order = new AtomicLong();
    private final AtomicLong threadIds = new AtomicLong();

    public TransferManager(LsftpClient client) {
        this.client = client;
        this.pool = Executors.newFixedThreadPool(POOL_SIZE, r -> {
            Thread t = new Thread(r, "lsftp-transfer-" + threadIds.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    /** 提交上传任务，立即返回 taskId（REPL 不阻塞）。 */
    public String submitUpload(Path file) {
        if (file == null || !Files.isRegularFile(file)) {
            throw new IllegalArgumentException("not a readable file: " + file);
        }
        long size;
        try {
            size = Files.size(file);
        } catch (IOException e) {
            throw new IllegalArgumentException("cannot stat file: " + file + " (" + e.getMessage() + ")");
        }
        TransferTask task = new TransferTask(newId(), TransferTask.Direction.UPLOAD, order.incrementAndGet(),
                file.getFileName().toString(), size, file, null, null);
        tasks.put(task.id(), task);
        pool.execute(() -> runUpload(task));
        return task.id();
    }

    /** 提交下载任务，立即返回 taskId（REPL 不阻塞）。 */
    public String submitDownload(String fileId, Path destDir) {
        if (fileId == null || fileId.isBlank()) {
            throw new IllegalArgumentException("fileId is required");
        }
        if (destDir == null) {
            throw new IllegalArgumentException("destination directory is required");
        }
        TransferTask task = new TransferTask(newId(), TransferTask.Direction.DOWNLOAD, order.incrementAndGet(),
                fileId, 0, null, fileId, destDir);
        tasks.put(task.id(), task);
        pool.execute(() -> runDownload(task));
        return task.id();
    }

    /** 任务表快照（按提交顺序）。 */
    public List<TransferTask> tasks() {
        return tasks.values().stream()
                .map(TransferTask::snapshot)
                .sorted(Comparator.comparingLong(TransferTask::order))
                .toList();
    }

    public TransferTask task(String taskId) {
        TransferTask task = tasks.get(taskId);
        return task == null ? null : task.snapshot();
    }

    /**
     * 重提失败任务（沿用同一 taskId）。上传重新走 RESUME_QUERY；下载按本地部分文件的块对齐 offset 续传。
     *
     * @throws IllegalArgumentException 未知 taskId
     * @throws IllegalStateException    任务不是 FAILED 状态
     */
    public String resume(String taskId) {
        TransferTask task = tasks.get(taskId);
        if (task == null) {
            throw new IllegalArgumentException("unknown task: " + taskId);
        }
        synchronized (task) {
            if (task.status() != TransferTask.Status.FAILED) {
                throw new IllegalStateException("only FAILED tasks can be resumed, current status: " + task.status());
            }
            task.error(null);
            task.status(TransferTask.Status.RUNNING);
        }
        pool.execute(() -> {
            if (task.direction() == TransferTask.Direction.UPLOAD) {
                runUpload(task);
            } else {
                runDownload(task);
            }
        });
        return taskId;
    }

    /** 等待任务结束（测试与 CLI 可选使用）；超时返回当前快照。 */
    public TransferTask await(String taskId, Duration timeout) throws InterruptedException {
        TransferTask task = tasks.get(taskId);
        if (task == null) {
            throw new IllegalArgumentException("unknown task: " + taskId);
        }
        long deadline = System.nanoTime() + timeout.toNanos();
        while (task.status() == TransferTask.Status.RUNNING && System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        return task.snapshot();
    }

    @Override
    public void close() {
        pool.shutdown();
        try {
            if (!pool.awaitTermination(5, TimeUnit.SECONDS)) {
                pool.shutdownNow();
            }
        } catch (InterruptedException e) {
            pool.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }

    // ------------------------------------------------------------------

    private void runUpload(TransferTask task) {
        try {
            var done = client.upload(task.source, task::bytesDone);
            task.filename(task.source.getFileName().toString());
            task.totalBytes(done.size());
            task.bytesDone(done.size());
            task.status(TransferTask.Status.COMPLETED);
        } catch (Exception e) {
            fail(task, e);
        }
    }

    private void runDownload(TransferTask task) {
        Path part = null;
        try {
            Files.createDirectories(task.destDir);
            part = task.destDir.resolve(PART_PREFIX + task.fileId + PART_SUFFIX);
            long offset = alignedResumeOffset(part);
            Path partPath = part;
            DownloadResult result = client.download(task.fileId, offset, partPath, new DownloadListener() {
                @Override
                public void onMetadata(String filename, long size, String sha256) {
                    task.filename(filename);
                    task.totalBytes(size);
                }

                @Override
                public void onBytes(long bytesDone) {
                    task.bytesDone(bytesDone);
                }
            });
            // 服务端文件名不可信：白名单校验 + 规范化后必须仍在目标目录内（防路径穿越）
            if (!FileNames.isValid(result.filename())) {
                Files.deleteIfExists(partPath);
                throw new IOException("invalid remote file name: " + result.filename());
            }
            Path dir = task.destDir.toAbsolutePath().normalize();
            Path target = dir.resolve(result.filename()).normalize();
            if (!target.startsWith(dir)) {
                Files.deleteIfExists(partPath);
                throw new IOException("remote file name escapes destination directory: " + result.filename());
            }
            move(partPath, target);
            task.filename(result.filename());
            task.totalBytes(result.size());
            task.bytesDone(result.size());
            task.status(TransferTask.Status.COMPLETED);
        } catch (Exception e) {
            fail(task, e);
        }
    }

    /** 本地部分文件 → 块对齐续传偏移；不足一块的尾巴截掉，避免重复字节。 */
    private static long alignedResumeOffset(Path part) throws IOException {
        if (!Files.exists(part)) {
            return 0;
        }
        long length = Files.size(part);
        long aligned = length - (length % Protocol.CHUNK_SIZE);
        if (aligned != length) {
            try (FileChannel ch = FileChannel.open(part, StandardOpenOption.WRITE)) {
                ch.truncate(aligned);
            }
        }
        return aligned;
    }

    private static void move(Path from, Path to) throws IOException {
        try {
            Files.move(from, to, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
        } catch (AtomicMoveNotSupportedException e) {
            Files.move(from, to, StandardCopyOption.REPLACE_EXISTING);
        }
    }

    private static void fail(TransferTask task, Exception e) {
        task.error(describe(e));
        task.status(TransferTask.Status.FAILED);
    }

    /** 错误描述：服务端错误帧带上 code，其余用消息，不打印堆栈。 */
    static String describe(Exception e) {
        if (e instanceof LsftpServerException se) {
            return "error " + se.code() + ": " + se.getMessage();
        }
        String message = e.getMessage();
        return message == null || message.isBlank() ? e.getClass().getSimpleName() : message;
    }

    private static String newId() {
        return UUID.randomUUID().toString();
    }
}