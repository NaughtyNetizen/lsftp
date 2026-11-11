package com.lsftp.server.transfer;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.exception.LsftpException;
import jakarta.annotation.PreDestroy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Bounded transfer thread pool (design doc §6.3 resource exhaustion protection).
 *
 * <p> UPLOAD_COMPLETE encryption/commit and FILE_REQUEST streaming decryption run here instead
 * of on Tomcat worker threads; the caller waits with {@code Future.get}. The queue is an
 * {@link ArrayBlockingQueue} with {@link ThreadPoolExecutor.AbortPolicy}: when core threads,
 * the queue and max threads are all saturated, submission is rejected and surfaces as
 * {@link ErrorCode#RATE_LIMITED} (4291) rather than exhausting memory.</p>
 */
@Component
public class TransferExecutor {

    private static final Logger log = LoggerFactory.getLogger(TransferExecutor.class);

    private final ThreadPoolExecutor pool;

    @Autowired
    public TransferExecutor(ServerProperties properties) {
        this(properties.getTransfer().getPoolCore(),
                properties.getTransfer().getPoolMax(),
                properties.getTransfer().getQueueCapacity());
    }

    /** Test seam: explicit pool geometry. */
    public TransferExecutor(int core, int max, int queueCapacity) {
        AtomicInteger ids = new AtomicInteger();
        this.pool = new ThreadPoolExecutor(core, max, 60L, TimeUnit.SECONDS,
                new ArrayBlockingQueue<>(queueCapacity),
                runnable -> {
                    Thread thread = new Thread(runnable, "lsftp-transfer-" + ids.incrementAndGet());
                    thread.setDaemon(true);
                    return thread;
                },
                new ThreadPoolExecutor.AbortPolicy());
    }

    /** Submits a task; saturation is translated to 4291 RATE_LIMITED. */
    public <T> Future<T> submit(Callable<T> task) {
        try {
            return pool.submit(task);
        } catch (RejectedExecutionException e) {
            throw new LsftpException(ErrorCode.RATE_LIMITED, "transfer pool is busy, try again later");
        }
    }

    /**
     * Submits and waits for the result. {@link LsftpException} keeps its error code; any other
     * failure becomes a generic INTERNAL error so internal details never reach the client.
     */
    public <T> T call(Callable<T> task) {
        Future<T> future = submit(task);
        try {
            return future.get();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new LsftpException(ErrorCode.INTERNAL, "transfer interrupted", e);
        } catch (ExecutionException e) {
            if (e.getCause() instanceof LsftpException lsftp) {
                throw lsftp;
            }
            log.error("transfer task failed", e.getCause());
            throw new LsftpException(ErrorCode.INTERNAL, "transfer failed", e.getCause());
        }
    }

    @PreDestroy
    public void shutdown() {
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
}