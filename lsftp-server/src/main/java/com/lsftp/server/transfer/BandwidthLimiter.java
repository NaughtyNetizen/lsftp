package com.lsftp.server.transfer;

import com.lsftp.common.protocol.ErrorCode;
import com.lsftp.server.config.ServerProperties;
import com.lsftp.server.domain.Role;
import com.lsftp.server.exception.LsftpException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Per-user bandwidth control (design doc §6.3, VIP bonus feature).
 *
 * <p>Hand written byte token bucket, teaching readable: capacity equals one second worth of
 * bytes and refills continuously at the configured rate. USER gets
 * {@code lsftp.bandwidth.user-bytes-per-second} (default 1 MiB/s), VIP ten times that, ADMIN is
 * unlimited. {@link #acquire} blocks until enough tokens are available, so upload chunks and
 * download writes are paced instead of rejected.</p>
 *
 * <p>Requests larger than the bucket capacity are granted once the bucket is full and put the
 * bucket into debt (tokens may go negative), which throttles subsequent requests; this avoids a
 * deadlock for oversized requests while keeping the long-run average at the configured rate.</p>
 */
@Component
public class BandwidthLimiter {

    private final long userBytesPerSecond;
    private final long vipBytesPerSecond;
    private final Map<String, ByteBucket> buckets = new ConcurrentHashMap<>();

    @Autowired
    public BandwidthLimiter(ServerProperties properties) {
        this(properties.getBandwidth().getUserBytesPerSecond(),
                properties.getBandwidth().getVipBytesPerSecond());
    }

    /** Test seam: explicit rates without Spring configuration. */
    public BandwidthLimiter(long userBytesPerSecond, long vipBytesPerSecond) {
        this.userBytesPerSecond = userBytesPerSecond;
        this.vipBytesPerSecond = vipBytesPerSecond;
    }

    /**
     * Consumes {@code bytes} tokens for the user, blocking while the bucket refills.
     * ADMIN is never limited. Interruption surfaces as {@link ErrorCode#INTERNAL}.
     */
    public void acquire(long userId, Role role, long bytes) {
        if (role == Role.ADMIN || bytes <= 0) {
            return;
        }
        long rate = role == Role.VIP ? vipBytesPerSecond : userBytesPerSecond;
        ByteBucket bucket = buckets.computeIfAbsent(userId + ":" + role.name(),
                key -> new ByteBucket(rate));
        bucket.acquire(bytes);
    }

    /** Single user bucket; all mutable state is guarded by the instance monitor. */
    private static final class ByteBucket {

        private final double capacity;
        private final double refillPerSecond;
        private double tokens;
        private long lastRefillNanos;

        private ByteBucket(long bytesPerSecond) {
            this.capacity = bytesPerSecond;
            this.refillPerSecond = bytesPerSecond;
            this.tokens = bytesPerSecond; // start full: one second of burst
            this.lastRefillNanos = System.nanoTime();
        }

        private synchronized void acquire(long bytes) {
            double need = Math.min(bytes, capacity);
            while (true) {
                refill(System.nanoTime());
                if (tokens >= need) {
                    tokens -= bytes;
                    return;
                }
                double deficit = need - tokens;
                long waitMs = Math.max(1L, (long) Math.ceil(deficit / refillPerSecond * 1000.0));
                try {
                    wait(waitMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new LsftpException(ErrorCode.INTERNAL, "bandwidth wait interrupted", e);
                }
            }
        }

        private void refill(long nowNanos) {
            long elapsed = nowNanos - lastRefillNanos;
            if (elapsed <= 0) {
                return;
            }
            tokens = Math.min(capacity, tokens + elapsed / 1_000_000_000.0 * refillPerSecond);
            lastRefillNanos = nowNanos;
        }
    }
}