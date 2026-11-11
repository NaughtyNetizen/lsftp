package com.lsftp.server.security;

import com.lsftp.server.config.ServerProperties;

import java.util.Iterator;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

/**
 * Hand written, thread safe token bucket rate limiter (design doc §6.3, teaching readable).
 *
 * <p>Three buckets: {@code LOGIN_IP} (5/min per source IP), {@code GENERAL_IP} (60/s per source IP)
 * and {@code USER} (30/s per authenticated user). Each bucket starts full (burst capacity) and
 * refills continuously at its configured rate, never above capacity.</p>
 *
 * <p>Concurrency: bucket lookup uses {@link ConcurrentHashMap#computeIfAbsent} and each bucket
 * guards its mutable state with {@code synchronized}, so grants can never exceed capacity.</p>
 */
public class RateLimiter {

    /** Idle buckets are dropped after this many seconds to bound memory under IP spraying. */
    public static final long IDLE_EVICTION_SECONDS = 600;

    private static final int MAX_TRACKED_BUCKETS = 100_000;

    public enum Bucket {
        LOGIN_IP,
        GENERAL_IP,
        USER
    }

    private final Map<String, TokenBucket> buckets = new ConcurrentHashMap<>();
    private final Map<Bucket, Double> capacities = new ConcurrentHashMap<>();
    private final Map<Bucket, Double> refillPerSecond = new ConcurrentHashMap<>();
    private final LongSupplier nanoClock;

    public RateLimiter(ServerProperties properties) {
        this(properties, System::nanoTime);
    }

    /** Test seam: injectable nano clock so refill behaviour can be asserted deterministically. */
    public RateLimiter(ServerProperties properties, LongSupplier nanoClock) {
        this.nanoClock = nanoClock;
        ServerProperties.Rate rate = properties.getRate();
        capacities.put(Bucket.LOGIN_IP, (double) rate.getLoginPerMinute());
        refillPerSecond.put(Bucket.LOGIN_IP, rate.getLoginPerMinute() / 60.0);
        capacities.put(Bucket.GENERAL_IP, (double) rate.getIpPerSecond());
        refillPerSecond.put(Bucket.GENERAL_IP, (double) rate.getIpPerSecond());
        capacities.put(Bucket.USER, (double) rate.getUserPerSecond());
        refillPerSecond.put(Bucket.USER, (double) rate.getUserPerSecond());
    }

    /**
     * Consumes one token for {@code key} in {@code bucket}.
     *
     * @return true if the request is allowed, false if the limit is exceeded (HTTP 429 / code 4291)
     */
    public boolean tryAcquire(String key, Bucket bucket) {
        String compositeKey = bucket.name() + ':' + key;
        long now = nanoClock.getAsLong();
        TokenBucket tokenBucket = buckets.computeIfAbsent(compositeKey,
                k -> new TokenBucket(capacities.get(bucket), refillPerSecond.get(bucket), now));
        if (buckets.size() > MAX_TRACKED_BUCKETS) {
            evictIdle();
        }
        return tokenBucket.tryAcquire(now);
    }

    /** Number of currently tracked buckets (diagnostics / tests). */
    public int trackedBuckets() {
        return buckets.size();
    }

    /** Removes buckets that have not been used for {@link #IDLE_EVICTION_SECONDS}. */
    public void evictIdle() {
        long cutoff = nanoClock.getAsLong() - TimeUnit.SECONDS.toNanos(IDLE_EVICTION_SECONDS);
        Iterator<Map.Entry<String, TokenBucket>> it = buckets.entrySet().iterator();
        while (it.hasNext()) {
            if (it.next().getValue().lastAccessNanos() < cutoff) {
                it.remove();
            }
        }
    }

    /** Single key token bucket; all mutable state is guarded by the instance monitor. */
    private static final class TokenBucket {

        private final double capacity;
        private final double refillPerSecond;
        private double tokens;
        private long lastRefillNanos;
        private long lastAccessNanos;

        private TokenBucket(double capacity, double refillPerSecond, long nowNanos) {
            this.capacity = capacity;
            this.refillPerSecond = refillPerSecond;
            this.tokens = capacity;
            this.lastRefillNanos = nowNanos;
            this.lastAccessNanos = nowNanos;
        }

        private synchronized boolean tryAcquire(long nowNanos) {
            lastAccessNanos = nowNanos;
            refill(nowNanos);
            if (tokens >= 1.0) {
                tokens -= 1.0;
                return true;
            }
            return false;
        }

        private void refill(long nowNanos) {
            long elapsedNanos = nowNanos - lastRefillNanos;
            if (elapsedNanos <= 0) {
                return;
            }
            double refill = elapsedNanos / 1_000_000_000.0 * refillPerSecond;
            tokens = Math.min(capacity, tokens + refill);
            lastRefillNanos = nowNanos;
        }

        private synchronized long lastAccessNanos() {
            return lastAccessNanos;
        }
    }
}