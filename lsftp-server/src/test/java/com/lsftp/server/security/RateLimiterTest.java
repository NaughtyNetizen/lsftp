package com.lsftp.server.security;

import com.lsftp.server.config.ServerProperties;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Token bucket behaviour: burst capacity, time based refill, per-key isolation and
 * thread safety. A fake nano clock keeps refill assertions deterministic.
 */
class RateLimiterTest {

    private final AtomicLong clock = new AtomicLong(0L);
    private final ServerProperties props = new ServerProperties();
    private final RateLimiter limiter = new RateLimiter(props, clock::get);

    private void advanceSeconds(long seconds) {
        clock.addAndGet(TimeUnit.SECONDS.toNanos(seconds));
    }

    private int drain(String key, RateLimiter.Bucket bucket, int attempts) {
        return drain(limiter, key, bucket, attempts);
    }

    private int drain(RateLimiter target, String key, RateLimiter.Bucket bucket, int attempts) {
        int granted = 0;
        for (int i = 0; i < attempts; i++) {
            if (target.tryAcquire(key, bucket)) {
                granted++;
            }
        }
        return granted;
    }

    @Test
    void loginIpBucketAllowsConfiguredBurstThenRejects() {
        assertThat(drain("10.0.0.1", RateLimiter.Bucket.LOGIN_IP, 10)).isEqualTo(5);
        assertThat(limiter.tryAcquire("10.0.0.1", RateLimiter.Bucket.LOGIN_IP)).isFalse();
    }

    @Test
    void loginIpBucketRefillsOneTokenEveryTwelveSeconds() {
        drain("10.0.0.2", RateLimiter.Bucket.LOGIN_IP, 5);

        advanceSeconds(11);
        assertThat(limiter.tryAcquire("10.0.0.2", RateLimiter.Bucket.LOGIN_IP)).isFalse();

        advanceSeconds(1);
        assertThat(limiter.tryAcquire("10.0.0.2", RateLimiter.Bucket.LOGIN_IP)).isTrue();
        assertThat(limiter.tryAcquire("10.0.0.2", RateLimiter.Bucket.LOGIN_IP)).isFalse();
    }

    @Test
    void loginIpBucketFullyRefillsAfterOneMinute() {
        drain("10.0.0.3", RateLimiter.Bucket.LOGIN_IP, 5);

        advanceSeconds(60);

        assertThat(drain("10.0.0.3", RateLimiter.Bucket.LOGIN_IP, 10)).isEqualTo(5);
    }

    @Test
    void generalIpBucketAllowsSixtyPerSecond() {
        assertThat(drain("10.0.0.4", RateLimiter.Bucket.GENERAL_IP, 100)).isEqualTo(60);

        advanceSeconds(1);

        assertThat(drain("10.0.0.4", RateLimiter.Bucket.GENERAL_IP, 100)).isEqualTo(60);
    }

    @Test
    void userBucketAllowsThirtyPerSecond() {
        assertThat(drain("42", RateLimiter.Bucket.USER, 100)).isEqualTo(30);

        advanceSeconds(1);

        assertThat(drain("42", RateLimiter.Bucket.USER, 100)).isEqualTo(30);
    }

    @Test
    void refillNeverExceedsBurstCapacity() {
        drain("10.0.0.5", RateLimiter.Bucket.GENERAL_IP, 60);

        advanceSeconds(3600);

        assertThat(drain("10.0.0.5", RateLimiter.Bucket.GENERAL_IP, 500)).isEqualTo(60);
    }

    @Test
    void differentKeysAndBucketsAreIndependent() {
        drain("10.0.0.6", RateLimiter.Bucket.LOGIN_IP, 5);

        assertThat(limiter.tryAcquire("10.0.0.6", RateLimiter.Bucket.LOGIN_IP)).isFalse();
        assertThat(limiter.tryAcquire("10.0.0.7", RateLimiter.Bucket.LOGIN_IP)).isTrue();
        assertThat(limiter.tryAcquire("10.0.0.6", RateLimiter.Bucket.GENERAL_IP)).isTrue();
        assertThat(limiter.tryAcquire("10.0.0.6", RateLimiter.Bucket.USER)).isTrue();
    }

    @Test
    void configuredRatesAreHonoured() {
        props.getRate().setLoginPerMinute(2);
        props.getRate().setIpPerSecond(3);
        props.getRate().setUserPerSecond(4);
        RateLimiter custom = new RateLimiter(props, clock::get);

        assertThat(drain(custom, "k", RateLimiter.Bucket.LOGIN_IP, 10)).isEqualTo(2);
        assertThat(drain(custom, "k", RateLimiter.Bucket.GENERAL_IP, 10)).isEqualTo(3);
        assertThat(drain(custom, "k", RateLimiter.Bucket.USER, 10)).isEqualTo(4);
    }

    @Test
    void concurrentAcquiresNeverExceedCapacity() throws Exception {
        int threads = 16;
        int attemptsPerThread = 20;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        AtomicInteger granted = new AtomicInteger();
        try {
            List<Callable<Void>> jobs = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                jobs.add(() -> {
                    start.await();
                    for (int i = 0; i < attemptsPerThread; i++) {
                        if (limiter.tryAcquire("10.0.0.8", RateLimiter.Bucket.GENERAL_IP)) {
                            granted.incrementAndGet();
                        }
                    }
                    return null;
                });
            }
            List<Future<Void>> futures = new ArrayList<>();
            for (Callable<Void> job : jobs) {
                futures.add(pool.submit(job));
            }
            start.countDown();
            for (Future<Void> future : futures) {
                future.get(30, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }

        // clock frozen: exactly the burst capacity may be granted, never more
        assertThat(granted.get()).isEqualTo(60);
    }

    @Test
    void concurrentAcquiresOnDistinctKeysDoNotInterfere() throws Exception {
        int threads = 8;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        try {
            List<Future<Integer>> futures = new ArrayList<>();
            for (int t = 0; t < threads; t++) {
                final String key = "user-" + t;
                futures.add(pool.submit(() -> {
                    start.await();
                    int granted = 0;
                    for (int i = 0; i < 100; i++) {
                        if (limiter.tryAcquire(key, RateLimiter.Bucket.USER)) {
                            granted++;
                        }
                    }
                    return granted;
                }));
            }
            start.countDown();
            for (Future<Integer> future : futures) {
                assertThat(future.get(30, TimeUnit.SECONDS)).isEqualTo(30);
            }
        } finally {
            pool.shutdownNow();
        }
    }

    @Test
    void idleBucketsAreEvictedToBoundMemory() {
        drain("10.0.0.9", RateLimiter.Bucket.GENERAL_IP, 60);
        assertThat(limiter.trackedBuckets()).isEqualTo(1);

        advanceSeconds(RateLimiter.IDLE_EVICTION_SECONDS + 1);
        limiter.evictIdle();

        assertThat(limiter.trackedBuckets()).isZero();
        // a fresh bucket starts full again after eviction
        assertThat(limiter.tryAcquire("10.0.0.9", RateLimiter.Bucket.GENERAL_IP)).isTrue();
    }
}