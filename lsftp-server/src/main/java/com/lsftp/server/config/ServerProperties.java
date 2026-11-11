package com.lsftp.server.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Tunable server limits (design doc §6.1 storage, §6.3 concurrency / rate limiting / bandwidth).
 * Bound from the {@code lsftp.*} configuration namespace.
 */
@ConfigurationProperties(prefix = "lsftp")
public class ServerProperties {

    private final Storage storage = new Storage();
    private final Rate rate = new Rate();
    private final Bandwidth bandwidth = new Bandwidth();
    private final Transfer transfer = new Transfer();

    /** Per-user disk quota, default 1 GiB. */
    private long quotaPerUserBytes = 1024L * 1024L * 1024L;

    public Storage getStorage() {
        return storage;
    }

    public Rate getRate() {
        return rate;
    }

    public Bandwidth getBandwidth() {
        return bandwidth;
    }

    public Transfer getTransfer() {
        return transfer;
    }

    public long getQuotaPerUserBytes() {
        return quotaPerUserBytes;
    }

    public void setQuotaPerUserBytes(long quotaPerUserBytes) {
        this.quotaPerUserBytes = quotaPerUserBytes;
    }

    public static class Storage {
        /** Root of the encrypted file store; every resolved path must stay inside it. */
        private String root = "./storage";

        public String getRoot() {
            return root;
        }

        public void setRoot(String root) {
            this.root = root;
        }
    }

    public static class Rate {
        private int loginPerMinute = 5;
        private int ipPerSecond = 60;
        private int userPerSecond = 30;

        public int getLoginPerMinute() {
            return loginPerMinute;
        }

        public void setLoginPerMinute(int loginPerMinute) {
            this.loginPerMinute = loginPerMinute;
        }

        public int getIpPerSecond() {
            return ipPerSecond;
        }

        public void setIpPerSecond(int ipPerSecond) {
            this.ipPerSecond = ipPerSecond;
        }

        public int getUserPerSecond() {
            return userPerSecond;
        }

        public void setUserPerSecond(int userPerSecond) {
            this.userPerSecond = userPerSecond;
        }
    }

    public static class Bandwidth {
        private long userBytesPerSecond = 1024L * 1024L;
        private long vipBytesPerSecond = 10L * 1024L * 1024L;

        public long getUserBytesPerSecond() {
            return userBytesPerSecond;
        }

        public void setUserBytesPerSecond(long userBytesPerSecond) {
            this.userBytesPerSecond = userBytesPerSecond;
        }

        public long getVipBytesPerSecond() {
            return vipBytesPerSecond;
        }

        public void setVipBytesPerSecond(long vipBytesPerSecond) {
            this.vipBytesPerSecond = vipBytesPerSecond;
        }
    }

    public static class Transfer {
        private int maxConcurrentPerUser = 2;
        private int poolCore = 8;
        private int poolMax = 16;
        private int queueCapacity = 100;

        public int getMaxConcurrentPerUser() {
            return maxConcurrentPerUser;
        }

        public void setMaxConcurrentPerUser(int maxConcurrentPerUser) {
            this.maxConcurrentPerUser = maxConcurrentPerUser;
        }

        public int getPoolCore() {
            return poolCore;
        }

        public void setPoolCore(int poolCore) {
            this.poolCore = poolCore;
        }

        public int getPoolMax() {
            return poolMax;
        }

        public void setPoolMax(int poolMax) {
            this.poolMax = poolMax;
        }

        public int getQueueCapacity() {
            return queueCapacity;
        }

        public void setQueueCapacity(int queueCapacity) {
            this.queueCapacity = queueCapacity;
        }
    }
}