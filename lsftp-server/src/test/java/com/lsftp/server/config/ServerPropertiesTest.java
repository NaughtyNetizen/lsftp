package com.lsftp.server.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Defaults required by the design doc (§6.3 concurrency/limits, §6.1 storage). */
class ServerPropertiesTest {

    @Test
    void defaultsMatchDesignDocument() {
        ServerProperties props = new ServerProperties();

        assertThat(props.getStorage().getRoot()).isEqualTo("./storage");
        assertThat(props.getQuotaPerUserBytes()).isEqualTo(1024L * 1024 * 1024);
        assertThat(props.getRate().getLoginPerMinute()).isEqualTo(5);
        assertThat(props.getRate().getIpPerSecond()).isEqualTo(60);
        assertThat(props.getRate().getUserPerSecond()).isEqualTo(30);
        assertThat(props.getBandwidth().getUserBytesPerSecond()).isEqualTo(1024L * 1024);
        assertThat(props.getBandwidth().getVipBytesPerSecond()).isEqualTo(10L * 1024 * 1024);
        assertThat(props.getTransfer().getMaxConcurrentPerUser()).isEqualTo(2);
        assertThat(props.getTransfer().getPoolCore()).isEqualTo(8);
        assertThat(props.getTransfer().getPoolMax()).isEqualTo(16);
        assertThat(props.getTransfer().getQueueCapacity()).isEqualTo(100);
    }
}