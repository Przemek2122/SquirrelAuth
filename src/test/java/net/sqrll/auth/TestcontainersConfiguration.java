package net.sqrll.auth;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import java.util.concurrent.Executor;

/** The containers, and work meant for after the answer (mails, the security log) done before it, so a test can check it right away. */
@TestConfiguration(proxyBeanMethods = false)
class TestcontainersConfiguration extends ContainersConfiguration {

    @Bean
    @Primary
    @Qualifier("background")
    Executor rightAway() {
        return Runnable::run;
    }

}
