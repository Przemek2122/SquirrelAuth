package net.sqrll.auth;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;

import java.util.concurrent.Executor;

/** The containers, and mails sent before the answer, so a test can check them right after its request. */
@TestConfiguration(proxyBeanMethods = false)
class TestcontainersConfiguration extends ContainersConfiguration {

    @Bean
    @Primary
    @Qualifier("mail")
    Executor mailRightAway() {
        return Runnable::run;
    }

}
