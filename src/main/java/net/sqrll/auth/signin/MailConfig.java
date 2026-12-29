package net.sqrll.auth.signin;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

@Configuration
public class MailConfig {

    // Work done after the request has its answer: mails, and the account lookup of the security log
    @Bean
    @Qualifier("background")
    ThreadPoolTaskExecutor backgroundExecutor(@Value("${app.mail.queue.threads}") int threads,
                                        @Value("${app.mail.queue.capacity}") int capacity) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setThreadNamePrefix("background-");
        executor.setCorePoolSize(threads);
        executor.setMaxPoolSize(threads);
        executor.setQueueCapacity(capacity);
        return executor;
    }
}
