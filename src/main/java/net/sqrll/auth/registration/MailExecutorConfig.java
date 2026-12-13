package net.sqrll.auth.registration;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.SmartLifecycle;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.scheduling.concurrent.ExecutorConfigurationSupport;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.util.concurrent.TimeUnit;

/**
 * Background workers for sign-up mails. The queue is bounded, so a stalled mail server can't fill the memory; when it
 * is full, new sign-ups send nothing and can be retried.
 */
@Configuration
public class MailExecutorConfig {

    public static final String MAIL_EXECUTOR = "mailExecutor";
    private static final long DRAIN_SECONDS = 20;

    @Bean(name = MAIL_EXECUTOR)
    ThreadPoolTaskExecutor mailExecutor(@Value("${app.mail.threads}") int threads,
                                        @Value("${app.mail.queue-capacity}") int queueCapacity) {
        ThreadPoolTaskExecutor executor = new ThreadPoolTaskExecutor();
        executor.setThreadNamePrefix("mail-");
        executor.setCorePoolSize(threads);
        executor.setMaxPoolSize(threads);
        executor.setQueueCapacity(queueCapacity);
        // Leave the stopping to mailExecutorDrain below
        executor.setWaitForTasksToCompleteOnShutdown(true);
        return executor;
    }

    /**
     * On shutdown, gives queued mails up to 20 seconds to go out. It runs after the web server stops taking requests
     * and before Redis and the database close, which the mails still need.
     */
    @Bean
    SmartLifecycle mailExecutorDrain(@Qualifier(MAIL_EXECUTOR) ThreadPoolTaskExecutor executor) {
        return new SmartLifecycle() {
            private volatile boolean running;

            @Override
            public void start() {
                running = true;
            }

            @Override
            public void stop() {
                executor.getThreadPoolExecutor().shutdown();
                try {
                    executor.getThreadPoolExecutor().awaitTermination(DRAIN_SECONDS, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                running = false;
            }

            @Override
            public boolean isRunning() {
                return running;
            }

            @Override
            public int getPhase() {
                return ExecutorConfigurationSupport.DEFAULT_PHASE;
            }
        };
    }
}
