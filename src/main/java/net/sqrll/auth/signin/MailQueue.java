package net.sqrll.auth.signin;

import net.sqrll.auth.security.RateLimiter;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.task.TaskRejectedException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.util.concurrent.Executor;

/**
 * Sends mails after the request has its answer, so neither the time of the mail server nor its errors reach the answer.
 * A mail that cannot be sent is only logged: one lost in a stopped instance is asked for again by the user.
 */
@Component
public class MailQueue {
    private static final Logger log = LoggerFactory.getLogger(MailQueue.class);

    private final JavaMailSender mailSender;
    private final RateLimiter rateLimiter;
    private final Executor executor;
    private final Duration slowWait;

    public MailQueue(JavaMailSender mailSender, RateLimiter rateLimiter, @Qualifier("background") Executor executor,
                     @Value("${app.mail.queue.slow-wait}") Duration slowWait) {
        this.mailSender = mailSender;
        this.rateLimiter = rateLimiter;
        this.executor = executor;
        this.slowWait = slowWait;
    }

    public void send(SimpleMailMessage message) {
        try {
            long queued = System.nanoTime();
            executor.execute(() -> sendNow(message, Duration.ofNanos(System.nanoTime() - queued)));
        } catch (TaskRejectedException e) {
            log.warn("A mail was dropped: the mail queue is full");
        }
    }

    private void sendNow(SimpleMailMessage message, Duration waited) {
        if (waited.compareTo(slowWait) > 0) {
            log.warn("A mail waited {} s in the queue: more than the slow wait of {} s", waited.toSeconds(), slowWait.toSeconds());
        }
        try {
            if (rateLimiter.countAndCheckMailSentIsLimitReached()) {
                log.warn("A mail was dropped: the limit of mails sent by the service is reached");
                return;
            }
            mailSender.send(message);
        } catch (RuntimeException e) {
            // Only its kind: the message of a mail error can hold the address
            log.warn("A mail could not be sent: {}", e.getClass().getSimpleName());
        }
    }
}
