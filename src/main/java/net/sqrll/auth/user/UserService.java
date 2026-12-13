package net.sqrll.auth.user;

import net.sqrll.auth.ratelimit.RateLimiter;
import net.sqrll.auth.ratelimit.RateLimits;
import net.sqrll.auth.registration.MailExecutorConfig;
import net.sqrll.auth.registration.PendingRegistrations;
import net.sqrll.auth.registration.RegistrationMails;
import org.hibernate.exception.ConstraintViolationException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.task.TaskExecutor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    private static final Logger log = LoggerFactory.getLogger(UserService.class);

    /** Name of the unique constraint on users.email (see V1__create_users.sql). */
    private static final String EMAIL_CONSTRAINT = "users_email_key";

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final PendingRegistrations pending;
    private final RegistrationMails mails;
    private final RateLimiter rateLimiter;
    private final RateLimits limits;
    private final TaskExecutor mailExecutor;

    public UserService(UserRepository users, PasswordEncoder passwordEncoder, PendingRegistrations pending,
                       RegistrationMails mails, RateLimiter rateLimiter, RateLimits limits,
                       @Qualifier(MailExecutorConfig.MAIL_EXECUTOR) TaskExecutor mailExecutor) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.pending = pending;
        this.mails = mails;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
        this.mailExecutor = mailExecutor;
    }

    /**
     * Starts a sign-up by email. The caller learns nothing about the address: whether it already has an account,
     * or whether a mail was even sent (at most one per address per window, so nobody can flood an inbox), the
     * caller sees the same result. The owner of an existing account gets a notice instead of a link.
     * The account lookup and the mail run in the background, so every answer takes the same short time, whatever the
     * address, and a slow mail server doesn't hold up requests. On shutdown queued mails get 20 seconds; mails still
     * waiting after that, or on a crash, are lost, and the person can sign up again once the per-email window has passed.
     */
    public void register(String email) {
        String normalized = AppUser.normalizeEmail(email);
        // Always asks Redis (no local shortcut), so a limited address answers no faster than a fresh one
        if (!rateLimiter.tryAcquireInRedis("register-email", normalized, limits.registerPerEmail())) {
            return;
        }
        try {
            mailExecutor.execute(() -> {
                try {
                    sendRegistrationMail(normalized);
                } catch (RuntimeException e) {
                    releaseEmailLimit(normalized);
                    // Class names only: exception messages may contain the address
                    log.warn("Sign-up mail not sent: {}", causeChain(e));
                }
            });
        } catch (RuntimeException e) {
            // The queue is full: nothing will be sent. The caller still gets the usual answer, so a full queue
            // can't be used to tell limited addresses from fresh ones; the person can sign up again.
            releaseEmailLimit(normalized);
            log.warn("Sign-up mail queue full, mail not sent: {}", causeChain(e));
        }
    }

    private void sendRegistrationMail(String email) {
        if (users.existsByEmail(email)) {
            mails.sendAlreadyRegistered(email);
        } else {
            mails.sendSignUpLink(email, pending.add(email));
        }
    }

    /** Nothing was sent, so don't use up this address's allowance: a retry may send again. */
    private void releaseEmailLimit(String email) {
        try {
            rateLimiter.release("register-email", email);
        } catch (RuntimeException e) {
            log.warn("Releasing the sign-up limit failed, the address stays limited until its window ends: {}",
                    causeChain(e));
        }
    }

    private static String causeChain(Throwable e) {
        StringBuilder chain = new StringBuilder();
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            chain.append(chain.isEmpty() ? "" : " <- ").append(cause.getClass().getSimpleName());
        }
        return chain.toString();
    }

    /**
     * Creates the account for an emailed link with the password chosen by whoever opened it, i.e. the mailbox owner.
     * The link is removed only after the account exists, so a failed insert (e.g. the database is briefly down) leaves
     * it usable for a retry; two submits at once still give one account, because the email is unique.
     * Not @Transactional on purpose: a duplicate-key failure (the address got an account meanwhile through another
     * link) can then be swallowed without leaving a rollback-only transaction behind.
     */
    public SetPasswordResult setPassword(String token, String rawPassword) {
        return pending.find(token).map(email -> {
            SetPasswordResult result;
            try {
                users.saveAndFlush(new AppUser(email, passwordEncoder.encode(rawPassword)));
                result = SetPasswordResult.CREATED;
            } catch (DataIntegrityViolationException e) {
                if (!isDuplicateEmail(e)) {
                    throw e;
                }
                result = SetPasswordResult.ALREADY_EXISTS;
            }
            pending.remove(token);
            return result;
        }).orElse(SetPasswordResult.INVALID_LINK);
    }

    public enum SetPasswordResult { CREATED, ALREADY_EXISTS, INVALID_LINK }

    private static boolean isDuplicateEmail(DataIntegrityViolationException e) {
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            if (cause instanceof ConstraintViolationException violation) {
                return EMAIL_CONSTRAINT.equalsIgnoreCase(violation.getConstraintName());
            }
        }
        return false;
    }
}
