package net.sqrll.auth.user;

import net.sqrll.auth.ratelimit.RateLimiter;
import net.sqrll.auth.ratelimit.RateLimits;
import net.sqrll.auth.registration.PendingRegistrations;
import net.sqrll.auth.registration.RegistrationMails;
import org.hibernate.exception.ConstraintViolationException;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    /** Name of the unique constraint on users.email (see V1__create_users.sql). */
    private static final String EMAIL_CONSTRAINT = "users_email_key";

    private final UserRepository users;
    private final PasswordEncoder passwordEncoder;
    private final PendingRegistrations pending;
    private final RegistrationMails mails;
    private final RateLimiter rateLimiter;
    private final RateLimits limits;

    public UserService(UserRepository users, PasswordEncoder passwordEncoder, PendingRegistrations pending,
                       RegistrationMails mails, RateLimiter rateLimiter, RateLimits limits) {
        this.users = users;
        this.passwordEncoder = passwordEncoder;
        this.pending = pending;
        this.mails = mails;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
    }

    /**
     * Starts a sign-up by email. The caller learns nothing about the address: whether it already has an account,
     * or whether a mail was even sent (at most one per address per window, so nobody can flood an inbox), the
     * caller sees the same result. The owner of an existing account gets a notice instead of a link.
     */
    public void register(String email) {
        String normalized = AppUser.normalizeEmail(email);
        if (!rateLimiter.tryAcquire("register-email", normalized, limits.registerPerEmail())) {
            return;
        }
        try {
            if (users.existsByEmail(normalized)) {
                mails.sendAlreadyRegistered(normalized);
            } else {
                mails.sendSignUpLink(normalized, pending.add(normalized));
            }
        } catch (RuntimeException e) {
            // Nothing was sent, so don't use up this address's allowance: a retry may send again
            try {
                rateLimiter.release("register-email", normalized);
            } catch (RuntimeException releaseFailed) {
                e.addSuppressed(releaseFailed);
            }
            throw e;
        }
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
