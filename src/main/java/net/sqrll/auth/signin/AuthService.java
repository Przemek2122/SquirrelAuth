package net.sqrll.auth.signin;

import net.sqrll.auth.activity.Client;
import net.sqrll.auth.activity.SecurityEvent.Kind;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.security.LimitReachedException;
import net.sqrll.auth.security.RateLimitProperties;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.signin.AuthCodeStore.Purpose;
import net.sqrll.auth.signin.MailTexts.Mail;
import net.sqrll.auth.signin.TokenStore.Token;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;
import java.util.UUID;

@Service
public class AuthService {
    // No request has an empty email, so the code of a flow stored with it is never right
    private static final String NO_EMAIL = "";
    private static final int SAVE_ATTEMPTS = 3;

    private final UserRepository users;
    private final MailQueue mails;
    private final MailTexts mailTexts;
    private final PasswordEncoder encoder;
    private final AuthCodeStore codeStore;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;
    private final AuthenticationProvider passwords;
    private final TokenStore tokens;
    private final SecurityEvents events;

    public AuthService(UserRepository users, MailQueue mails, MailTexts mailTexts,
                       AuthCodeStore codeStore, PasswordEncoder encoder, RateLimiter rateLimiter,
                       RateLimitProperties limits, AuthenticationProvider passwords, TokenStore tokens,
                       SecurityEvents events) {
        this.users = users;
        this.mails = mails;
        this.mailTexts = mailTexts;
        this.codeStore = codeStore;
        this.encoder = encoder;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
        this.passwords = passwords;
        this.tokens = tokens;
        this.events = events;
    }

    /** Returns the id of the started flow. */
    public String register(String clientAddress, String email) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckRegisterIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.register().window());
        }
        countMail(clientAddress);

        boolean mailExists = users.existsByEmail(normalizedMail);
        // Started for every email, so timing and Redis errors do not show the account exists
        Flow flow = codeStore.startFlow(Purpose.REGISTER, normalizedMail);

        if (mailExists) {
            mails.send(mailTexts.message(Mail.REGISTER_ACCOUNT_EXISTS, normalizedMail));
        } else {
            mails.send(mailTexts.message(Mail.REGISTER_CODE, normalizedMail, flow.code()));
        }

        return flow.id();
    }

    /**
     * Makes the account when the code is right.
     *
     * @param name a name {@link net.sqrll.auth.user.UserName} accepts; null: a random one
     */
    public void verify_register(String clientAddress, String flowId, String email, String code, String password,
                                String password_repeat, String name) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckRegisterVerifyIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.register_verify().window());
        }

        if (!password.equals(password_repeat)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passwords do not match.");
        }

        boolean mailExists = users.existsByEmail(normalizedMail);
        // Checked for every email, so timing and Redis errors do not show the account exists
        boolean codeValid = codeStore.verifyCode(Purpose.REGISTER, flowId, normalizedMail, 0, code,
                flowEmail -> manyTries(flowEmail, clientAddress)) && !mailExists;
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        users.save(new AppUser(normalizedMail, encoder.encode(password), name));
    }

    /** Returns the id of the started flow. The code is mailed only when the password is the one of the account. */
    public String login(String clientAddress, String email, String password) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login().window());
        }
        countMail(clientAddress);

        // Read for every email, so timing does not show the account exists
        int generation = sessionGeneration(users.findByEmail(normalizedMail));
        boolean passwordRight = isPasswordOfAccount(normalizedMail, password);
        // Started for every request, so the flow cookie and Redis errors do not show whether the password was right
        Flow flow = codeStore.startFlow(Purpose.LOGIN, passwordRight ? normalizedMail : NO_EMAIL, generation);

        if (passwordRight) {
            mails.send(mailTexts.message(Mail.LOGIN_CODE, normalizedMail, flow.code()));
        }

        return flow.id();
    }

    /** Signs the user in: returns the token of a new session. */
    public Token verify_login(String clientAddress, String userAgent, String flowId, String email, String code) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginVerifyIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login_verify().window());
        }

        Optional<AppUser> user = users.findByEmail(normalizedMail).filter(AppUser::isEnabled);
        // Checked for every email, so timing and Redis errors do not show the account exists
        boolean codeValid = codeStore.verifyCode(Purpose.LOGIN, flowId, normalizedMail, sessionGeneration(user), code,
                flowEmail -> manyTries(flowEmail, clientAddress))
                && user.isPresent();
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        Token token = tokens.create(user.get().getId(), user.get().getSessionGeneration());
        events.record(user.get().getId(), Kind.SIGNED_IN, null, new Client(clientAddress, userAgent));
        return token;
    }

    /** Returns the id of the started flow. The code is mailed only when the email has an enabled account. */
    public String reset(String clientAddress, String email) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckResetIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.reset().window());
        }
        countMail(clientAddress);

        Optional<AppUser> user = users.findByEmail(normalizedMail).filter(AppUser::isEnabled);
        // Started for every email, so timing and Redis errors do not show the account exists
        Flow flow = codeStore.startFlow(Purpose.RESET, normalizedMail, sessionGeneration(user));

        // A mail either way, for the same reason
        if (user.isPresent()) {
            mails.send(mailTexts.message(Mail.RESET_CODE, normalizedMail, flow.code()));
        } else {
            mails.send(mailTexts.message(Mail.RESET_NO_ACCOUNT, normalizedMail));
        }

        return flow.id();
    }

    /** Sets the new password and ends every session of the user. Signs nobody in. */
    public void verify_reset(String clientAddress, String userAgent, String flowId, String email, String code, String password, String password_repeat) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckResetVerifyIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.reset_verify().window());
        }

        if (!password.equals(password_repeat)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passwords do not match.");
        }

        Optional<AppUser> user = users.findByEmail(normalizedMail).filter(AppUser::isEnabled);
        // Checked for every email, so timing and Redis errors do not show the account exists
        boolean codeValid = codeStore.verifyCode(Purpose.RESET, flowId, normalizedMail, sessionGeneration(user), code,
                flowEmail -> manyTries(flowEmail, clientAddress))
                && user.isPresent();
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        user.get().resetPassword(encoder.encode(password));
        try {
            users.saveAndFlush(user.get());
        } catch (OptimisticLockingFailureException e) {
            // The account was disabled, or its sessions were ended, since it was read: nothing is changed
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        events.record(user.get().getId(), Kind.PASSWORD_CHANGED, null, new Client(clientAddress, userAgent));
        mails.send(mailTexts.message(Mail.RESET_DONE, normalizedMail));
    }

    /** Ends the session of the token, with all its tokens. */
    public void logout(String clientAddress, UUID userId, String token) {
        countLogout(clientAddress, userId);
        tokens.endSession(token);
    }

    /** Ends every session of the user. */
    public void logoutAll(String clientAddress, String userAgent, UUID userId) {
        countLogout(clientAddress, userId);

        Integer generation = null;
        for (int attempt = 1; ; attempt++) {
            Optional<AppUser> user = users.findById(userId);
            // After a failed save: another request has ended the sessions already
            if (user.isEmpty() || (generation != null && user.get().getSessionGeneration() != generation)) {
                return;
            }
            generation = user.get().getSessionGeneration();
            user.get().endSessions();
            try {
                users.saveAndFlush(user.get());
                events.record(userId, Kind.LOGOUT_ALL, null, new Client(clientAddress, userAgent));
                return;
            } catch (OptimisticLockingFailureException e) {
                // The account was changed at the same moment: read it again
                if (attempt == SAVE_ATTEMPTS) {
                    throw e;
                }
            }
        }
    }

    // The flows of a login with a wrong password have no email: their tries are of nobody
    private void manyTries(String flowEmail, String clientAddress) {
        if (!flowEmail.equals(NO_EMAIL)) {
            events.manyCodeTries(flowEmail, clientAddress);
        }
    }

    private void countMail(String clientAddress) {
        if (rateLimiter.countAndCheckMailIsLimitReached(clientAddress)) {
            throw new LimitReachedException(limits.mail().window());
        }
    }

    private void countLogout(String clientAddress, UUID userId) {
        if (rateLimiter.countAndCheckLogoutIsLimitReached(clientAddress, userId)) {
            throw new LimitReachedException(limits.logout().window());
        }
    }

    // Of no account: 0, which a flow of no account is started with too
    private static int sessionGeneration(Optional<AppUser> user) {
        return user.map(AppUser::getSessionGeneration).orElse(0);
    }

    private boolean isPasswordOfAccount(String email, String password) {
        try {
            passwords.authenticate(UsernamePasswordAuthenticationToken.unauthenticated(email, password));
            return true;
        } catch (BadCredentialsException e) {
            return false;
        } catch (AuthenticationException e) {
            // Only its cause is kept: Spring Security answers 401 to any error that holds one of its own
            throw new IllegalStateException("The password could not be checked.", e.getCause());
        }
    }

}
