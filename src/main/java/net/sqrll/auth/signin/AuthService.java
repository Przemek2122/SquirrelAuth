package net.sqrll.auth.signin;

import net.sqrll.auth.security.LimitReachedException;
import net.sqrll.auth.security.RateLimitProperties;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.signin.AuthCodeStore.Purpose;
import net.sqrll.auth.signin.MailTexts.Mail;
import net.sqrll.auth.signin.TokenStore.Token;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.http.HttpStatus;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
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
    private static final Logger log = LoggerFactory.getLogger(AuthService.class);

    private final UserRepository users;
    private final JavaMailSender mailSender;
    private final MailTexts mailTexts;
    private final PasswordEncoder encoder;
    private final AuthCodeStore codeStore;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;
    private final AuthenticationProvider passwords;
    private final TokenStore tokens;

    public AuthService(UserRepository users, JavaMailSender mailSender, MailTexts mailTexts,
                       AuthCodeStore codeStore, PasswordEncoder encoder, RateLimiter rateLimiter,
                       RateLimitProperties limits, AuthenticationProvider passwords, TokenStore tokens) {
        this.users = users;
        this.mailSender = mailSender;
        this.mailTexts = mailTexts;
        this.codeStore = codeStore;
        this.encoder = encoder;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
        this.passwords = passwords;
        this.tokens = tokens;
    }

    /** Returns the id of the started flow. */
    public String register(String clientAddress, String email) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckRegisterIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.register().window());
        }

        boolean mailExists = users.existsByEmail(normalizedMail);
        // Started for every email, so timing and Redis errors do not show the account exists
        Flow flow = codeStore.startFlow(Purpose.REGISTER, normalizedMail);

        if (mailExists) {
            mailSender.send(mailTexts.message(Mail.REGISTER_ACCOUNT_EXISTS, normalizedMail));
        } else {
            mailSender.send(mailTexts.message(Mail.REGISTER_CODE, normalizedMail, flow.code()));
        }

        return flow.id();
    }

    public void verify_register(String clientAddress, String flowId, String email, String code, String password, String password_repeat) {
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
        boolean codeValid = codeStore.verifyCode(Purpose.REGISTER, flowId, normalizedMail, code) && !mailExists;
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        users.save(new AppUser(normalizedMail, encoder.encode(password)));
    }

    /** Returns the id of the started flow. The code is mailed only when the password is the one of the account. */
    public String login(String clientAddress, String email, String password) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login().window());
        }

        // Read for every email, so timing does not show the account exists
        int generation = sessionGeneration(users.findByEmail(normalizedMail));
        boolean passwordRight = isPasswordOfAccount(normalizedMail, password);
        // Started for every request, so the flow cookie and Redis errors do not show whether the password was right
        Flow flow = codeStore.startFlow(Purpose.LOGIN, passwordRight ? normalizedMail : NO_EMAIL, generation);

        if (passwordRight) {
            mailSender.send(mailTexts.message(Mail.LOGIN_CODE, normalizedMail, flow.code()));
        }

        return flow.id();
    }

    /** Signs the user in: returns the token of a new session. */
    public Token verify_login(String clientAddress, String flowId, String email, String code) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginVerifyIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login_verify().window());
        }

        Optional<AppUser> user = users.findByEmail(normalizedMail).filter(AppUser::isEnabled);
        // Checked for every email, so timing and Redis errors do not show the account exists
        boolean codeValid = codeStore.verifyCode(Purpose.LOGIN, flowId, normalizedMail, sessionGeneration(user), code)
                && user.isPresent();
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        return tokens.create(user.get().getId(), user.get().getSessionGeneration());
    }

    /** Returns the id of the started flow. The code is mailed only when the email has an enabled account. */
    public String reset(String clientAddress, String email) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckResetIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.reset().window());
        }

        Optional<AppUser> user = users.findByEmail(normalizedMail).filter(AppUser::isEnabled);
        // Started for every email, so timing and Redis errors do not show the account exists
        Flow flow = codeStore.startFlow(Purpose.RESET, normalizedMail, sessionGeneration(user));

        // A mail either way, for the same reason
        if (user.isPresent()) {
            mailSender.send(mailTexts.message(Mail.RESET_CODE, normalizedMail, flow.code()));
        } else {
            mailSender.send(mailTexts.message(Mail.RESET_NO_ACCOUNT, normalizedMail));
        }

        return flow.id();
    }

    /** Sets the new password and ends every session of the user. Signs nobody in. */
    public void verify_reset(String clientAddress, String flowId, String email, String code, String password, String password_repeat) {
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
        boolean codeValid = codeStore.verifyCode(Purpose.RESET, flowId, normalizedMail, sessionGeneration(user), code)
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

        try {
            mailSender.send(mailTexts.message(Mail.RESET_DONE, normalizedMail));
        } catch (MailException e) {
            // The password is changed already: an error answer would say it is not
            // Only its kind: the message of a mail error can hold the address
            log.warn("The mail about a changed password could not be sent: {}", e.getClass().getSimpleName());
        }
    }

    /** Ends the session of the token, with all its tokens. */
    public void logout(String clientAddress, UUID userId, String token) {
        countLogout(clientAddress, userId);
        tokens.endSession(token);
    }

    /** Ends every session of the user. */
    public void logoutAll(String clientAddress, UUID userId) {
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
                return;
            } catch (OptimisticLockingFailureException e) {
                // The account was changed at the same moment: read it again
                if (attempt == SAVE_ATTEMPTS) {
                    throw e;
                }
            }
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
