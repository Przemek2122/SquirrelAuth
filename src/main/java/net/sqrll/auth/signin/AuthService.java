package net.sqrll.auth.signin;

import net.sqrll.auth.security.LimitReachedException;
import net.sqrll.auth.security.RateLimitProperties;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.signin.AuthCodeStore.Purpose;
import net.sqrll.auth.signin.TokenStore.Token;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.SimpleMailMessage;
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

    private final UserRepository users;
    private final JavaMailSender mailSender;
    private final String from;
    private final PasswordEncoder encoder;
    private final AuthCodeStore codeStore;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;
    private final AuthenticationProvider passwords;
    private final TokenStore tokens;

    public AuthService(UserRepository users, JavaMailSender mailSender,
                       @Value("${app.mail.from}") String from, AuthCodeStore codeStore, PasswordEncoder encoder, RateLimiter rateLimiter,
                       RateLimitProperties limits, AuthenticationProvider passwords, TokenStore tokens) {
        this.users = users;
        this.mailSender = mailSender;
        this.from = from;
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

        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(normalizedMail);
        message.setSubject("Create account");

        if (mailExists) {
            message.setText("Account already exists for this email. If you forgot your password, please use the password reset feature.");

            mailSender.send(message);
        } else {
            message.setText("Your code: " + flow.code() + "\n\n" + """
                Enter it to complete your registration.
                The code is valid for 10 minutes.
        
                If this wasn't you, ignore this email.
                """);

            mailSender.send(message);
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

        boolean passwordRight = isPasswordOfAccount(normalizedMail, password);
        // Started for every request, so the flow cookie and Redis errors do not show whether the password was right
        Flow flow = codeStore.startFlow(Purpose.LOGIN, passwordRight ? normalizedMail : NO_EMAIL);

        if (passwordRight) {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(normalizedMail);
            message.setSubject("Login");
            message.setText("Your code: " + flow.code() + "\n\n" + """
                Enter it to complete your login.
                The code is valid for 10 minutes.
        
                If this wasn't you, ignore this email.
                """);
            mailSender.send(message);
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
        boolean codeValid = codeStore.verifyCode(Purpose.LOGIN, flowId, normalizedMail, code) && user.isPresent();
        if (!codeValid) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
        }

        return tokens.create(user.get().getId(), user.get().getSessionGeneration());
    }

    /** Ends the session of the token, with all its tokens. */
    public void logout(String clientAddress, UUID userId, String token) {
        countLogout(clientAddress, userId);
        tokens.endSession(token);
    }

    /** Ends every session of the user. */
    public void logoutAll(String clientAddress, UUID userId) {
        countLogout(clientAddress, userId);
        users.endSessions(userId);
    }

    private void countLogout(String clientAddress, UUID userId) {
        if (rateLimiter.countAndCheckLogoutIsLimitReached(clientAddress, userId)) {
            throw new LimitReachedException(limits.logout().window());
        }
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
