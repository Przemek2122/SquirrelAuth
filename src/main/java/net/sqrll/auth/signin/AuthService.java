package net.sqrll.auth.signin;

import net.sqrll.auth.security.LimitReachedException;
import net.sqrll.auth.security.RateLimitProperties;
import net.sqrll.auth.security.RateLimiter;
import net.sqrll.auth.signin.AuthCodeStore.Flow;
import net.sqrll.auth.signin.AuthCodeStore.Purpose;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.web.server.ResponseStatusException;

@Service
public class AuthService {
    private final UserRepository users;
    private final JavaMailSender mailSender;
    private final String from;
    private final PasswordEncoder encoder;
    private final AuthCodeStore codeStore;
    private final RateLimiter rateLimiter;
    private final RateLimitProperties limits;

    public AuthService(UserRepository users, JavaMailSender mailSender,
                       @Value("${app.mail.from}") String from, AuthCodeStore codeStore, PasswordEncoder encoder, RateLimiter rateLimiter,
                       RateLimitProperties limits) {
        this.users = users;
        this.mailSender = mailSender;
        this.from = from;
        this.codeStore = codeStore;
        this.encoder = encoder;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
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

    /** Returns the id of the started flow. */
    public String login(String clientAddress, String email) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login().window());
        }

        boolean mailExists = users.existsByEmail(normalizedMail);
        // Started for every email, so timing and Redis errors do not show the account exists
        Flow flow = codeStore.startFlow(Purpose.LOGIN, normalizedMail);

        if (mailExists) {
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

    public void verify_login(String clientAddress, String email, String code) {
        String normalizedMail = AppUser.normalizeEmail(email);

        if (rateLimiter.countAndCheckLoginVerifyIsLimitReached(clientAddress, normalizedMail))
        {
            throw new LimitReachedException(limits.login_verify().window());
        }

        // TODO: check the code and sign the user in; nothing is checked yet
    }

}