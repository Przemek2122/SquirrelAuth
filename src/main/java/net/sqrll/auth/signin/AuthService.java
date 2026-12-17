package net.sqrll.auth.signin;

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

    public AuthService(UserRepository users, JavaMailSender mailSender,
                       @Value("${app.mail.from}") String from, AuthCodeStore codeStore, PasswordEncoder encoder) {
        this.users = users;
        this.mailSender = mailSender;
        this.from = from;
        this.codeStore = codeStore;
        this.encoder = encoder;
    }

    public void register(String email) {
        String normalizedMail = AppUser.normalizeEmail(email);
        boolean mailExists = users.existsByEmail(normalizedMail);

        if (mailExists) {
            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(normalizedMail);
            message.setSubject("Create account");
            message.setText("Account already exists for this email. If you forgot your password, please use the password reset feature.");
            mailSender.send(message);
        } else {
            String code = codeStore.generateSignInCode(normalizedMail);

            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(normalizedMail);
            message.setSubject("Create account");
            message.setText("""
                Your code: %s
        
                Enter it to complete your registration.
                The code is valid for 10 minutes.
        
                If this wasn't you, ignore this email.
                """.formatted(code));
            mailSender.send(message);
        }
    }

    public void verify_register(String email, String code, String password, String password_repeat) {
        String normalizedMail = AppUser.normalizeEmail(email);
        boolean mailExists = users.existsByEmail(normalizedMail);

        if (!mailExists) {
            boolean passwordsMatch = password.equals(password_repeat);
            if (passwordsMatch) {
                boolean codeValid = codeStore.verifySignInCode(normalizedMail, code);
                if (codeValid) {
                    // Create the user account
                    users.save(new AppUser(normalizedMail, encoder.encode(password)));
                } else {
                    throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Code is invalid or expired.");
                }
            } else {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Passwords do not match.");
            }
        }
    }

    public void login(String email) {
        String normalizedMail = AppUser.normalizeEmail(email);
        boolean mailExists = users.existsByEmail(normalizedMail);

        if (mailExists) {
            String code = codeStore.generateSignInCode(normalizedMail);

            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(normalizedMail);
            message.setSubject("Login");
            message.setText("""
                Your code: %s
        
                Enter it to complete your login.
                The code is valid for 10 minutes.
        
                If this wasn't you, ignore this email.
                """.formatted(code));
            mailSender.send(message);
        }
    }

    public void verify_login(String email, String code) {
        String normalizedMail = AppUser.normalizeEmail(email);
        boolean mailExists = users.existsByEmail(normalizedMail);
    }

}