package net.sqrll.auth.signin;

import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Service;

@Service
public class AuthService {
    private final UserRepository users;
    private final JavaMailSender mailSender;
    private final String from;
    private final AuthCodeStore codeStore;

    public AuthService(UserRepository users, JavaMailSender mailSender,
                       @Value("${app.mail.from}") String from, AuthCodeStore codeStore) {
        this.users = users;
        this.mailSender = mailSender;
        this.from = from;
        this.codeStore = codeStore;
    }

    public void register(String email) {
        String normalized = AppUser.normalizeEmail(email);
        boolean exists = users.existsByEmail(normalized);

        if (exists) {


        } else {
            String code = codeStore.generateSignInCode(normalized);

            SimpleMailMessage message = new SimpleMailMessage();
            message.setFrom(from);
            message.setTo(normalized);
            message.setSubject("Create account");
            message.setText("TODO: link");
            mailSender.send(message);
        }
    }

    public boolean verify_register(String email, String code) {
        String normalized = AppUser.normalizeEmail(email);
        boolean exists = users.existsByEmail(normalized);

        if (exists) {
            boolean valid = codeStore.verifySignInCode(normalized, code);
            if (valid) {
                // Handle successful verification



                return true;
            }
        }

        return false;
    }

    public void login(String email) {
        String normalized = AppUser.normalizeEmail(email);
        boolean exists = users.existsByEmail(normalized);

        var message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(normalized);
        message.setSubject(exists ? "Sign in" : "Create account");
        message.setText("TODO: link");
        mailSender.send(message);
    }

    public void verify_login(String email, String code) {
        String normalized = AppUser.normalizeEmail(email);
        boolean exists = users.existsByEmail(normalized);

    }

}