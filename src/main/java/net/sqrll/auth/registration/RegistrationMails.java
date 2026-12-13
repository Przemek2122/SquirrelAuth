package net.sqrll.auth.registration;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.stereotype.Component;

/** The two emails a sign-up can send: a link to the frontend page that sets the password, or a notice that the address already has an account. */
@Component
public class RegistrationMails {

    private static final Logger log = LoggerFactory.getLogger(RegistrationMails.class);

    private final JavaMailSender mailSender;
    private final String from;
    private final String setPasswordUrl;

    public RegistrationMails(JavaMailSender mailSender,
                             @Value("${app.mail.from}") String from,
                             @Value("${app.set-password-url}") String setPasswordUrl) {
        this.mailSender = mailSender;
        this.from = from;
        this.setPasswordUrl = setPasswordUrl;
    }

    public void sendSignUpLink(String email, String token) {
        // The token goes after #: browsers never send that part to any server, so it stays out of access logs
        String link = setPasswordUrl + "#token=" + token;
        send(email, "Finish creating your account", """
                Open this link to choose your password and finish creating your account:

                %s

                If you didn't sign up, ignore this email; no account is created unless you choose a password.""".formatted(link));
    }

    public void sendAlreadyRegistered(String email) {
        send(email, "You already have an account", """
                Someone tried to create an account with this email address, but you already have one.

                If it was you, just log in. If it wasn't, ignore this email; nothing has changed.""");
    }

    private void send(String to, String subject, String text) {
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(subject);
        message.setText(text);
        try {
            mailSender.send(message);
        } catch (MailException e) {
            // The mail exception's message lists the recipient; log a masked address and rethrow without it
            log.warn("Sending \"{}\" to {} failed: {}", subject, mask(to), causeChain(e));
            throw new IllegalStateException("Sending mail failed");
        }
    }

    /** "jane.doe@example.com" -> "j***@example.com". */
    private static String mask(String email) {
        int at = email.indexOf('@');
        return at <= 0 ? "***" : email.charAt(0) + "***" + email.substring(at);
    }

    private static String causeChain(Throwable e) {
        StringBuilder chain = new StringBuilder();
        for (Throwable cause = e; cause != null; cause = cause.getCause()) {
            chain.append(chain.isEmpty() ? "" : " <- ").append(cause.getClass().getSimpleName());
        }
        return chain.toString();
    }
}
