package net.sqrll.auth.signin;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;

/** The mails of the service. Each text is a file: the subject, an empty line, then the body. */
@Component
public class MailTexts {
    private static final String CODE = "{code}";
    private static final String PROVIDER = "{provider}";
    private static final String FRONTEND_URL = "{frontend-url}";

    public enum Mail {
        REGISTER_CODE("register-code.txt", CODE),
        REGISTER_ACCOUNT_EXISTS("register-account-exists.txt", null),
        LOGIN_CODE("login-code.txt", CODE),
        RESET_CODE("reset-code.txt", CODE),
        RESET_NO_ACCOUNT("reset-no-account.txt", null),
        RESET_DONE("reset-done.txt", null),
        OIDC_JOINED("oidc-joined.txt", PROVIDER),
        SESSION_COPIED("session-copied.txt", null);

        private final String file;
        /** What the mail fills in besides the frontend address: {code}, {provider}, or null for nothing. */
        private final String placeholder;

        Mail(String file, String placeholder) {
            this.file = file;
            this.placeholder = placeholder;
        }
    }

    private record Text(String subject, String body) {
    }

    private final String from;
    private final Map<Mail, Text> texts = new EnumMap<>(Mail.class);

    // Every file is read and checked here, so a broken one stops the start instead of failing one kind of request
    public MailTexts(ResourceLoader resources, @Value("${app.mail.templates}") String folder,
                     @Value("${app.mail.from}") String from, @Value("${app.mail.frontend-url}") String frontendUrl) {
        this.from = from;
        // The texts add the page after the address, so a / at its end would double
        String frontend = frontendUrl.endsWith("/") ? frontendUrl.substring(0, frontendUrl.length() - 1) : frontendUrl;
        for (Mail mail : Mail.values()) {
            String location = (folder.endsWith("/") ? folder : folder + "/") + mail.file;
            texts.put(mail, read(resources.getResource(location), location, mail.placeholder, frontend));
        }
    }

    private static Text read(Resource resource, String location, String placeholder, String frontendUrl) {
        String content;
        try {
            content = resource.getContentAsString(StandardCharsets.UTF_8).replace("\r\n", "\n");
            // Some editors start a file with this invisible mark; it would end up in the subject
            content = content.startsWith("\uFEFF") ? content.substring(1) : content;
        } catch (IOException e) {
            throw new IllegalStateException("Mail text " + location
                    + " cannot be read. A folder on the disk needs file: in front, e.g. file:/mail/", e);
        }

        int subjectEnd = content.indexOf("\n\n");
        String subject = subjectEnd < 0 ? "" : content.substring(0, subjectEnd);
        if (subject.isBlank() || subject.contains("\n")) {
            throw new IllegalStateException("Mail text " + location + " must start with a subject line and an empty line");
        }

        if (subject.contains("{")) {
            throw new IllegalStateException("Mail text " + location + " must not have { in its subject");
        }

        String body = content.substring(subjectEnd + 2);
        if (body.isBlank()) {
            throw new IllegalStateException("Mail text " + location + " has no body");
        }
        if (placeholder != null && !body.contains(placeholder)) {
            throw new IllegalStateException("Mail text " + location + " must contain " + placeholder);
        }
        for (String other : List.of(CODE, PROVIDER)) {
            if (!other.equals(placeholder) && body.contains(other)) {
                throw new IllegalStateException("Mail text " + location + " must not contain " + other);
            }
        }
        String filled = placeholder == null ? body : body.replace(placeholder, "");
        if (filled.replace(FRONTEND_URL, "").contains("{")) {
            throw new IllegalStateException("Mail text " + location + " has a { that is not "
                    + (placeholder == null ? "" : placeholder + " or ") + FRONTEND_URL);
        }
        return new Text(subject.strip(), body.replace(FRONTEND_URL, frontendUrl));
    }

    public SimpleMailMessage message(Mail mail, String to) {
        return message(mail, to, "");
    }

    /** value: the code or the provider name the mail fills in; empty for a mail that fills in nothing. */
    public SimpleMailMessage message(Mail mail, String to, String value) {
        if ((mail.placeholder != null) == value.isEmpty()) {
            throw new IllegalArgumentException(mail + (mail.placeholder != null ? " needs " + mail.placeholder : " takes no value"));
        }
        Text text = texts.get(mail);
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(text.subject);
        message.setText(mail.placeholder == null ? text.body : text.body.replace(mail.placeholder, value));
        return message;
    }
}
