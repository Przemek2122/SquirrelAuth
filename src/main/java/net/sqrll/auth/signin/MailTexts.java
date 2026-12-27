package net.sqrll.auth.signin;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.EnumMap;
import java.util.Map;

/** The mails of the service. Each text is a file: the subject, an empty line, then the body. */
@Component
public class MailTexts {
    private static final String CODE = "{code}";
    private static final String FRONTEND_URL = "{frontend-url}";

    public enum Mail {
        REGISTER_CODE("register-code.txt", true),
        REGISTER_ACCOUNT_EXISTS("register-account-exists.txt", false),
        LOGIN_CODE("login-code.txt", true),
        RESET_CODE("reset-code.txt", true),
        RESET_NO_ACCOUNT("reset-no-account.txt", false),
        RESET_DONE("reset-done.txt", false);

        private final String file;
        private final boolean hasCode;

        Mail(String file, boolean hasCode) {
            this.file = file;
            this.hasCode = hasCode;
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
            texts.put(mail, read(resources.getResource(location), location, mail.hasCode, frontend));
        }
    }

    private static Text read(Resource resource, String location, boolean hasCode, String frontendUrl) {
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
        if (body.contains(CODE) != hasCode) {
            throw new IllegalStateException("Mail text " + location + (hasCode ? " must contain " : " must not contain ") + CODE);
        }
        if (body.replace(CODE, "").replace(FRONTEND_URL, "").contains("{")) {
            throw new IllegalStateException("Mail text " + location + " has a { that is not " + CODE + " or " + FRONTEND_URL);
        }
        return new Text(subject.strip(), body.replace(FRONTEND_URL, frontendUrl));
    }

    public SimpleMailMessage message(Mail mail, String to) {
        return message(mail, to, "");
    }

    public SimpleMailMessage message(Mail mail, String to, String code) {
        if (mail.hasCode == code.isEmpty()) {
            throw new IllegalArgumentException(mail + (mail.hasCode ? " needs a code" : " takes no code"));
        }
        Text text = texts.get(mail);
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(to);
        message.setSubject(text.subject);
        message.setText(text.body.replace(CODE, code));
        return message;
    }
}
