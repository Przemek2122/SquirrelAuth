package net.sqrll.auth;

import net.sqrll.auth.signin.MailTexts;
import net.sqrll.auth.signin.MailTexts.Mail;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.springframework.core.io.DefaultResourceLoader;
import org.springframework.mail.SimpleMailMessage;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MailTextsTest {
    private static final String FROM = "no-reply@example.com";
    private static final String FRONTEND_URL = "https://example.com";

    @TempDir
    Path folder;

    @Test
    void builtInTextsCarryTheCodeAndTheFrontendAddress() {
        MailTexts texts = new MailTexts(new DefaultResourceLoader(), "classpath:/mail/", FROM, FRONTEND_URL);

        SimpleMailMessage message = texts.message(Mail.LOGIN_CODE, "user@example.com", "ABC123");

        assertThat(message.getFrom()).isEqualTo(FROM);
        assertThat(message.getTo()).containsExactly("user@example.com");
        assertThat(message.getSubject()).isEqualTo("Login");
        assertThat(message.getText()).contains(FRONTEND_URL + "/#code=ABC123\n", "Your code: 'ABC123'.").doesNotContain("{");
    }

    @Test
    void slashAtTheEndOfTheFrontendAddressIsNotDoubled() {
        MailTexts texts = new MailTexts(new DefaultResourceLoader(), "classpath:/mail/", FROM, FRONTEND_URL + "/");

        assertThat(texts.message(Mail.REGISTER_CODE, "user@example.com", "ABC123").getText())
                .contains(FRONTEND_URL + "/register.html#code=ABC123\n");
    }

    @Test
    void textsComeFromTheConfiguredFolder() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("register-code.txt"), "\uFEFFWelcome\r\n\r\n100% yours: {code} at {frontend-url}\r\n");

        SimpleMailMessage message = texts().message(Mail.REGISTER_CODE, "user@example.com", "ABC123");

        assertThat(message.getSubject()).isEqualTo("Welcome");
        assertThat(message.getText()).isEqualTo("100% yours: ABC123 at " + FRONTEND_URL + "\n");
    }

    @Test
    void missingFileStopsTheStart() throws IOException {
        writeAll();
        Files.delete(folder.resolve("login-code.txt"));

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("login-code.txt");
    }

    @Test
    void codeMailWithoutTheCodeStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("login-code.txt"), "Login\n\nNo code here\n");

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("must contain {code}");
    }

    @Test
    void accountExistsMailWithACodeStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("register-account-exists.txt"), "Create account\n\nYour code: {code}\n");

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("must not contain {code}");
    }

    @Test
    void fileWithoutASubjectStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("login-code.txt"), "Your code: {code}\n");

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("subject");
    }

    @Test
    void placeholderInTheSubjectStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("login-code.txt"), "Your code {code}\n\nYour code: {code}\n");

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("subject");
    }

    @Test
    void misspelledPlaceholderStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("login-code.txt"), "Login\n\nYour code: {code} at {frontend_url}\n");
        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("has a {");

        Files.writeString(folder.resolve("login-code.txt"), "Login\n\nYour code: {code} or { code }\n");
        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("has a {");
    }

    @Test
    void fileWithoutABodyStopsTheStart() throws IOException {
        writeAll();
        Files.writeString(folder.resolve("register-account-exists.txt"), "Create account\n\n");

        assertThatThrownBy(this::texts).isInstanceOf(IllegalStateException.class).hasMessageContaining("no body");
    }

    @Test
    void codeIsGivenExactlyWhenTheMailHasOne() throws IOException {
        writeAll();
        MailTexts texts = texts();

        assertThatThrownBy(() -> texts.message(Mail.LOGIN_CODE, "user@example.com"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> texts.message(Mail.REGISTER_ACCOUNT_EXISTS, "user@example.com", "ABC123"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private MailTexts texts() {
        return new MailTexts(new DefaultResourceLoader(), folder.toUri().toString(), FROM, FRONTEND_URL);
    }

    private void writeAll() throws IOException {
        Files.writeString(folder.resolve("register-code.txt"), "Create account\n\nYour code: {code}\n");
        Files.writeString(folder.resolve("register-account-exists.txt"), "Create account\n\nAccount exists\n");
        Files.writeString(folder.resolve("login-code.txt"), "Login\n\nYour code: {code}\n");
        Files.writeString(folder.resolve("reset-code.txt"), "Reset password\n\nYour code: {code}\n");
        Files.writeString(folder.resolve("reset-no-account.txt"), "Reset password\n\nNo account\n");
        Files.writeString(folder.resolve("reset-done.txt"), "Password changed\n\nChanged\n");
        Files.writeString(folder.resolve("oidc-joined.txt"), "New sign-in\n\nJoined {provider}\n");
        Files.writeString(folder.resolve("session-copied.txt"), "A session was ended\n\nCopied\n");
    }
}
