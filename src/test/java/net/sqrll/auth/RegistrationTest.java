package net.sqrll.auth;

import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.user.AppUser;
import net.sqrll.auth.user.UserRepository;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.context.annotation.Import;
import org.springframework.http.MediaType;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.validation.FieldError;
import org.springframework.web.bind.MethodArgumentNotValidException;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

import static net.sqrll.auth.signin.AuthCodeStore.Purpose.REGISTER;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// Each test uses its own email, because the tests share one database
@SpringBootTest
@AutoConfigureMockMvc
@Import(TestcontainersConfiguration.class)
class RegistrationTest {
    private static final String PASSWORD = "correct-horse-battery";
    // 256 characters in a valid form: one over the limit, so only the length limit rejects it
    private static final String LONG_EMAIL = "a".repeat(64) + "@" + ("b".repeat(59) + ".").repeat(3) + "example.com";

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
    @Autowired
    AuthCodeStore codes;
    @MockitoBean
    JavaMailSender mailSender;

    @Test
    void correctCodeCreatesAccount() throws Exception {
        String code = startAndReadCode("good-code@example.com");

        finish("good-code@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        var user = users.findByEmail("good-code@example.com").orElseThrow();
        assertThat(encoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
    }

    @Test
    void wrongCodeCreatesNoAccount() throws Exception {
        String code = startAndReadCode("wrong-code@example.com");

        finish("wrong-code@example.com", differentFrom(code), PASSWORD, PASSWORD).andExpect(status().isBadRequest());

        assertThat(users.existsByEmail("wrong-code@example.com")).isFalse();
    }

    @Test
    void mistypedPasswordDoesNotUseUpTheCode() throws Exception {
        String code = startAndReadCode("mistyped@example.com");

        finish("mistyped@example.com", code, PASSWORD, "something-else").andExpect(status().isBadRequest());
        assertThat(users.existsByEmail("mistyped@example.com")).isFalse();

        finish("mistyped@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());
    }

    // The same status and body as for an email without an account, so it doesn't reveal that the account exists
    @Test
    void wrongCodeForExistingAccountIsRejectedToo() throws Exception {
        String code = startAndReadCode("existing@example.com");
        finish("existing@example.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        String wrongCode = differentFrom(code);
        String answerForNewEmail = finish("no-account@example.com", wrongCode, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("existing@example.com", wrongCode, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));
    }

    // register_start stores a code for an existing account too, so such an account can have a valid one
    @Test
    void correctCodeForExistingAccountIsRejectedToo() throws Exception {
        users.save(new AppUser("code-existing@example.com", encoder.encode(PASSWORD)));
        String code = codes.generateSignInCode(REGISTER, "code-existing@example.com");

        String answerForNewEmail = finish("code-new@example.com", code, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("code-existing@example.com", code, PASSWORD, PASSWORD)
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));

        // Used up, so the request did check this code
        assertThat(codes.verifySignInCode(REGISTER, "code-existing@example.com", code)).isFalse();
    }

    @Test
    void loginCodeCannotFinishARegistration() throws Exception {
        users.save(new AppUser("login-code@example.com", encoder.encode(PASSWORD)));
        mockMvc.perform(post("/api/auth/email/login_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "login-code@example.com", "password": "%s"}
                        """.formatted(PASSWORD)))
                .andExpect(status().isAccepted());
        String loginCode = readMailedCode();

        finish("login-code@example.com", loginCode, "another-password", "another-password")
                .andExpect(status().isBadRequest());

        var user = users.findByEmail("login-code@example.com").orElseThrow();
        assertThat(encoder.matches(PASSWORD, user.getPasswordHash())).isTrue();
    }

    @Test
    void startAnswersTheSameForNewAndExistingEmail() throws Exception {
        users.save(new AppUser("has-account@example.com", encoder.encode(PASSWORD)));

        String answerForNewEmail = start("never-seen@example.com")
                .andExpect(status().isAccepted())
                .andReturn().getResponse().getContentAsString();
        start("has-account@example.com")
                .andExpect(status().isAccepted())
                .andExpect(content().string(answerForNewEmail));
    }

    @Test
    void mismatchedPasswordsGetTheSameAnswerForNewAndExistingEmail() throws Exception {
        users.save(new AppUser("mismatch-existing@example.com", encoder.encode(PASSWORD)));

        String answerForNewEmail = finish("mismatch-new@example.com", "000000", PASSWORD, "something-else")
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        finish("mismatch-existing@example.com", "000000", PASSWORD, "something-else")
                .andExpect(status().isBadRequest())
                .andExpect(content().string(answerForNewEmail));
    }

    @Test
    void emailIsLowercasedBeforeUse() throws Exception {
        String code = startAndReadCode("Mixed-Case@Example.com");

        finish("mixed-case@EXAMPLE.com", code, PASSWORD, PASSWORD).andExpect(status().isCreated());

        assertThat(users.existsByEmail("mixed-case@example.com")).isTrue();
    }

    @Test
    void mailForExistingAccountHasNoCode() throws Exception {
        users.save(new AppUser("no-code-mail@example.com", encoder.encode(PASSWORD)));

        start("no-code-mail@example.com").andExpect(status().isAccepted());

        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        assertThat(mail.getValue().getTo()).containsExactly("no-code-mail@example.com");
        assertThat(mail.getValue().getText()).doesNotContain("Your code:");
    }

    @Test
    void startRejectsInvalidEmail() throws Exception {
        expectInvalid(start("not-an-email"), "email", "Email");
        expectInvalid(start(""), "email", "NotBlank");
        expectInvalid(start(LONG_EMAIL), "email", "Size");
    }

    @Test
    void finishRejectsFieldsOutsideTheirLimits() throws Exception {
        String tooLong = "x".repeat(256);

        expectInvalid(finish("not-an-email", "000000", PASSWORD, PASSWORD), "email", "Email");
        expectInvalid(finish(LONG_EMAIL, "000000", PASSWORD, PASSWORD), "email", "Size");
        expectInvalid(finish("limits@example.com", "00000", PASSWORD, PASSWORD), "code", "Size");
        expectInvalid(finish("limits@example.com", "0000000", PASSWORD, PASSWORD), "code", "Size");
        expectInvalid(finish("limits@example.com", "000000", "12345", PASSWORD), "password", "Size");
        expectInvalid(finish("limits@example.com", "000000", tooLong, PASSWORD), "password", "Size");
        expectInvalid(finish("limits@example.com", "000000", PASSWORD, "12345"), "password_repeat", "Size");
        expectInvalid(finish("limits@example.com", "000000", PASSWORD, tooLong), "password_repeat", "Size");
        for (String field : List.of("email", "code", "password", "password_repeat")) {
            expectInvalid(finishWithout(field), field, "NotBlank");
        }
    }

    private ResultActions finishWithout(String missing) throws Exception {
        var fields = new HashMap<>(Map.of(
                "email", "limits@example.com", "code", "000000", "password", PASSWORD, "password_repeat", PASSWORD));
        fields.remove(missing);
        String body = fields.entrySet().stream()
                .map(field -> "\"%s\": \"%s\"".formatted(field.getKey(), field.getValue()))
                .collect(Collectors.joining(", ", "{", "}"));
        return mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content(body));
    }

    // Names the field and the rule, so a 400 from the service or from another rule does not count
    private static void expectInvalid(ResultActions result, String field, String rule) throws Exception {
        result.andExpect(status().isBadRequest()).andExpect(answer -> {
            assertThat(answer.getResolvedException()).isInstanceOf(MethodArgumentNotValidException.class);
            var errors = ((MethodArgumentNotValidException) answer.getResolvedException()).getFieldErrors();
            assertThat(errors).extracting(FieldError::getField, FieldError::getCode).containsExactly(tuple(field, rule));
        });
    }

    private ResultActions start(String email) throws Exception {
        return mockMvc.perform(post("/api/auth/email/register_start").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s"}
                        """.formatted(email)));
    }

    private String startAndReadCode(String email) throws Exception {
        start(email).andExpect(status().isAccepted());
        return readMailedCode();
    }

    private String readMailedCode() {
        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("Your code: ([A-Z0-9]{6})\\b").matcher(mail.getValue().getText());
        assertThat(code.find()).as("the mail contains a 6-character code").isTrue();
        return code.group(1);
    }

    private ResultActions finish(String email, String code, String password, String repeated) throws Exception {
        return mockMvc.perform(post("/api/auth/email/register_finish").contextPath("/api")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                        {"email": "%s", "code": "%s", "password": "%s", "password_repeat": "%s"}
                        """.formatted(email, code, password, repeated)));
    }

    private static String differentFrom(String code) {
        return code.equals("000000") ? "000001" : "000000";
    }
}
