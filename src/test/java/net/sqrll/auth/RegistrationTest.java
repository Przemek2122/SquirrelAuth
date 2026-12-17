package net.sqrll.auth;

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

import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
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

    @Autowired
    MockMvc mockMvc;
    @Autowired
    UserRepository users;
    @Autowired
    PasswordEncoder encoder;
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

    private String startAndReadCode(String email) throws Exception {
        mockMvc.perform(post("/api/auth/email/register_start").contextPath("/api")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("""
                                {"email": "%s"}
                                """.formatted(email)))
                .andExpect(status().isAccepted());

        var mail = ArgumentCaptor.forClass(SimpleMailMessage.class);
        verify(mailSender).send(mail.capture());
        var code = Pattern.compile("\\b\\d{6}\\b").matcher(mail.getValue().getText());
        assertThat(code.find()).as("the mail contains a 6-digit code").isTrue();
        return code.group();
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
