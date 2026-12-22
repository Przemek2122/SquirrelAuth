package net.sqrll.auth.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.signin.AuthService;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.web.bind.annotation.*;

import java.time.Duration;

@RestController
@RequestMapping("/auth")
public class AuthController {
    // __Host- makes the browser refuse this cookie when another subdomain tries to set it
    private static final String REGISTER_FLOW = "__Host-register_flow";
    private static final String LOGIN_FLOW = "__Host-login_flow";

    private final AuthService signInService;

    public AuthController(AuthService signInService) {
        this.signInService = signInService;
    }

    /** Start registering - mail only */
    @PostMapping("/email/register_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void finishEmailRegister(@Valid @RequestBody RegisterStartRequest request, HttpServletRequest httpRequest,
                                    HttpServletResponse httpResponse) {
        String flow = signInService.register(httpRequest.getRemoteAddr(), request.email());
        setFlowCookie(httpResponse, REGISTER_FLOW, flow, AuthCodeStore.FLOW_LIFETIME);
    }

    /** Verify mail code than register user with mail + password */
    @PostMapping("/email/register_finish")
    @ResponseStatus(HttpStatus.CREATED)
    public void verifyEmailSignIn(@Valid @RequestBody RegisterFinishRequest request,
                                  @CookieValue(name = REGISTER_FLOW, required = false) String flow,
                                  HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        signInService.verify_register(httpRequest.getRemoteAddr(), flow, request.email(), request.code(), request.password(), request.password_repeat());
        setFlowCookie(httpResponse, REGISTER_FLOW, "", Duration.ZERO);
    }

    @PostMapping("/email/login_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void finishEmailLogin(@Valid @RequestBody LoginStartRequest request, HttpServletRequest httpRequest,
                                 HttpServletResponse httpResponse) {
        String flow = signInService.login(httpRequest.getRemoteAddr(), request.email());
        setFlowCookie(httpResponse, LOGIN_FLOW, flow, AuthCodeStore.FLOW_LIFETIME);
    }

    @PostMapping("/email/login_finish")
    public void verifyEmailLogin(@Valid @RequestBody LoginFinishRequest request, HttpServletRequest httpRequest) {
        signInService.verify_login(httpRequest.getRemoteAddr(), request.email(), request.code());
    }

    private static void setFlowCookie(HttpServletResponse response, String name, String flow, Duration lifetime) {
        ResponseCookie cookie = ResponseCookie.from(name, flow)
                .httpOnly(true)
                .secure(true)
                .sameSite("Strict")
                .path("/")
                .maxAge(lifetime)
                .build();
        response.addHeader(HttpHeaders.SET_COOKIE, cookie.toString());
    }

    public record RegisterStartRequest(@NotBlank @Email @Size(max = 255) String email) { }
    public record RegisterFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 9) String code, @NotBlank @Size(min = 6, max = 255) String password, @NotBlank @Size(min = 6, max = 255) String password_repeat) { }
    public record LoginStartRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 255) String password) { }
    public record LoginFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 9) String code) { }

}
