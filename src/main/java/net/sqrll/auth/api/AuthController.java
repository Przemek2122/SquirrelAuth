package net.sqrll.auth.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.signin.AuthService;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/auth")
public class AuthController {
    private final AuthService signInService;

    public AuthController(AuthService signInService) {
        this.signInService = signInService;
    }

    /** Start registering - mail only */
    @PostMapping("/email/register_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void finishEmailRegister(@Valid @RequestBody RegisterStartRequest request, HttpServletRequest httpRequest) {
        signInService.register(httpRequest.getRemoteAddr(), request.email());
    }

    /** Verify mail code than register user with mail + password */
    @PostMapping("/email/register_finish")
    @ResponseStatus(HttpStatus.CREATED)
    public void verifyEmailSignIn(@Valid @RequestBody RegisterFinishRequest request, HttpServletRequest httpRequest) {
        signInService.verify_register(httpRequest.getRemoteAddr(), request.email(), request.code(), request.password(), request.password_repeat());
    }

    @PostMapping("/email/login_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void finishEmailLogin(@Valid @RequestBody LoginStartRequest request, HttpServletRequest httpRequest) {
        signInService.login(httpRequest.getRemoteAddr(), request.email());
    }

    @PostMapping("/email/login_finish")
    public void verifyEmailLogin(@Valid @RequestBody LoginFinishRequest request, HttpServletRequest httpRequest) {
        signInService.verify_login(httpRequest.getRemoteAddr(), request.email(), request.code());
    }

    public record RegisterStartRequest(@NotBlank @Email @Size(max = 255) String email) { }
    public record RegisterFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 6) String code, @NotBlank @Size(min = 6, max = 255) String password, @NotBlank @Size(min = 6, max = 255) String password_repeat) { }
    public record LoginStartRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 255) String password) { }
    public record LoginFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 6) String code) { }

}
