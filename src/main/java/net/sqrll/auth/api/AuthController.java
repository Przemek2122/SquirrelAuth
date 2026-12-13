package net.sqrll.auth.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.ratelimit.RateLimiter;
import net.sqrll.auth.ratelimit.RateLimits;
import net.sqrll.auth.user.PasswordPolicy;
import net.sqrll.auth.user.UserService;
import org.springframework.http.HttpStatus;
import org.springframework.http.ProblemDetail;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
@RequestMapping("/auth")
public class AuthController {

    private final UserService userService;
    private final RateLimiter rateLimiter;
    private final RateLimits limits;

    public AuthController(UserService userService, RateLimiter rateLimiter, RateLimits limits) {
        this.userService = userService;
        this.rateLimiter = rateLimiter;
        this.limits = limits;
    }

    /**
     * Always 202 with no body, whether or not the email already has an account, so it can't be used to find accounts.
     * 429 only when this client IP sent too many sign-ups, which says nothing about any email.
     */
    @PostMapping("/register")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void register(@Valid @RequestBody RegisterRequest request, HttpServletRequest http) {
        requireWithinLimit("register-ip", http, limits.registerPerIp());
        userService.register(request.email());
    }

    /**
     * Creates the account for an emailed sign-up link, with the password chosen in the frontend. The token is used
     * up only here. 201 created; 409 the address already has an account (only the mailbox owner holds a token, so
     * this reveals nothing to anyone else); 400 the password breaks the rule or the link is invalid, used or expired.
     */
    @PostMapping("/set-password")
    public ResponseEntity<?> setPassword(@Valid @RequestBody SetPasswordRequest request, HttpServletRequest http) {
        requireWithinLimit("set-password-ip", http, limits.setPasswordPerIp());
        if (!PasswordPolicy.isAllowed(request.password())) {
            return problem(HttpStatus.BAD_REQUEST, "The password must be %d to %d characters."
                    .formatted(PasswordPolicy.MIN_LENGTH, PasswordPolicy.MAX_LENGTH));
        }
        return switch (userService.setPassword(request.token(), request.password())) {
            case CREATED -> ResponseEntity.status(HttpStatus.CREATED).build();
            case ALREADY_EXISTS -> problem(HttpStatus.CONFLICT, "This email already has an account.");
            case INVALID_LINK -> problem(HttpStatus.BAD_REQUEST, "The link is invalid, already used or expired.");
        };
    }

    @GetMapping("/me")
    public MeResponse me(Authentication authentication) {
        return new MeResponse(authentication.getName());
    }

    private void requireWithinLimit(String bucket, HttpServletRequest http, RateLimits.Limit limit) {
        if (!rateLimiter.tryAcquire(bucket, RateLimiter.clientSubject(http.getRemoteAddr()), limit)) {
            throw new ResponseStatusException(HttpStatus.TOO_MANY_REQUESTS);
        }
    }

    private static ResponseEntity<ProblemDetail> problem(HttpStatus status, String detail) {
        return ResponseEntity.of(ProblemDetail.forStatusAndDetail(status, detail)).build();
    }

    public record RegisterRequest(@NotBlank @Email @Size(max = 255) String email) {
    }

    public record SetPasswordRequest(@NotBlank @Size(max = 100) String token, @NotNull String password) {
    }

    public record MeResponse(String email) {
    }
}
