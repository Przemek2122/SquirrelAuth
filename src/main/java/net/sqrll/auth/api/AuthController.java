package net.sqrll.auth.api;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.admin.Owner;
import net.sqrll.auth.signin.AuthCodeStore;
import net.sqrll.auth.security.TokenAuthenticationFilter;
import net.sqrll.auth.security.TokenCookie;
import net.sqrll.auth.signin.AuthService;
import net.sqrll.auth.signin.TokenStore;
import net.sqrll.auth.signin.TokenStore.Token;
import net.sqrll.auth.user.NameChanges;
import net.sqrll.auth.user.Password;
import net.sqrll.auth.user.UserName;
import net.sqrll.auth.user.UserRepository;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseCookie;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

import java.time.Duration;
import java.util.UUID;

@RestController
@RequestMapping("/auth")
public class AuthController {
    // __Host- makes the browser refuse this cookie when another subdomain tries to set it
    private static final String REGISTER_FLOW = "__Host-register_flow";
    private static final String LOGIN_FLOW = "__Host-login_flow";
    private static final String RESET_FLOW = "__Host-reset_flow";

    private final AuthService signInService;
    private final TokenStore tokens;
    private final UserRepository users;
    private final Owner owner;
    private final NameChanges nameChanges;

    public AuthController(AuthService signInService, TokenStore tokens, UserRepository users, Owner owner,
                          NameChanges nameChanges) {
        this.signInService = signInService;
        this.tokens = tokens;
        this.users = users;
        this.owner = owner;
        this.nameChanges = nameChanges;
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
        signInService.verify_register(httpRequest.getRemoteAddr(), flow, request.email(), request.code(), request.password(), request.password_repeat(), request.name());
        setFlowCookie(httpResponse, REGISTER_FLOW, "", Duration.ZERO);
    }

    @PostMapping("/email/login_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void finishEmailLogin(@Valid @RequestBody LoginStartRequest request, HttpServletRequest httpRequest,
                                 HttpServletResponse httpResponse) {
        String flow = signInService.login(httpRequest.getRemoteAddr(), request.email(), request.password());
        setFlowCookie(httpResponse, LOGIN_FLOW, flow, AuthCodeStore.FLOW_LIFETIME);
    }

    /** Verify mail code, then sign the user in: the token comes back in a cookie */
    @PostMapping("/email/login_finish")
    public void verifyEmailLogin(@Valid @RequestBody LoginFinishRequest request,
                                 @CookieValue(name = LOGIN_FLOW, required = false) String flow,
                                 HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        Token token = signInService.verify_login(httpRequest.getRemoteAddr(), httpRequest.getHeader(HttpHeaders.USER_AGENT), flow, request.email(), request.code());
        TokenCookie.set(httpResponse, token);
        setFlowCookie(httpResponse, LOGIN_FLOW, "", Duration.ZERO);
    }

    /** Start a password reset: the code goes to the mailbox of the account */
    @PostMapping("/email/reset_start")
    @ResponseStatus(HttpStatus.ACCEPTED)
    public void startPasswordReset(@Valid @RequestBody ResetStartRequest request, HttpServletRequest httpRequest,
                                   HttpServletResponse httpResponse) {
        String flow = signInService.reset(httpRequest.getRemoteAddr(), request.email());
        setFlowCookie(httpResponse, RESET_FLOW, flow, AuthCodeStore.FLOW_LIFETIME);
    }

    /** Verify mail code, then set the new password. Signs nobody in and ends every session of the user */
    @PostMapping("/email/reset_finish")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void finishPasswordReset(@Valid @RequestBody ResetFinishRequest request,
                                    @CookieValue(name = RESET_FLOW, required = false) String flow,
                                    HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        signInService.verify_reset(httpRequest.getRemoteAddr(), httpRequest.getHeader(HttpHeaders.USER_AGENT), flow, request.email(), request.code(), request.password(), request.password_repeat());
        setFlowCookie(httpResponse, RESET_FLOW, "", Duration.ZERO);
    }

    /** The signed-in user. Never the id of the account: others know the user by the public id */
    @GetMapping("/me")
    public MeResponse me(@AuthenticationPrincipal UUID userId) {
        return users.findById(userId)
                .map(user -> new MeResponse(user.getPublicId(), user.getName(), user.getEmail(), owner.roleOf(user)))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
    }

    /** Changes the name the user is shown by; the next change must wait */
    @PostMapping("/me/name")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void changeName(@AuthenticationPrincipal UUID userId, @Valid @RequestBody NameRequest request) {
        nameChanges.change(userId, request.name());
    }

    /** Ends the session of the sent token, on this device only */
    @PostMapping("/logout")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logout(@AuthenticationPrincipal UUID userId, HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        signInService.logout(httpRequest.getRemoteAddr(), userId, TokenAuthenticationFilter.token(httpRequest));
        removeOwnCookie(httpRequest, httpResponse);
    }

    /** Ends every session of the user, on all devices */
    @PostMapping("/logout_all")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void logoutAll(@AuthenticationPrincipal UUID userId, HttpServletRequest httpRequest, HttpServletResponse httpResponse) {
        signInService.logoutAll(httpRequest.getRemoteAddr(), httpRequest.getHeader(HttpHeaders.USER_AGENT), userId);
        removeOwnCookie(httpRequest, httpResponse);
    }

    // A request signed in by the header may carry the cookie of another session, which was not ended
    private static void removeOwnCookie(HttpServletRequest request, HttpServletResponse response) {
        if (TokenAuthenticationFilter.isSignedInByCookie(request)) {
            TokenCookie.remove(response);
        }
    }

    /**
     * For clients that send the token in the Authorization header: a new token; the sent one works a short time more.
     * Only for the header: answering a cookie would hand the token to the scripts of a page.
     */
    @PostMapping("/refresh_with_bearer")
    public TokenResponse refreshWithBearer(HttpServletRequest httpRequest) {
        String sent = TokenAuthenticationFilter.bearerToken(httpRequest);
        if (sent == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Send the token in the Authorization header.");
        }

        Token token = tokens.replace(sent)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.CONFLICT, "Token was already replaced or its session is over."));
        return new TokenResponse(token.value(), "Bearer", token.lifetime().toSeconds());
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
    public record RegisterFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 9) String code, @NotBlank @Password String password, @NotBlank @Password String password_repeat, @UserName String name) { }
    public record LoginStartRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Password String password) { }
    public record ResetStartRequest(@NotBlank @Email @Size(max = 255) String email) { }
    public record ResetFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 9) String code, @NotBlank @Password String password, @NotBlank @Password String password_repeat) { }
    public record MeResponse(String public_id, String name, String email, String role) { }
    public record NameRequest(@NotNull @UserName String name) { }
    public record TokenResponse(String access_token, String token_type, long expires_in) { }
    public record LoginFinishRequest(@NotBlank @Email @Size(max = 255) String email, @NotBlank @Size(min = 6, max = 9) String code) { }

}
