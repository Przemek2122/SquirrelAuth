package net.sqrll.auth.api;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Digits;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import net.sqrll.auth.services.AppService;
import net.sqrll.auth.services.AppService.Activity;
import net.sqrll.auth.services.Services;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Locale;

/** The services whose users sign in here, for the owner (Admin page). Only the owner gets past SecurityConfig. */
@RestController
@RequestMapping("/auth/admin/services")
public class AdminServicesController {
    private final Services services;

    public AdminServicesController(Services services) {
        this.services = services;
    }

    @GetMapping
    public ServicesResponse services() {
        return new ServicesResponse(services.all().stream().map(AdminServicesController::view).toList());
    }

    /** The secret is in this answer only: it is not stored, so it cannot be shown again. */
    @PostMapping
    @ResponseStatus(HttpStatus.CREATED)
    public AddedResponse add(@Valid @RequestBody AddRequest request) {
        Services.Added added = services.add(request.name(), request.redirect_uris(),
                seconds(request.access_token_lifetime()), seconds(request.refresh_token_lifetime()),
                request.activity() == null ? Activity.FIRST_SIGN_IN
                        : Activity.valueOf(request.activity().toUpperCase(Locale.ROOT)),
                Boolean.TRUE.equals(request.share_name()));
        return new AddedResponse(view(added.service()), added.secret());
    }

    @PostMapping("/{clientId}/delete")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void delete(@PathVariable String clientId) {
        if (!services.remove(clientId)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
    }

    private static Duration seconds(BigDecimal sent) {
        return sent == null ? null : Duration.ofSeconds(sent.longValueExact());
    }

    private static Service view(AppService service) {
        return new Service(service.getClientId(), service.getName(), service.getRedirectUris().stream().sorted().toList(),
                service.getAccessTokenLifetime().toSeconds(),
                service.getRefreshTokenLifetime().toSeconds(), service.getActivity().name().toLowerCase(Locale.ROOT),
                service.isShareName(), service.getCreatedAt());
    }

    /**
     * Lifetimes in seconds; refresh_token_lifetime 0: no refresh token. Missing fields take the defaults, and a
     * missing share_name is off. Not Long: a number with a fraction would be cut to a whole one without an error.
     */
    public record AddRequest(
            @NotBlank @Size(max = 100) String name,
            @NotNull @Size(min = 1, max = 10) List<@NotBlank @Size(max = 512) String> redirect_uris,
            @Digits(integer = 12, fraction = 0) BigDecimal access_token_lifetime,
            @Digits(integer = 12, fraction = 0) BigDecimal refresh_token_lifetime,
            @Pattern(regexp = "never|first_sign_in|every_sign_in") String activity,
            Boolean share_name) { }

    public record Service(String client_id, String name, List<String> redirect_uris,
                          long access_token_lifetime, long refresh_token_lifetime, String activity, boolean share_name,
                          Instant created_at) { }
    public record ServicesResponse(List<Service> services) { }
    public record AddedResponse(Service service, String client_secret) { }
}
