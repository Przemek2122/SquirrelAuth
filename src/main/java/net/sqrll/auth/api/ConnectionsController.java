package net.sqrll.auth.api;

import jakarta.servlet.http.HttpServletRequest;
import net.sqrll.auth.activity.Client;
import net.sqrll.auth.activity.SecurityEvent.Kind;
import net.sqrll.auth.activity.SecurityEvents;
import net.sqrll.auth.oidc.OidcAccounts;
import net.sqrll.auth.oidc.OidcConfig;
import org.springframework.http.HttpStatus;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Stream;

/** The Google and Microsoft accounts the signed-in user can sign in through. */
@RestController
@RequestMapping("/auth/connections")
public class ConnectionsController {
    private final OidcAccounts accounts;
    private final List<String> providers;
    private final SecurityEvents events;

    public ConnectionsController(OidcAccounts accounts, OidcConfig.Providers providers, SecurityEvents events) {
        this.accounts = accounts;
        this.events = events;
        this.providers = providers.names().stream().sorted().toList();
    }

    /** Every provider that is on, connected or not, and every connected one that was switched off since. */
    @GetMapping
    public ConnectionsResponse connections(@AuthenticationPrincipal UUID userId) {
        Set<String> connected = accounts.connections(userId);
        return new ConnectionsResponse(Stream.concat(providers.stream(), connected.stream()).distinct().sorted()
                .map(provider -> new Connection(provider, connected.contains(provider)))
                .toList());
    }

    /** The provider account can no longer sign in to this account. The sessions it started go on. */
    @PostMapping("/{provider}/disconnect")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void disconnect(@AuthenticationPrincipal UUID userId, @PathVariable String provider, HttpServletRequest request) {
        // A provider that was switched off stays removable: its key would open the account again once it is back on
        if (!providers.contains(provider) && !accounts.connections(userId).contains(provider)) {
            throw new ResponseStatusException(HttpStatus.NOT_FOUND);
        }
        if (accounts.disconnect(userId, provider)) {
            events.record(userId, Kind.PROVIDER_DISCONNECTED, provider, Client.of(request));
        }
    }

    public record Connection(String provider, boolean connected) { }
    public record ConnectionsResponse(List<Connection> connections) { }
}
