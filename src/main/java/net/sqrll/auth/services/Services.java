package net.sqrll.auth.services;

import net.sqrll.auth.services.AppService.Activity;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.net.URI;
import java.net.URISyntaxException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/** Adds, lists and removes the services whose users sign in here. */
@Component
public class Services {
    // Only this computer can open these: a service in development may run there without https
    private static final Set<String> LOCAL_HOSTS = Set.of("localhost", "127.0.0.1", "[::1]");
    private static final Base64.Encoder BASE64URL = Base64.getUrlEncoder().withoutPadding();

    private final AppServiceRepository services;
    private final PasswordEncoder passwordEncoder;
    private final ServiceProperties properties;
    private final SecureRandom random = new SecureRandom();

    public Services(AppServiceRepository services, PasswordEncoder passwordEncoder, ServiceProperties properties) {
        this.services = services;
        this.passwordEncoder = passwordEncoder;
        this.properties = properties;
    }

    /** A new service and its secret. The secret is not kept: only its hash is stored. */
    public record Added(AppService service, String secret) { }

    /**
     * Adds a service with a new client id and secret.
     *
     * @param accessTokenLifetime  null: the default of the settings
     * @param refreshTokenLifetime null: the default of the settings; zero: the service gets no refresh token
     * @throws ResponseStatusException 400 when an address or a lifetime is not allowed
     */
    public Added add(String name, List<String> redirectUris, Duration accessTokenLifetime,
                     Duration refreshTokenLifetime, Activity activity, boolean shareName) {
        // @NotBlank lets a name of other spaces than ASCII ones through, which strip() then removes
        if (name.isBlank()) {
            throw badRequest("name must not be only spaces.");
        }
        Set<String> addresses = new LinkedHashSet<>();
        for (String uri : redirectUris) {
            addresses.add(checkedRedirectUri(uri));
        }
        Duration access = accessTokenLifetime == null ? properties.accessTokenDefault() : accessTokenLifetime;
        if (!properties.allowedAccess(access)) {
            throw badRequest("access_token_lifetime must be " + properties.accessTokenShortest().toSeconds() + " to "
                    + properties.accessTokenLongest().toSeconds() + " seconds.");
        }
        Duration refresh = refreshTokenLifetime == null ? properties.refreshTokenDefault() : refreshTokenLifetime;
        if (!properties.allowedRefresh(refresh)) {
            throw badRequest("refresh_token_lifetime must be 0 or " + properties.refreshTokenShortest().toSeconds() + " to "
                    + properties.refreshTokenLongest().toSeconds() + " seconds.");
        }

        String secret = randomText(32);
        AppService service = services.save(new AppService(randomText(16), passwordEncoder.encode(secret), name.strip(),
                List.copyOf(addresses), access, refresh, activity, shareName));
        return new Added(service, secret);
    }

    public List<AppService> all() {
        return services.findAllByOrderByCreatedAtAsc();
    }

    /** False when there is no such service. */
    public boolean remove(String clientId) {
        return services.deleteByClientId(clientId) > 0;
    }

    /**
     * The code goes to this address, so it must be exactly one the service owns: https, or http on this computer
     * only. No fragment (the code would be in it) and no user name.
     */
    static String checkedRedirectUri(String text) {
        URI uri;
        try {
            uri = new URI(text);
        } catch (URISyntaxException e) {
            throw badRequest("Not an address: " + text);
        }
        // URI reads a host it does not accept as a server name (an underscore, a *) as none
        if (!uri.isOpaque() && uri.getRawAuthority() != null && uri.getHost() == null) {
            throw badRequest("The host of a return address may have only letters, digits, dots and dashes: " + text);
        }
        boolean https = "https".equals(uri.getScheme());
        boolean local = "http".equals(uri.getScheme()) && uri.getHost() != null && LOCAL_HOSTS.contains(uri.getHost());
        if (uri.isOpaque() || uri.getHost() == null || uri.getRawFragment() != null || uri.getRawUserInfo() != null
                || !(https || local)) {
            throw badRequest("A return address must be https (http only for localhost), without # or a user name: " + text);
        }
        return text;
    }

    private String randomText(int bytes) {
        byte[] value = new byte[bytes];
        random.nextBytes(value);
        return BASE64URL.encodeToString(value);
    }

    private static ResponseStatusException badRequest(String reason) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, reason);
    }
}
