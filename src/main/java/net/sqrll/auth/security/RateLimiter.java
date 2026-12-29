package net.sqrll.auth.security;

import org.springframework.data.redis.connection.ExpirationOptions;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.types.Expiration;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.UUID;

@Component
public class RateLimiter {
    private static final String IPV4_TRANSLATION_PREFIX = "0064ff9b0000000000000000";
    private static final ExpirationOptions ONLY_WITHOUT_EXPIRY = ExpirationOptions.builder().nx().build();

    private final StringRedisTemplate redis;
    private final RateLimitProperties limits;

    public RateLimiter(StringRedisTemplate redis, RateLimitProperties limits) {
        this.redis = redis;
        this.limits = limits;
    }

    public boolean countAndCheckGlobalIsLimitReached(String clientAddress)
    {
        return countAndCheckIsLimitReached("global:" + client(clientAddress), limits.global());
    }

    public boolean countAndCheckRegisterIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("register", clientAddress, email), limits.register());
    }

    public boolean countAndCheckRegisterVerifyIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("registerVerify", clientAddress, email), limits.register_verify());
    }

    public boolean countAndCheckLoginIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("login", clientAddress, email), limits.login());
    }

    public boolean countAndCheckLoginVerifyIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("loginVerify", clientAddress, email), limits.login_verify());
    }

    public boolean countAndCheckResetIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("reset", clientAddress, email), limits.reset());
    }

    public boolean countAndCheckResetVerifyIsLimitReached(String clientAddress, String email)
    {
        return countAndCheckIsLimitReached(key("resetVerify", clientAddress, email), limits.reset_verify());
    }

    // Per user alone: only a request with a working token is counted, so nobody else can use up the limit
    public boolean countAndCheckUserIsLimitReached(UUID userId)
    {
        return countAndCheckIsLimitReached("user:" + userId, limits.user());
    }

    // Counted only for a logout that goes on to end a session, so a copied token cannot use this up and stay signed in
    public boolean countAndCheckLogoutIsLimitReached(String clientAddress, UUID userId)
    {
        return countAndCheckIsLimitReached("logout:" + client(clientAddress) + ":" + userId, limits.logout());
    }

    // No email is known before the provider answers, so the item next to the client address is the provider
    public boolean countAndCheckOidcIsLimitReached(String clientAddress, String provider)
    {
        return countAndCheckIsLimitReached("oidc:" + client(clientAddress) + ":" + provider, limits.oidc());
    }

    // Apart from the starts, which another site can make a browser send
    public boolean countAndCheckOidcVerifyIsLimitReached(String clientAddress, String provider)
    {
        return countAndCheckIsLimitReached("oidc_verify:" + client(clientAddress) + ":" + provider, limits.oidc_verify());
    }

    // Per client address alone: a new email for each request must not get around it.
    // Counted for every start, also a login with a wrong password, so reaching it does not show a right one
    public boolean countAndCheckMailIsLimitReached(String clientAddress)
    {
        return countAndCheckIsLimitReached("mail:" + client(clientAddress), limits.mail());
    }

    // Every mail of the whole service, counted when it is sent; the mail service allows only so many
    public boolean countAndCheckMailSentIsLimitReached()
    {
        return countAndCheckIsLimitReached("mailSent", limits.mail_sent());
    }

    private boolean countAndCheckIsLimitReached(String key, RateLimitProperties.Limit limitProperties)
    {
        Long count = redis.opsForValue().increment(key);
        redis.expire(key, Expiration.seconds(limitProperties.window().toSeconds()), ONLY_WITHOUT_EXPIRY);

        return count > limitProperties.limit();
    }

    private static String key(String limit, String clientAddress, String email)
    {
        return limit + ":" + client(clientAddress) + ":" + sha256Hex(email);
    }

    public static String sha256Hex(String text)
    {
        try {
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(text.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    // An IPv6 client can use any address of its /64 network, so the whole /64 counts as one client
    private static String client(String address)
    {
        InetAddress parsed;
        try {
            parsed = InetAddress.ofLiteral(address);
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Client address not valid.", e);
        }

        if (!(parsed instanceof Inet6Address)) {
            return parsed.getHostAddress();
        }

        // 64:ff9b::/96 holds translated IPv4 clients (RFC 6052); as one /64 they would all share a counter
        String hex = HexFormat.of().formatHex(parsed.getAddress());
        if (hex.startsWith(IPV4_TRANSLATION_PREFIX)) {
            return hex;
        }
        return hex.substring(0, 16);
    }

}
