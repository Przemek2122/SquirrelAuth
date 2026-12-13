package net.sqrll.auth.ratelimit;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.data.redis.core.script.RedisScript;
import org.springframework.stereotype.Component;

import java.net.Inet6Address;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;

/**
 * Fixed-window request counters shared by all instances through Redis. Each instance also remembers for up to
 * 10 seconds which keys are over their limit, so a client that keeps hammering doesn't cost a Redis call every time.
 * That local memory only ever holds "blocked" answers Redis already gave, so it never lets more requests through.
 * When Redis can't be reached, requests that need a limit fail instead of going through uncounted (fail closed).
 */
@Component
public class RateLimiter {

    private static final String KEY_PREFIX = "auth:rate-limit:";
    private static final long LOCAL_BLOCK_MILLIS = 10_000;
    private static final int LOCAL_BLOCK_MAX_ENTRIES = 100_000;

    /** Counts the request and starts the window on the first one, atomically. Returns {count, milliseconds left}. */
    private static final RedisScript<List> COUNT = RedisScript.of("""
            local count = redis.call('INCR', KEYS[1])
            if count == 1 then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return {count, redis.call('PTTL', KEYS[1])}
            """, List.class);

    /** Takes one request back, but only while the window still exists (never creates a counter without expiry). */
    private static final RedisScript<Long> RELEASE = RedisScript.of("""
            if redis.call('EXISTS', KEYS[1]) == 1 then return redis.call('DECR', KEYS[1]) end
            return 0
            """, Long.class);

    private final StringRedisTemplate redis;
    private final Map<String, Long> blockedUntil = new ConcurrentHashMap<>();

    public RateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    /** Counts one request for {@code subject} (an email, a client...) in {@code bucket}; false when over the limit. */
    public boolean tryAcquire(String bucket, String subject, RateLimits.Limit limit) {
        String key = key(bucket, subject);
        if (isBlockedLocally(key)) {
            return false;
        }
        List<?> result = redis.execute(COUNT, List.of(key), String.valueOf(limit.window().toMillis()));
        long count = ((Number) result.get(0)).longValue();
        if (count <= limit.max()) {
            return true;
        }
        blockLocally(key, ((Number) result.get(1)).longValue());
        return false;
    }

    /**
     * Like {@link #tryAcquire}, but always asks Redis and never answers from the local memory, so the answer takes
     * the same time whether or not the subject is over its limit.
     */
    public boolean tryAcquireInRedis(String bucket, String subject, RateLimits.Limit limit) {
        List<?> result = redis.execute(COUNT, List.of(key(bucket, subject)), String.valueOf(limit.window().toMillis()));
        return ((Number) result.get(0)).longValue() <= limit.max();
    }

    /** Takes back one counted request, e.g. when the work it allowed failed and the caller should be able to retry. */
    public void release(String bucket, String subject) {
        redis.execute(RELEASE, List.of(key(bucket, subject)));
    }

    /** True when {@code subject} is already over the limit, without counting a request. */
    public boolean isBlocked(String bucket, String subject, RateLimits.Limit limit) {
        String key = key(bucket, subject);
        if (isBlockedLocally(key)) {
            return true;
        }
        String count = redis.opsForValue().get(key);
        if (count == null || Long.parseLong(count) <= limit.max()) {
            return false;
        }
        Long millisLeft = redis.getExpire(key, TimeUnit.MILLISECONDS);
        blockLocally(key, millisLeft == null ? 0 : millisLeft);
        return true;
    }

    /**
     * The rate-limit subject for a client address. An IPv6 client usually controls a whole /64 network (2^64
     * addresses), so IPv6 addresses count by that prefix; IPv4 addresses count individually.
     */
    public static String clientSubject(String remoteAddress) {
        try {
            InetAddress address = InetAddress.ofLiteral(remoteAddress);
            if (address instanceof Inet6Address) {
                byte[] bytes = address.getAddress();
                return "ipv6/64:" + HexFormat.of().formatHex(bytes, 0, 8);
            }
            return address.getHostAddress();
        } catch (IllegalArgumentException e) {
            return remoteAddress;
        }
    }

    private static String key(String bucket, String subject) {
        return KEY_PREFIX + bucket + ":" + sha256(subject);
    }

    private boolean isBlockedLocally(String key) {
        Long until = blockedUntil.get(key);
        if (until == null) {
            return false;
        }
        if (until > System.currentTimeMillis()) {
            return true;
        }
        blockedUntil.remove(key, until);
        return false;
    }

    private void blockLocally(String key, long millisLeftInRedis) {
        long now = System.currentTimeMillis();
        if (blockedUntil.size() >= LOCAL_BLOCK_MAX_ENTRIES) {
            blockedUntil.values().removeIf(time -> time <= now);
        }
        if (blockedUntil.size() < LOCAL_BLOCK_MAX_ENTRIES) {
            blockedUntil.put(key, now + Math.min(Math.max(millisLeftInRedis, 0), LOCAL_BLOCK_MILLIS));
        }
    }

    /** Keys hold a hash, not the email or IP itself. */
    private static String sha256(String value) {
        try {
            return HexFormat.of().formatHex(
                    MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
