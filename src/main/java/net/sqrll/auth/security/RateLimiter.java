package net.sqrll.auth.security;

import java.time.Duration;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class RateLimiter {
    private final StringRedisTemplate redis;

    public RateLimiter(StringRedisTemplate redis) {
        this.redis = redis;
    }

    boolean countAndCheckLimit(String key, int limit, Duration window)
    {
        Long count = redis.opsForValue().increment(key);
        if (count == 1) redis.expire(key, window);
        return count <= limit;
    }

}
