package net.sqrll.auth.security;

import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.stereotype.Component;

@Component
public class RateLimiter {
    private final StringRedisTemplate redis;
    private final RateLimitProperties limits;

    public RateLimiter(StringRedisTemplate redis, RateLimitProperties limits) {
        this.redis = redis;
        this.limits = limits;
    }

    public boolean countAndCheckGlobalIsLimitReached(String ipAddress)
    {
        return countAndCheckIsLimitReached("global:" + ipAddress, limits.global());
    }

    public boolean countAndCheckRegisterIsLimitReached()
    {
        return countAndCheckIsLimitReached("register", limits.register());
    }

    public boolean countAndCheckRegisterVerifyIsLimitReached()
    {
        return countAndCheckIsLimitReached("registerVerify", limits.register_verify());
    }

    public boolean countAndCheckLoginIsLimitReached()
    {
        return countAndCheckIsLimitReached("login", limits.login());
    }

    public boolean countAndCheckLoginVerifyIsLimitReached()
    {
        return countAndCheckIsLimitReached("loginVerify", limits.login_verify());
    }

    private boolean countAndCheckIsLimitReached(String key, RateLimitProperties.Limit limitProperties)
    {
        Long count = redis.opsForValue().increment(key);
        if (count == 1) redis.expire(key, limitProperties.window());
        return count > limitProperties.limit();
    }

}
