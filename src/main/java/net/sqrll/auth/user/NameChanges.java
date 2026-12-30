package net.sqrll.auth.user;

import net.sqrll.auth.security.LimitReachedException;
import org.springframework.data.redis.core.StringRedisTemplate;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;

import java.util.UUID;

/** Changes of the name a user is shown by. No earlier name is kept: the wait between changes is all that is stored. */
@Component
public class NameChanges {
    private final UserRepository users;
    private final StringRedisTemplate redis;
    private final UserNameProperties properties;

    public NameChanges(UserRepository users, StringRedisTemplate redis, UserNameProperties properties) {
        this.users = users;
        this.redis = redis;
        this.properties = properties;
    }

    /**
     * Sets the name; the next change must wait. A new account has not changed its name yet, so its first change
     * needs no wait.
     *
     * @param name a name {@link UserName} accepts
     * @throws LimitReachedException 429 when the user changed the name within the wait
     */
    public void change(UUID userId, String name) {
        // Set only when missing: of two changes at once, one starts the wait and the other is refused
        String wait = "name_change:" + userId;
        if (!Boolean.TRUE.equals(redis.opsForValue().setIfAbsent(wait, "", properties.changeWait()))) {
            throw new LimitReachedException(properties.changeWait());
        }
        try {
            AppUser user = users.findById(userId).orElseThrow(() -> new ResponseStatusException(HttpStatus.UNAUTHORIZED));
            user.changeName(UserNames.normalize(name));
            users.save(user);
        } catch (RuntimeException e) {
            // Nothing was changed, so nothing to wait for; a save can fail when the account changed meanwhile
            try {
                redis.delete(wait);
            } catch (RuntimeException deleteFailed) {
                // Redis gone too: kept with the first error, which says what went wrong
                e.addSuppressed(deleteFailed);
            }
            throw e;
        }
    }
}
