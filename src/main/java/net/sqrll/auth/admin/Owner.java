package net.sqrll.auth.admin;

import net.sqrll.auth.user.AppUser;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The owner of this service: the account of app.owner-email. Only the owner may use the Admin page. The role is never
 * stored, so a change in the database cannot make anyone the owner.
 */
@Component
public class Owner {
    public static final String ROLE = "ROLE_OWNER";

    private final String email;

    public Owner(@Value("${app.owner-email:}") String email) {
        this.email = email.isBlank() ? null : AppUser.normalizeEmail(email);
    }

    public boolean is(AppUser user) {
        return email != null && email.equals(user.getEmail());
    }

    /** As /me shows it: "owner" or "user". */
    public String roleOf(AppUser user) {
        return is(user) ? "owner" : "user";
    }
}
