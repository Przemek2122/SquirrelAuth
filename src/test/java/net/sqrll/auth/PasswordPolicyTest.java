package net.sqrll.auth;

import net.sqrll.auth.user.PasswordPolicy;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasswordPolicyTest {

    @Test
    void lengthsAtBothEndsAreAllowed() {
        PasswordPolicy policy = new PasswordPolicy(8, 255);

        assertThat(policy.isAllowed("x".repeat(7))).isFalse();
        assertThat(policy.isAllowed("x".repeat(8))).isTrue();
        assertThat(policy.isAllowed("x".repeat(255))).isTrue();
        assertThat(policy.isAllowed("x".repeat(256))).isFalse();
    }

    @Test
    void settingsOutsideTheLimitsStopTheStart() {
        assertThatThrownBy(() -> new PasswordPolicy(8, 256)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PasswordPolicy(0, 255)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> new PasswordPolicy(9, 8)).isInstanceOf(IllegalArgumentException.class);
    }
}
