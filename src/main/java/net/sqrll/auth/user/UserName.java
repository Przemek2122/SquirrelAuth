package net.sqrll.auth.user;

import jakarta.validation.Constraint;
import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;
import jakarta.validation.Payload;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * A request field that must be a name a user may have ({@link UserNames}). Checked with the other fields, before
 * anything is looked up, so the answer to a wrong name is the same whether the email has an account or not.
 */
@Constraint(validatedBy = UserName.Validator.class)
@Target({ElementType.FIELD, ElementType.METHOD, ElementType.PARAMETER})
@Retention(RetentionPolicy.RUNTIME)
public @interface UserName {
    String message() default "must be 1 to 50 letters, digits, spaces or . - ' _";

    Class<?>[] groups() default {};

    Class<? extends Payload>[] payload() default {};

    class Validator implements ConstraintValidator<UserName, String> {
        // A missing value is left to @NotNull, where the name is needed
        @Override
        public boolean isValid(String name, ConstraintValidatorContext context) {
            return name == null || UserNames.isAllowed(UserNames.normalize(name));
        }
    }
}
