package db.migration;

import net.sqrll.auth.user.PublicIds;
import net.sqrll.auth.user.UserNames;
import org.flywaydb.core.api.migration.BaseJavaMigration;
import org.flywaydb.core.api.migration.Context;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;

/** The public id and the name of each user; existing accounts get a random one of each, made as for a new account. */
public class V7__User_public_ids_and_names extends BaseJavaMigration {
    @Override
    public void migrate(Context context) throws SQLException {
        Connection connection = context.getConnection();
        try (Statement statement = connection.createStatement()) {
            // Numbers, not the constants of the code: a later change of those must not change this migration
            statement.execute("ALTER TABLE users ADD COLUMN public_id VARCHAR(12), ADD COLUMN name VARCHAR(50)");
        }
        try (Statement select = connection.createStatement();
             ResultSet existing = select.executeQuery("SELECT id FROM users");
             PreparedStatement update = connection.prepareStatement("UPDATE users SET public_id = ?, name = ? WHERE id = ?")) {
            while (existing.next()) {
                update.setString(1, PublicIds.random());
                update.setString(2, UserNames.random());
                update.setObject(3, existing.getObject(1));
                update.addBatch();
            }
            update.executeBatch();
        }
        try (Statement statement = connection.createStatement()) {
            statement.execute("ALTER TABLE users ALTER COLUMN public_id SET NOT NULL, ALTER COLUMN name SET NOT NULL, "
                    + "ADD CONSTRAINT users_public_id_key UNIQUE (public_id)");
        }
    }
}
