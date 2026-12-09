import 'package:dox_orm/dox_orm.dart';

/// The tables of dox_permission: `roles`, `permissions`,
/// `role_permissions`, `user_roles` and `user_permissions`.
/// `dox permission:table` writes a migration that calls it:
/// ```
/// class CreatePermissionTables extends Migration {
///   @override
///   Future<void> up(Schema schema) async {
///     await PermissionTables.up(schema);
///   }
///
///   @override
///   Future<void> down(Schema schema) async {
///     await PermissionTables.down(schema);
///   }
/// }
/// ```
/// `user_type` is the table name of the user model, so two user models
/// (like `users` and `admins`) can share the tables.
///
/// The user ids are int by default. Use [up] with `uuidIds: true` or
/// `stringIds: true` for uuid or text ids. With `usersTable:` the user
/// rows get a foreign key to that table, so they go when the user goes.
/// Use it only when all users are in that one table.
class PermissionTables {
  static const String roles = 'roles';
  static const String permissions = 'permissions';
  static const String rolePermissions = 'role_permissions';
  static const String userRoles = 'user_roles';
  static const String userPermissions = 'user_permissions';

  /// On MySQL a text compare has no case by default. This collation makes
  /// `Admin` and `admin` two names, and a user id `ABC` not `abc`.
  /// Postgres and SQLite ignore it.
  static const String _exact = 'utf8mb4_bin';

  static Future<void> up(
    Schema schema, {
    bool stringIds = false,
    bool uuidIds = false,
    String? usersTable,
    String usersKey = 'id',
  }) async {
    for (String table in <String>[roles, permissions]) {
      await schema.create(table, (Table t) {
        t.id();
        t.string('name').unique().collation(_exact);
        t.timestamps();
      });
    }

    await schema.create(rolePermissions, (Table t) {
      t.unsignedBigInteger('role_id');
      t.unsignedBigInteger('permission_id');
      t.unique(<String>['role_id', 'permission_id']);
      t.foreign('role_id').references('id').on(roles).cascadeOnDelete();
      t
          .foreign('permission_id')
          .references('id')
          .on(permissions)
          .cascadeOnDelete();
    });

    for ((String, String, String) link in <(String, String, String)>[
      (userRoles, 'role_id', roles),
      (userPermissions, 'permission_id', permissions),
    ]) {
      var (String table, String column, String target) = link;
      await schema.create(table, (Table t) {
        t.string('user_type').collation(_exact);
        if (uuidIds) {
          t.uuid('user_id');
        } else if (stringIds && usersTable == null) {
          t.string('user_id').collation(_exact);
        } else if (stringIds) {
          // the foreign key needs the collation of the users key on
          // MySQL. Reads stay exact: HasRoles checks the id in Dart.
          t.string('user_id');
        } else {
          t.unsignedBigInteger('user_id');
        }
        t.unsignedBigInteger(column);
        // it starts with (user_type, user_id), so it is also the index
        // of the lookup of one user
        t.unique(<String>['user_type', 'user_id', column]);
        t.foreign(column).references('id').on(target).cascadeOnDelete();
        if (usersTable != null) {
          t
              .foreign('user_id')
              .references(usersKey)
              .on(usersTable)
              .cascadeOnDelete();
        }
      });
    }
  }

  static Future<void> down(Schema schema) async {
    for (String table in <String>[
      userPermissions,
      userRoles,
      rolePermissions,
      permissions,
      roles,
    ]) {
      await schema.dropIfExists(table);
    }
  }
}
