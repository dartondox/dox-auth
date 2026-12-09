import 'dart:io';

import 'package:dox_orm/dox_orm.dart';
import 'package:dox_permission/dox_permission.dart';

/// SQLite always runs. Postgres and MySQL run when `PG_PORT` and
/// `MYSQL_PORT` are set (see .github/workflows/ci.yaml).
Map<String, String> env = Platform.environment;

DatabaseConfig dbConfig = DatabaseConfig(
  connection: 'sqlite',
  connections: <String, ConnectionConfig>{
    'sqlite': ConnectionConfig(
      driver: Driver.sqlite,
      database: ':memory:',
      debug: false,
    ),
    'postgres': ConnectionConfig(
      driver: Driver.postgres,
      host: '127.0.0.1',
      port: int.parse(env['PG_PORT'] ?? '5432'),
      user: 'postgres',
      password: 'postgres',
      database: 'postgres',
      debug: false,
    ),
    'mysql': ConnectionConfig(
      driver: Driver.mysql,
      host: '127.0.0.1',
      port: int.parse(env['MYSQL_PORT'] ?? '3306'),
      user: 'dox',
      password: 'password',
      database: 'dox-framework',
      debug: false,
    ),
  },
);

/// why [connection] does not run here, or null
String? skipOf(String connection) => switch (connection) {
  'postgres' when env['PG_PORT'] == null => 'no PG_PORT',
  'mysql' when env['MYSQL_PORT'] == null => 'no MYSQL_PORT',
  _ => null,
};

/// A user model of the `users` table.
class TestUser extends Model<TestUser> with HasRoles<TestUser> {
  TestUser([Object? id]) {
    tempIdValue = id;
  }

  /// how often [hasPermissionTo] ran
  int checks = 0;

  @override
  String get tableName => 'users';

  @override
  Future<bool> hasPermissionTo(String name) {
    checks++;
    return super.hasPermissionTo(name);
  }
}

/// A second user model, of the `admins` table. Its ids are the same as
/// the ids of [TestUser].
class TestAdmin extends Model<TestAdmin> with HasRoles<TestAdmin> {
  TestAdmin([int? id]) {
    tempIdValue = id;
  }

  @override
  String get tableName => 'admins';
}

/// A user model with no [HasRoles].
class PlainUser extends Model<PlainUser> {
  PlainUser([int? id]) {
    tempIdValue = id;
  }

  @override
  String get tableName => 'users';
}

/// Remake the tables of [connection] and use it.
Future<void> remakeTables(
  String connection, {
  bool stringIds = false,
  bool uuidIds = false,
}) async {
  Permissions.register(connection: connection);
  Schema schema = Schema(SqlQueryBuilder().getDBDriver(connection));
  await PermissionTables.down(schema);
  await PermissionTables.up(schema, stringIds: stringIds, uuidIds: uuidIds);
}

/// Empty the tables of [connection].
Future<void> emptyTables(String connection) async {
  DBDriver db = SqlQueryBuilder().getDBDriver(connection);
  for (String table in <String>[
    PermissionTables.userPermissions,
    PermissionTables.userRoles,
    PermissionTables.rolePermissions,
    PermissionTables.permissions,
    PermissionTables.roles,
  ]) {
    await db.execute('DELETE FROM $table');
  }
}
