import 'dart:io';

import 'package:dox_auth/dox_auth.dart';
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
    // an empty second database, to check that withConnection wins
    'sqlite_other': ConnectionConfig(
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

/// A user model with a real table, for delete.
class DelUser extends Model<DelUser> with HasRoles<DelUser> {
  DelUser([int? id]) {
    tempIdValue = id;
  }

  static const String table = 'test_perm_del_users';

  @override
  String get tableName => table;

  @override
  Map<String, dynamic> get timestampsColumn => const <String, dynamic>{
    'created_at': null,
    'updated_at': null,
  };
}

/// A user model with soft deletes.
class SoftUser extends Model<SoftUser>
    with SoftDeletes<SoftUser>, HasRoles<SoftUser> {
  SoftUser([int? id]) {
    tempIdValue = id;
  }

  static const String table = 'test_perm_soft_users';

  @override
  String get tableName => table;

  @override
  Map<String, dynamic> get timestampsColumn => const <String, dynamic>{
    'created_at': null,
    'updated_at': null,
  };
}

/// A user model that `JwtAuthDriver` loads with [find]. Each find gives
/// a new model, like a database read.
class JwtUser extends Model<JwtUser> with HasRoles<JwtUser> {
  JwtUser([int? id]) {
    tempIdValue = id;
  }

  @override
  String get tableName => 'users';

  @override
  Map<String, dynamic> convertToMap(dynamic i) => <String, dynamic>{
    'id': tempIdValue,
  };

  @override
  Future<JwtUser?> find(dynamic arg1, [dynamic arg2]) async {
    return arg1 is int ? JwtUser(arg1) : null;
  }
}

/// [JwtUser] of the `admins` table.
class JwtAdmin extends Model<JwtAdmin> with HasRoles<JwtAdmin> {
  JwtAdmin([int? id]) {
    tempIdValue = id;
  }

  @override
  String get tableName => 'admins';

  @override
  Map<String, dynamic> convertToMap(dynamic i) => <String, dynamic>{
    'id': tempIdValue,
  };

  @override
  Future<JwtAdmin?> find(dynamic arg1, [dynamic arg2]) async {
    return arg1 is int ? JwtAdmin(arg1) : null;
  }
}

class Post {
  final int userId;

  Post(this.userId);
}

/// only the owner may update
class PostPolicy extends Policy<TestUser, Post> {
  bool update(TestUser user, Post post) => post.userId == user.tempIdValue;

  @override
  Map<String, Function> get abilities => <String, Function>{'update': update};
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
