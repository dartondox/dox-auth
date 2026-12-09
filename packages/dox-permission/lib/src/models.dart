// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_orm/dox_orm.dart';

import 'permission_tables.dart';
import 'permissions.dart';
import 'store.dart';

/// A role, like `admin`. It has permissions, and users have roles.
/// ```
/// Role admin = await Role.findOrCreate('admin');
/// await admin.givePermissionTo('edit posts');
/// await admin.hasPermissionTo('edit posts'); // true
/// ```
/// A change to the permissions of a role, or a delete of the role, also
/// drops the users of the role from the auth user cache
/// (`JwtAuthDriver(userCacheTtl: ...)`) after the commit. See
/// [forgetCachedUsers].
class Role extends _Named<Role> {
  @override
  String get tableName => PermissionTables.roles;

  @override
  Role _blank() => Role();

  /// The role named [name]. It throws [RoleNotFoundException] when there
  /// is none.
  /// ```
  /// Role admin = await Role.findByName('admin');
  /// ```
  static Future<Role> findByName(String name) async {
    Role? role = await _query().where('name', name).getFirst();
    if (role == null || role.name != name) {
      throw RoleNotFoundException(<String>[name]);
    }
    return role;
  }

  /// The role named [name]. It is made when there is none.
  /// ```
  /// Role admin = await Role.findOrCreate('admin');
  /// ```
  static Future<Role> findOrCreate(String name) async {
    await Store.findOrCreate(PermissionTables.roles, name);
    return findByName(name);
  }

  static Model<Role> _query() {
    String? c = Permissions.connection;
    return c == null ? Role() : (Role()..withConnection(c));
  }

  Map<String, Object> get _owner => <String, Object>{'role_id': _id};

  /// Drops every user of this role from the auth user cache, so their
  /// next request loads them (and their permissions) again. The
  /// permission writes of this class and a delete of the role call it
  /// for you. Call it yourself after you change the tables by hand.
  /// With `revocation: true` it reaches all isolates, else only this
  /// one: the others see the change after `userCacheTtl`.
  ///
  /// It does nothing (no query) when no guard keeps users in a cache.
  /// It does not throw: an error is reported to
  /// `AppConfig.exceptionHandler`.
  /// ```
  /// await admin.forgetCachedUsers();
  /// ```
  Future<void> forgetCachedUsers() async {
    await _forgetLater(await _cachedUsers());
  }

  /// the users of this role, when a guard keeps users in a cache
  Future<Set<(String, Object)>> _cachedUsers() {
    return _usersOf(
      () => <QueryBuilder<Map<String, dynamic>>>[
        Store.table(PermissionTables.userRoles)
            .select(<String>['user_type', 'user_id'])
            .where('role_id', _id),
      ],
    );
  }

  /// Deletes the role. Its users lose it, and leave the user cache.
  @override
  Future<int> delete() => _deleteRole(super.delete);

  /// Deletes the role. Its users lose it, and leave the user cache.
  @override
  Future<int> forceDelete() => _deleteRole(super.forceDelete);

  Future<int> _deleteRole(Future<int> Function() delete) async {
    if (id == null) return delete();
    // read before the delete: the foreign key removes the rows
    Set<(String, Object)> users = await _cachedUsers();
    int count = await delete();
    if (count > 0) await _forgetLater(users);
    return count;
  }

  /// Gives this role the permission [name]. It throws
  /// [PermissionNotFoundException] when there is no such permission.
  /// ```
  /// await admin.givePermissionTo('edit posts');
  /// ```
  Future<void> givePermissionTo(String name) async {
    List<int> ids = await Store.ids(PermissionTables.permissions, <String>[
      name,
    ]);
    await Store.link(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      ids,
    );
    await forgetCachedUsers();
  }

  /// Takes the permission [name] from this role.
  /// ```
  /// await admin.revokePermissionTo('edit posts');
  /// ```
  Future<void> revokePermissionTo(String name) async {
    List<int> ids = await Store.ids(PermissionTables.permissions, <String>[
      name,
    ]);
    await Store.unlink(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      ids.single,
    );
    await forgetCachedUsers();
  }

  /// Gives this role exactly [names], and takes the others. It runs in
  /// one transaction: when a name is not found, nothing changes.
  /// ```
  /// await admin.syncPermissions(<String>['edit posts', 'delete posts']);
  /// ```
  Future<void> syncPermissions(List<String> names) async {
    await Store.sync(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      PermissionTables.permissions,
      names,
    );
    await forgetCachedUsers();
  }

  /// true when this role has the permission [name]. An unknown name
  /// gives false.
  Future<bool> hasPermissionTo(String name) async {
    return (await permissionNames()).contains(name);
  }

  /// The names of the permissions of this role.
  /// ```
  /// await admin.permissionNames(); // [edit posts, delete posts]
  /// ```
  Future<List<String>> permissionNames() async {
    List<Map<String, dynamic>> rows =
        await Store.table(PermissionTables.rolePermissions)
            .select('permissions.name')
            .join(
              PermissionTables.permissions,
              'permissions.id',
              'role_permissions.permission_id',
            )
            .where('role_permissions.role_id', _id)
            .get();
    return <String>[for (Map<String, dynamic> row in rows) '${row['name']}'];
  }
}

/// A permission, like `edit posts`. Give it to a role or to a user.
/// Make it once, eg. in a seeder:
/// ```
/// await Permission.findOrCreate('edit posts');
/// ```
class Permission extends _Named<Permission> {
  @override
  String get tableName => PermissionTables.permissions;

  @override
  Permission _blank() => Permission();

  /// The permission named [name]. It throws [PermissionNotFoundException]
  /// when there is none.
  static Future<Permission> findByName(String name) async {
    String? c = Permissions.connection;
    Model<Permission> q = c == null
        ? Permission()
        : (Permission()..withConnection(c));
    Permission? found = await q.where('name', name).getFirst();
    if (found == null || found.name != name) {
      throw PermissionNotFoundException(<String>[name]);
    }
    return found;
  }

  /// The permission named [name]. It is made when there is none.
  static Future<Permission> findOrCreate(String name) async {
    await Store.findOrCreate(PermissionTables.permissions, name);
    return findByName(name);
  }

  /// Deletes the permission. Its roles and users lose it. The users that
  /// had it (directly or through a role) leave the auth user cache after
  /// the commit, like after a `Role` change.
  @override
  Future<int> delete() => _deletePermission(super.delete);

  /// Deletes the permission, like [delete].
  @override
  Future<int> forceDelete() => _deletePermission(super.forceDelete);

  Future<int> _deletePermission(Future<int> Function() delete) async {
    if (id == null) return delete();
    // read before the delete: the foreign keys remove the rows
    Set<(String, Object)> users = await _usersOf(
      () => <QueryBuilder<Map<String, dynamic>>>[
        Store.table(PermissionTables.userPermissions)
            .select(<String>['user_type', 'user_id'])
            .where('permission_id', _id),
        Store.table(PermissionTables.userRoles)
            .select(<String>['user_roles.user_type', 'user_roles.user_id'])
            .join(
              PermissionTables.rolePermissions,
              'role_permissions.role_id',
              'user_roles.role_id',
            )
            .where('role_permissions.permission_id', _id),
      ],
    );
    int count = await delete();
    if (count > 0) await _forgetLater(users);
    return count;
  }
}

/// The (user table, id) of the users that [queries] find, each once,
/// when a guard keeps users in a cache. Else none, and no query runs.
/// A failed read is reported, not thrown: it runs around a write.
Future<Set<(String, Object)>> _usersOf(
  List<QueryBuilder<Map<String, dynamic>>> Function() queries,
) async {
  Set<(String, Object)> users = <(String, Object)>{};
  if (!Auth.hasUserCache) return users;
  try {
    for (QueryBuilder<Map<String, dynamic>> query in queries()) {
      for (Map<String, dynamic> row in await query.get()) {
        Object? id = row['user_id'];
        if (id != null) users.add(('${row['user_type']}', id));
      }
    }
  } catch (error, stackTrace) {
    AuthDriver.reportError(error, stackTrace);
  }
  return users;
}

/// drops [users] from the user cache after the commit
Future<void> _forgetLater(Set<(String, Object)> users) async {
  if (users.isEmpty) return;
  await QueryBuilder.afterCommit(() async {
    // ponytail: one cache write per user, so a role or permission with
    // many users costs many writes. Upgrade: one "fresh after" key per
    // role, read by the auth check of each user.
    for ((String, Object) user in users) {
      await Auth.forgetCachedUserById(user.$1, user.$2);
    }
  }, connection: Permissions.connection);
}

/// a row with `id`, `name` and timestamps
abstract class _Named<T> extends Model<T> {
  int? get id => tempIdValue as int?;
  set id(int? value) => tempIdValue = value;

  /// the unique name
  String? name;

  T _blank();

  int get _id {
    int? value = id;
    if (value == null) {
      throw StateError('Save the $runtimeType first: it has no id.');
    }
    return value;
  }

  @override
  bool get readsRowDates => true;

  @override
  List<String> get tableColumns => const <String>[
    'id',
    'name',
    'created_at',
    'updated_at',
  ];

  @override
  T fromMap(Map<String, dynamic> m) {
    T row = _blank();
    (row as _Named<T>)
      ..id = m['id'] == null ? null : Store.toInt(m['id'])
      ..name = m['name'] as String?
      ..createdAt = _date(m['created_at'])
      ..updatedAt = _date(m['updated_at']);
    return row;
  }

  static DateTime? _date(Object? value) => switch (value) {
    DateTime v => v,
    String v => DateTime.parse(v),
    _ => null,
  };

  @override
  Map<String, dynamic> columnsToMap() => <String, dynamic>{
    'id': id,
    'name': name,
    'created_at': createdAt?.toIso8601String(),
    'updated_at': updatedAt?.toIso8601String(),
  };

  @override
  Map<String, dynamic> convertToMap(dynamic i) => columnsToMap();

  @override
  bool setColumnValue(String column, dynamic value) {
    switch (column) {
      case 'id':
        if (value is! int?) return false;
        id = value;
        return true;
      case 'name':
        if (value is! String?) return false;
        name = value;
        return true;
      case 'created_at':
        if (value is! DateTime?) return false;
        createdAt = value;
        return true;
      case 'updated_at':
        if (value is! DateTime?) return false;
        updatedAt = value;
        return true;
    }
    return false;
  }
}
