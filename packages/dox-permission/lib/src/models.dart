// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_orm/dox_orm.dart';

import 'permission_tables.dart';
import 'permissions.dart';
import 'store.dart';

part 'models.g.dart';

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
@DoxModel(table: PermissionTables.roles)
class Role extends RoleGenerator {
  /// the unique name
  @Column()
  String? name;

  /// The permissions of this role. Load them with `preload`:
  /// ```
  /// List<Role> roles = await Role().preload('permissions').get();
  /// ```
  @ManyToMany(
    Permission,
    pivotTable: PermissionTables.rolePermissions,
    localKey: 'id',
    relatedKey: 'id',
    pivotForeignKey: 'role_id',
    pivotRelatedForeignKey: 'permission_id',
  )
  List<Permission> permissions = <Permission>[];

  int get _id => _savedId(this);

  // Queries of this model (and its relations) use Permissions.connection
  // when the app set none with withConnection. An explicit one wins.
  // ponytail: in the class, not a mixin: dox_builder makes no fast
  // writeJson() for a model with a mixin on Model. Same code in Role and
  // Permission; a @DoxModel connection option in dox_orm would replace it.
  String? _own;

  @override
  String? get connection => _own ?? Permissions.connection;

  @override
  set connection(String? value) => _own = value;

  /// A relation query takes the connection of its owner when the app set
  /// none for it, also when `Permissions.connection` is set.
  @override
  void useConnectionOf(QueryBuilder<dynamic> from) {
    _own ??= from.connection;
    super.useConnectionOf(from);
  }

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

  static Model<Role> _query() => Role();

  Map<String, Object> get _owner => <String, Object>{'role_id': _id};

  /// Drops every user of this role from the auth user cache, so their
  /// next request loads them (and their permissions) again. The
  /// permission writes of this class and a delete of the role call it
  /// for you. Call it yourself after you change the permissions of the
  /// role by hand.
  ///
  /// It reads the users that HAVE the role now (the `user_roles` rows).
  /// A user whose row you removed by hand is not found: call
  /// `Auth.forgetCachedUser(user)` for that user.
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
@DoxModel(table: PermissionTables.permissions)
class Permission extends PermissionGenerator {
  /// the unique name
  @Column()
  String? name;

  /// The roles that have this permission. Load them with `preload`:
  /// ```
  /// List<Permission> all = await Permission().preload('roles').get();
  /// ```
  @ManyToMany(
    Role,
    pivotTable: PermissionTables.rolePermissions,
    localKey: 'id',
    relatedKey: 'id',
    pivotForeignKey: 'permission_id',
    pivotRelatedForeignKey: 'role_id',
  )
  List<Role> roles = <Role>[];

  int get _id => _savedId(this);

  // Queries of this model (and its relations) use Permissions.connection
  // when the app set none with withConnection. An explicit one wins.
  // ponytail: in the class, not a mixin: dox_builder makes no fast
  // writeJson() for a model with a mixin on Model. Same code in Role and
  // Permission; a @DoxModel connection option in dox_orm would replace it.
  String? _own;

  @override
  String? get connection => _own ?? Permissions.connection;

  @override
  set connection(String? value) => _own = value;

  /// A relation query takes the connection of its owner when the app set
  /// none for it, also when `Permissions.connection` is set.
  @override
  void useConnectionOf(QueryBuilder<dynamic> from) {
    _own ??= from.connection;
    super.useConnectionOf(from);
  }

  /// The permission named [name]. It throws [PermissionNotFoundException]
  /// when there is none.
  static Future<Permission> findByName(String name) async {
    Permission? found = await Permission().where('name', name).getFirst();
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

/// the id of [row], which must be saved
int _savedId(Model<dynamic> row) {
  Object? id = row.tempIdValue;
  if (id is int) return id;
  throw StateError('Save the ${row.runtimeType} first: it has no id.');
}
