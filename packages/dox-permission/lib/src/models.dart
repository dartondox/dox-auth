// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_orm/dox_orm.dart';

import 'permission_tables.dart';
import 'permissions.dart';
import 'store.dart';

part 'models.g.dart';

/// A role, like `admin`. It has permissions, and users have roles. Its
/// methods run on the connection of the model: `Permissions.connection`,
/// or the one of `withConnection`.
/// ```
/// Role admin = await Role.findOrCreate('admin');
/// await admin.givePermissionTo('edit posts');
/// await admin.hasPermissionTo('edit posts'); // true
/// ```
/// A change to the permissions of a role (also through the relation:
/// `attach`, `detach`, `sync`, `syncWithoutDetaching`, `toggle`), or a
/// delete of the role (also a query delete), also drops the users of the
/// role from the auth user cache
/// (`JwtAuthDriver(userCacheTtl: ...)`) after the commit. See
/// [forgetCachedUsers].
@DoxModel(table: PermissionTables.roles)
class Role extends RoleGenerator with _PermissionModel<Role> {
  /// the unique name
  @Column()
  @override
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
    await _forgetLater(connection, await _usersFor(<Object>[_id]));
  }

  /// the users of the roles [ids]
  @override
  Future<Set<(String, Object)>> _usersFor(List<Object> ids) {
    return _usersOf(
      connection,
      () => <QueryBuilder<Map<String, dynamic>>>[
        Store.table(
          PermissionTables.userRoles,
          connection,
        ).select(<String>['user_type', 'user_id']).whereIn('role_id', ids),
      ],
      ids,
    );
  }

  /// Gives this role the permission [name]. It throws
  /// [PermissionNotFoundException] when there is no such permission.
  /// ```
  /// await admin.givePermissionTo('edit posts');
  /// ```
  Future<void> givePermissionTo(String name) async {
    List<int> ids = await Store.ids(PermissionTables.permissions, <String>[
      name,
    ], connection);
    await Store.link(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      ids,
      connection,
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
    ], connection);
    await Store.unlink(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      ids.single,
      connection,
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
      connection,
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
        await Store.table(PermissionTables.rolePermissions, connection)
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
class Permission extends PermissionGenerator with _PermissionModel<Permission> {
  /// the unique name
  @Column()
  @override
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

  /// the users that have the permissions [ids], directly or through a
  /// role
  @override
  Future<Set<(String, Object)>> _usersFor(List<Object> ids) {
    return _usersOf(
      connection,
      () => <QueryBuilder<Map<String, dynamic>>>[
        Store.table(PermissionTables.userPermissions, connection)
            .select(<String>['user_type', 'user_id'])
            .whereIn('permission_id', ids),
        Store.table(PermissionTables.userRoles, connection)
            .select(<String>['user_roles.user_type', 'user_roles.user_id'])
            .join(
              PermissionTables.rolePermissions,
              'role_permissions.role_id',
              'user_roles.role_id',
            )
            .whereIn('role_permissions.permission_id', ids),
      ],
      ids,
    );
  }
}

/// The (user table, id) of the users that [queries] find, each once,
/// when a guard keeps users in a cache. Else none, and no query runs.
/// A failed read is reported, not thrown: it runs around a write.
Future<Set<(String, Object)>> _usersOf(
  String? connection,
  List<QueryBuilder<Map<String, dynamic>>> Function() queries,
  List<Object> ids,
) async {
  Set<(String, Object)> users = <(String, Object)>{};
  if (ids.isEmpty || !Auth.hasUserCache) return users;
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

/// drops [users] from the user cache after the commit of [connection]
Future<void> _forgetLater(
  String? connection,
  Set<(String, Object)> users,
) async {
  if (users.isEmpty) return;
  await QueryBuilder.afterCommit(() async {
    // ponytail: one cache write per user, so a role or permission with
    // many users costs many writes. Upgrade: one "fresh after" key per
    // role, read by the auth check of each user.
    for ((String, Object) user in users) {
      await Auth.forgetCachedUserById(user.$1, user.$2);
    }
  }, connection: connection);
}

/// The shared parts of [Role] and [Permission]:
/// - their queries (and relations) use `Permissions.connection` when the
///   app set no connection with `withConnection`. An explicit one wins.
/// - every write that can change the permissions of users (a delete,
///   also a query delete, and the many-to-many writes of dox_orm on the
///   relation) drops those users from the auth user cache after the
///   commit. Each read runs only when a guard keeps users in a cache.
// ponytail: a @DoxModel connection option in dox_orm would replace the
// connection part
mixin _PermissionModel<T> on Model<T> {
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

  /// the users whose permissions depend on the rows [ids] of this table
  Future<Set<(String, Object)>> _usersFor(List<Object> ids);

  /// the unique name (a column of the model)
  String? get name;
  set name(String? value);

  /// Renames this role or permission. It throws [InvalidNameException]
  /// for a bad name, and [NameTakenException] when another row has the
  /// name; then nothing changes. The users that hold the old name leave
  /// the auth user cache after the commit. A plain `save()` with a new
  /// `name` does the same.
  /// ```
  /// await role.rename('editor');
  /// ```
  Future<void> rename(String name) async {
    String? old = this.name;
    this.name = name;
    try {
      await save();
    } catch (_) {
      this.name = old;
      rethrow;
    }
  }

  /// Saves the row. A new or changed name is checked first (see
  /// [rename]), and a rename drops the users that hold the old name from
  /// the auth user cache after the commit.
  @override
  Future<bool> save() async {
    bool renamed = exists && isDirty('name');
    if (!exists || renamed) Store.checkName(name ?? '');
    if (!renamed) return super.save();
    String wanted = name!;
    Object id = tempIdValue as Object;
    // ponytail: two renames to the same name at once: the unique key
    // stops the second one with a database error, not this check
    List<Map<String, dynamic>> rows = await Store.table(
      tableName,
      connection,
    ).select(<String>['id', 'name']).where('name', wanted).get();
    if (rows.any(
      (Map<String, dynamic> row) =>
          row['name'] == wanted && '${row['id']}' != '$id',
    )) {
      throw NameTakenException(
        tableName == PermissionTables.roles ? 'role' : 'permission',
        wanted,
      );
    }
    Set<(String, Object)> users = await _usersFor(<Object>[id]);
    bool saved = await super.save();
    if (saved) await _forgetLater(connection, users);
    return saved;
  }

  /// Deletes the row (or, as a query, the rows that match). The users
  /// that lose a permission leave the auth user cache after the commit.
  @override
  Future<int> delete() => _delete(super.delete);

  /// Deletes like [delete].
  @override
  Future<int> forceDelete() => _delete(super.forceDelete);

  /// true inside [_delete]: a query delete of dox_orm calls
  /// forceDelete() again, and the users are read once
  bool _deleting = false;

  Future<int> _delete(Future<int> Function() delete) async {
    if (_deleting) return delete();
    _deleting = true;
    try {
      return await _deleteOnce(delete);
    } finally {
      _deleting = false;
    }
  }

  Future<int> _deleteOnce(Future<int> Function() delete) async {
    // read before the delete: the foreign keys remove the rows
    List<Object> ids = <Object>[?(tempIdValue as Object?)];
    if (ids.isEmpty && Auth.hasUserCache) {
      ids = <Object>[for (Object? id in await pluck(primaryKey)) ?id];
    }
    Set<(String, Object)> users = await _usersFor(ids);
    int count = await delete();
    if (count > 0) await _forgetLater(connection, users);
    return count;
  }

  /// runs the many-to-many write [write], and drops the users it can
  /// touch: the users of this row before and after it
  Future<R> _relationWrite<R>(Future<R> Function() write) async {
    Object? id = tempIdValue;
    List<Object> ids = <Object>[?id];
    Set<(String, Object)> users = await _usersFor(ids);
    R result = await write();
    users.addAll(await _usersFor(ids));
    await _forgetLater(connection, users);
    return result;
  }

  /// `attach` of dox_orm, then the users of this row leave the auth
  /// user cache after the commit.
  /// ```
  /// await role.attach('permissions', permission.id);
  /// ```
  Future<void> attach(
    String relation,
    dynamic ids, [
    Map<String, dynamic> values = const <String, dynamic>{},
  ]) {
    return _relationWrite(
      () => ManyToManyWrites<T>(this).attach(relation, ids, values),
    );
  }

  /// `detach` of dox_orm (all rows when [ids] is not given), then the
  /// users of this row leave the auth user cache after the commit.
  Future<int> detach(String relation, [Object? ids = const _AllIds()]) {
    return _relationWrite(
      () => ids is _AllIds
          ? ManyToManyWrites<T>(this).detach(relation)
          : ManyToManyWrites<T>(this).detach(relation, ids),
    );
  }

  /// `sync` of dox_orm, then the users of this row leave the auth user
  /// cache after the commit.
  Future<PivotSyncResult> sync(
    String relation,
    dynamic ids, {
    bool detaching = true,
  }) {
    return _relationWrite(
      () => ManyToManyWrites<T>(this).sync(relation, ids, detaching: detaching),
    );
  }

  /// `syncWithoutDetaching` of dox_orm, then the users of this row leave
  /// the auth user cache after the commit.
  Future<PivotSyncResult> syncWithoutDetaching(String relation, dynamic ids) {
    return sync(relation, ids, detaching: false);
  }

  /// `toggle` of dox_orm, then the users of this row leave the auth user
  /// cache after the commit.
  Future<PivotSyncResult> toggle(String relation, dynamic ids) {
    return _relationWrite(
      () => ManyToManyWrites<T>(this).toggle(relation, ids),
    );
  }
}

/// the default of [_PermissionModel.detach]: every related row
class _AllIds {
  const _AllIds();
}

/// the id of [row], which must be saved
int _savedId(Model<dynamic> row) {
  Object? id = row.tempIdValue;
  if (id is int) return id;
  throw StateError('Save the ${row.runtimeType} first: it has no id.');
}
