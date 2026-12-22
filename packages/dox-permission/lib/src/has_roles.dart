import 'package:dox_auth/dox_auth.dart';
import 'package:dox_orm/dox_orm.dart';

import 'permission_tables.dart';
import 'permissions.dart';
import 'store.dart';

/// Roles and permissions for a user model. Add it to the model:
/// ```
/// class User extends UserGenerator with HasRoles<User> {}
///
/// await user.assignRole('editor');
/// await user.givePermissionTo('publish posts');
/// await user.hasRole('editor'); // true
/// await user.hasPermissionTo('edit posts'); // direct or through a role
/// ```
/// The rows of a user are kept with the table name of the model
/// (`user_type`) and its primary key. So two user models, like `users`
/// and `admins`, do not share roles, also when their ids are the same.
///
/// The first check loads the role and permission names of the user in
/// one query and keeps them on this model. Later checks read them from
/// memory. Inside an open transaction nothing is kept, so a rollback
/// leaves no old names. A write through this mixin clears them.
///
/// A model that lives longer than a request keeps its names too. The one
/// that matters is the `JwtAuthDriver(userCacheTtl: ...)` user cache: it
/// gives the same model to every request for that time. So a write
/// through this mixin also calls `Auth.forgetCachedUser`, after the
/// commit:
/// - with `revocation: true` the next request loads the user again on
///   every isolate and server,
/// - with `revocation` off only on this isolate. The other isolates see
///   the change after `userCacheTtl`, like any other change to the user.
///
/// A `Role` change (eg. `Role.givePermissionTo`, or a delete of the
/// role) drops every user of the role from the user cache in the same
/// way (see `Role.forgetCachedUsers`). A delete of a `Permission` drops
/// every user that had it, directly or through a role. A model that the app already
/// holds sees it after [forgetPermissions], or on a new model.
///
/// The cache key is the id as it was stored when the user logged in.
/// When the id you have may differ in case (eg. an upper-case uuid from
/// a URL), load the user first and change that model. Else the cache
/// entry is not dropped, and other requests see the change after
/// `userCacheTtl`.
///
/// `delete()` and `forceDelete()` of the model also remove the role and
/// permission rows of the user, so a new user with the same id does not
/// get them. A soft delete keeps them, for a restore. A model that
/// overrides `delete()` or `forceDelete()` must call `super`. A query
/// delete (`User().where('id', 1).delete()`) or plain SQL does not run
/// this: use `PermissionTables.up(usersTable: ...)` (a foreign key) or
/// remove the rows yourself.
///
/// A name that is not in the database gives false in a check. In a write
/// it throws [RoleNotFoundException] or [PermissionNotFoundException].
mixin HasRoles<T> on Model<T> {
  // ponytail: kept per model, no shared cache. Each new model (eg. each
  // request) runs one query on its first check. Add an optional cache
  // bridge package when that one query costs too much.
  Future<_Grants>? _grants;

  /// Gives this user the role [name].
  /// ```
  /// await user.assignRole('editor');
  /// ```
  Future<void> assignRole(String name) => _write(() async {
    List<int> ids = await Store.ids(PermissionTables.roles, <String>[name]);
    await Store.link(PermissionTables.userRoles, _owner, 'role_id', ids);
  });

  /// Takes the role [name] from this user.
  Future<void> removeRole(String name) => _write(() async {
    List<int> ids = await Store.ids(PermissionTables.roles, <String>[name]);
    await Store.unlink(PermissionTables.userRoles, _owner, 'role_id', ids[0]);
  });

  /// Gives this user exactly the roles [names], and takes the others. It
  /// runs in one transaction: when a name is not found, nothing changes.
  /// ```
  /// await user.syncRoles(<String>['editor', 'writer']);
  /// ```
  Future<void> syncRoles(List<String> names) => _write(() {
    return Store.sync(
      PermissionTables.userRoles,
      _owner,
      'role_id',
      PermissionTables.roles,
      names,
    );
  });

  /// Gives this user the permission [name] directly (not through a role).
  /// ```
  /// await user.givePermissionTo('publish posts');
  /// ```
  Future<void> givePermissionTo(String name) => _write(() async {
    List<int> ids = await Store.ids(PermissionTables.permissions, <String>[
      name,
    ]);
    await Store.link(
      PermissionTables.userPermissions,
      _owner,
      'permission_id',
      ids,
    );
  });

  /// Takes the direct permission [name] from this user. A permission
  /// through a role stays.
  Future<void> revokePermissionTo(String name) => _write(() async {
    List<int> ids = await Store.ids(PermissionTables.permissions, <String>[
      name,
    ]);
    await Store.unlink(
      PermissionTables.userPermissions,
      _owner,
      'permission_id',
      ids[0],
    );
  });

  /// Gives this user exactly the direct permissions [names], and takes the
  /// other direct ones. It runs in one transaction.
  Future<void> syncPermissions(List<String> names) => _write(() {
    return Store.sync(
      PermissionTables.userPermissions,
      _owner,
      'permission_id',
      PermissionTables.permissions,
      names,
    );
  });

  /// true when this user has the role [name].
  /// ```
  /// if (await user.hasRole('admin')) { ... }
  /// ```
  Future<bool> hasRole(String name) async {
    return (await _load()).roles.contains(name);
  }

  /// true when this user has at least one of the roles [names].
  Future<bool> hasAnyRole(List<String> names) async {
    _Grants grants = await _load();
    return names.any(grants.roles.contains);
  }

  /// true when this user has every role of [names]. An empty list gives
  /// false.
  Future<bool> hasAllRoles(List<String> names) async {
    _Grants grants = await _load();
    return names.isNotEmpty && names.every(grants.roles.contains);
  }

  /// The role names of this user.
  Future<List<String>> roleNames() async => (await _load()).roles.toList();

  /// true when this user has the permission [name], directly or through
  /// one of its roles.
  /// ```
  /// if (await user.hasPermissionTo('edit posts')) { ... }
  /// ```
  Future<bool> hasPermissionTo(String name) async {
    return (await _load()).all.contains(name);
  }

  /// true when this user has the permission [name] directly, not only
  /// through a role.
  Future<bool> hasDirectPermission(String name) async {
    return (await _load()).direct.contains(name);
  }

  /// The permission names of this user: the direct ones and the ones of
  /// its roles.
  Future<List<String>> permissionNames() async => (await _load()).all.toList();

  /// Clears the role and permission names kept on this model. The next
  /// check loads them again.
  void forgetPermissions() => _grants = null;

  /// the key of this user in the pivot tables
  /// Deletes this user, and its role and permission rows when the row
  /// is really gone (not on a soft delete).
  @override
  Future<int> delete() {
    if (tempIdValue == null || isSoftDeletes) return super.delete();
    return _deleteWithGrants(super.delete);
  }

  /// Deletes this user for good, with its role and permission rows.
  @override
  Future<int> forceDelete() {
    if (tempIdValue == null) return super.forceDelete();
    return _deleteWithGrants(super.forceDelete);
  }

  Future<int> _deleteWithGrants(Future<int> Function() delete) async {
    _grants = null;
    Object? id = tempIdValue;
    // an id that a write refuses has no rows (and on MySQL could match
    // the rows of another id)
    bool hasRows = (id is int || id is String) && _idProblem(id!) == null;
    int count = await Store.transaction(() async {
      int deleted = await delete();
      if (deleted > 0 && hasRows) {
        for (String pivot in <String>[
          PermissionTables.userRoles,
          PermissionTables.userPermissions,
        ]) {
          await Store.table(pivot)
              .where('user_type', tableName)
              .where('user_id', id)
              .delete();
        }
      }
      return deleted;
    });
    if (count > 0) {
      await QueryBuilder.afterCommit(
        () => Auth.forgetCachedUser(this),
        connection: Permissions.connection,
      );
    }
    return count;
  }

  /// why a write can not use the id [id], or null
  static String? _idProblem(Object id) {
    if (id is! String) return null;
    // MySQL finds 'abc' for 'abc ' even with the exact collation, so a
    // write for one would change the rows of the other
    if (id != id.trim()) return 'has a space at the start or end';
    // longer than the column: MySQL in a mode that is not strict would
    // cut it, so the rows would belong to its first 255 characters
    if (id.length > 255) return 'is longer than 255 characters';
    return null;
  }

  Map<String, Object> get _owner {
    Object? id = tempIdValue;
    String? problem = id == null ? null : _idProblem(id);
    if (problem != null) throw ArgumentError.value(id, 'id', problem);
    if (id is int || id is String) {
      return <String, Object>{'user_type': tableName, 'user_id': id as Object};
    }
    throw StateError(
      'Save the $runtimeType first: it needs an int or String id, not $id.',
    );
  }

  Future<void> _write(Future<void> Function() body) async {
    // cleared before and after: a check that starts during the write
    // must not keep the old names
    _grants = null;
    try {
      await body();
    } finally {
      _grants = null;
    }
    await QueryBuilder.afterCommit(
      () => Auth.forgetCachedUser(this),
      connection: Permissions.connection,
    );
  }

  Future<_Grants> _load() {
    Future<_Grants>? grants = _grants;
    if (grants != null) return grants;
    Object? id = tempIdValue;
    if (id is! int && id is! String) return Future<_Grants>.value(_Grants());
    Future<_Grants> loading = _Grants.load(tableName, id!);
    // a rollback would leave names that were never saved
    if (SqlQueryBuilder()
        .getDBDriver(Permissions.connection)
        .hasOpenTransaction) {
      return loading;
    }
    _grants = loading;
    // a failed load is not kept, so the next check tries again
    loading.catchError((Object _) {
      if (identical(_grants, loading)) _grants = null;
      return _Grants();
    });
    return loading;
  }
}

/// the names of one user
class _Grants {
  static final RegExp _uuid = RegExp(
    r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$',
  );

  final Set<String> roles = <String>{};
  final Set<String> direct = <String>{};
  final Set<String> all = <String>{};

  /// one query: the roles with their permissions, and the direct
  /// permissions
  static Future<_Grants> load(String type, Object id) async {
    QueryBuilder<Map<String, dynamic>> viaRoles =
        Store.table(PermissionTables.userRoles)
            .selectRaw(
              'user_roles.user_type AS owner_type, '
              'user_roles.user_id AS owner_id, '
              'roles.name AS role_name, permissions.name AS perm_name',
            )
            .join(PermissionTables.roles, 'roles.id', 'user_roles.role_id')
            .leftJoin(
              PermissionTables.rolePermissions,
              'role_permissions.role_id',
              'user_roles.role_id',
            )
            .leftJoin(
              PermissionTables.permissions,
              'permissions.id',
              'role_permissions.permission_id',
            )
            .where('user_roles.user_type', type)
            .where('user_roles.user_id', id);
    QueryBuilder<Map<String, dynamic>> direct =
        Store.table(PermissionTables.userPermissions)
            .selectRaw(
              'user_permissions.user_type AS owner_type, '
              'user_permissions.user_id AS owner_id, '
              'NULL AS role_name, permissions.name AS perm_name',
            )
            .join(
              PermissionTables.permissions,
              'permissions.id',
              'user_permissions.permission_id',
            )
            .where('user_permissions.user_type', type)
            .where('user_permissions.user_id', id);

    // checked in Dart too: MySQL ignores spaces at the end ('abc ' finds
    // 'abc'), and a text id that follows the collation of a users key
    // has no case. Only a uuid has no case: Postgres gives it back in
    // lower case.
    String want = '$id';
    bool uuid = _uuid.hasMatch(want);
    _Grants grants = _Grants();
    for (Map<String, dynamic> row in await viaRoles.unionAll(direct).get()) {
      String owner = '${row['owner_id']}';
      bool same =
          owner == want || (uuid && owner.toLowerCase() == want.toLowerCase());
      if (row['owner_type'] != type || !same) continue;
      Object? role = row['role_name'];
      Object? perm = row['perm_name'];
      if (role != null) grants.roles.add('$role');
      if (perm == null) continue;
      grants.all.add('$perm');
      if (role == null) grants.direct.add('$perm');
    }
    return grants;
  }
}
