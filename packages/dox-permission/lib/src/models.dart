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
  }

  /// Gives this role exactly [names], and takes the others. It runs in
  /// one transaction: when a name is not found, nothing changes.
  /// ```
  /// await admin.syncPermissions(<String>['edit posts', 'delete posts']);
  /// ```
  Future<void> syncPermissions(List<String> names) {
    return Store.sync(
      PermissionTables.rolePermissions,
      _owner,
      'permission_id',
      PermissionTables.permissions,
      names,
    );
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
