// GENERATED CODE - DO NOT MODIFY BY HAND

part of 'models.dart';

// **************************************************************************
// Generator: DoxModelBuilder
// **************************************************************************

// ignore_for_file: always_specify_types

class RoleGenerator extends Model<Role> implements JsonWritable, JsonReadable {
  @override
  String get primaryKey => 'id';

  @override
  Map<String, dynamic> get timestampsColumn => const <String, dynamic>{
    'created_at': 'created_at',
    'updated_at': 'updated_at',
  };

  @override
  String get tableName => 'roles';

  int? get id => tempIdValue as int?;

  set id(int? val) => tempIdValue = val;

  Role query() => Role();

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
  List<String> get preloadList => const <String>[];

  @override
  Map<String, Function> get relationsResultMatcher => const <String, Function>{
    'permissions': getPermissions,
  };

  @override
  Map<String, Function> get relationsQueryMatcher => const <String, Function>{
    'permissions': queryPermissions,
  };

  static Future<void> getPermissions(List<Model<Role>> list) async {
    var result = await getManyToMany<Role, Permission>(
      queryPermissions(list),
      list,
    );
    for (dynamic i in list) {
      i.permissions = result[i.tempIdValue.toString()] ?? <Permission>[];
    }
  }

  static Permission? queryPermissions(List<Model<Role>> list) {
    return manyToMany<Role, Permission>(
      list,
      () => Permission(),
      localKey: 'id',
      relatedKey: 'id',
      pivotForeignKey: 'role_id',
      pivotRelatedForeignKey: 'permission_id',
      pivotTable: 'role_permissions',
    );
  }

  @override
  Role fromMap(Map<String, dynamic> m) => Role()
    ..id = m['id'] as int?
    ..name = switch (m['name']) {
      String v => v,
      null => null,
      num v => '$v',
      Object? v => v as String?,
    }
    ..createdAt = switch (m['created_at']) {
      DateTime? v => v,
      Object? v => DateTime.parse(v as String),
    }
    ..updatedAt = switch (m['updated_at']) {
      DateTime? v => v,
      Object? v => DateTime.parse(v as String),
    };
  @override
  Map<String, dynamic> columnsToMap() {
    Role instance = this as Role;
    Map<String, dynamic> map = <String, dynamic>{
      'id': instance.id,
      'name': instance.name,
      'created_at': instance.createdAt?.toIso8601String(),
      'updated_at': instance.updatedAt?.toIso8601String(),
    };

    return map;
  }

  @override
  dynamic $columnValue(String column) {
    Role instance = this as Role;
    switch (column) {
      case 'id':
        return instance.id;
      case 'name':
        return instance.name;
      case 'created_at':
        return instance.createdAt?.toIso8601String();
      case 'updated_at':
        return instance.updatedAt?.toIso8601String();
    }
    return super.$columnValue(column);
  }

  @override
  Map<String, dynamic> convertToMap(dynamic i) {
    Role instance = i as Role;
    Map<String, dynamic> map = instance.columnsToMap();

    List<String> preload = getPreload();
    if (preload.contains('permissions')) {
      map['permissions'] = toMap(instance.permissions);
    }

    return map;
  }

  @override
  Map<String, Type> get $decimalColumns => const <String, Type>{'name': String};

  @override
  bool setColumnValue(String column, dynamic value) {
    Role instance = this as Role;
    switch (column) {
      case 'id':
        if (value is! int?) return false;
        instance.id = value;
        return true;
      case 'name':
        if (value is num) value = '$value';
        if (value is! String?) return false;
        instance.name = value;
        return true;
      case 'created_at':
        if (value is! DateTime?) return false;
        instance.createdAt = value;
        return true;
      case 'updated_at':
        if (value is! DateTime?) return false;
        instance.updatedAt = value;
        return true;
    }
    return false;
  }

  @override
  bool $copyColumnsFrom(Model<Role> other) {
    Role o = other as Role;
    (this as Role)
      ..id = o.id
      ..name = o.name
      ..createdAt = o.createdAt
      ..updatedAt = o.updatedAt;
    return true;
  }

  @override
  void writeJson(JsonWriter w) {
    List<String>? hide = $jsonHidden;
    // a class that extends the model can have its own toJson()
    if (hide == null || runtimeType != Role) {
      w.value(toJson());
      return;
    }
    bool all = hide.isEmpty;
    Role instance = this as Role;
    w.startObject();
    if (all || !hide.contains('id')) {
      w.key('id');
      w.integer(instance.id);
    }
    if (all || !hide.contains('name')) {
      w.key('name');
      w.string(instance.name);
    }
    if (all || !hide.contains('created_at')) {
      w.key('created_at');
      w.dateTime(instance.createdAt);
    }
    if (all || !hide.contains('updated_at')) {
      w.key('updated_at');
      w.dateTime(instance.updatedAt);
    }
    List<String> preload = getPreload();
    if (preload.contains('permissions') &&
        (all || !hide.contains('permissions'))) {
      w.key('permissions');
      w.value(instance.permissions);
    }
    w.endObject();
  }

  @override
  Object? readJson(String key, Object? missing) {
    List<String>? hide = $jsonHidden;
    // a class that extends the model can have its own toJson()
    if (hide == null || runtimeType != Role || hide.contains(key)) {
      return missing;
    }
    Role instance = this as Role;
    switch (key) {
      case 'id':
        return instance.id;
      case 'name':
        return instance.name;
      case 'created_at':
        return instance.createdAt?.toIso8601String();
      case 'updated_at':
        return instance.updatedAt?.toIso8601String();
    }
    return missing;
  }
}

// ignore_for_file: always_specify_types

class PermissionGenerator extends Model<Permission>
    implements JsonWritable, JsonReadable {
  @override
  String get primaryKey => 'id';

  @override
  Map<String, dynamic> get timestampsColumn => const <String, dynamic>{
    'created_at': 'created_at',
    'updated_at': 'updated_at',
  };

  @override
  String get tableName => 'permissions';

  int? get id => tempIdValue as int?;

  set id(int? val) => tempIdValue = val;

  Permission query() => Permission();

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
  List<String> get preloadList => const <String>[];

  @override
  Map<String, Function> get relationsResultMatcher => const <String, Function>{
    'roles': getRoles,
  };

  @override
  Map<String, Function> get relationsQueryMatcher => const <String, Function>{
    'roles': queryRoles,
  };

  static Future<void> getRoles(List<Model<Permission>> list) async {
    var result = await getManyToMany<Permission, Role>(queryRoles(list), list);
    for (dynamic i in list) {
      i.roles = result[i.tempIdValue.toString()] ?? <Role>[];
    }
  }

  static Role? queryRoles(List<Model<Permission>> list) {
    return manyToMany<Permission, Role>(
      list,
      () => Role(),
      localKey: 'id',
      relatedKey: 'id',
      pivotForeignKey: 'permission_id',
      pivotRelatedForeignKey: 'role_id',
      pivotTable: 'role_permissions',
    );
  }

  @override
  Permission fromMap(Map<String, dynamic> m) => Permission()
    ..id = m['id'] as int?
    ..name = switch (m['name']) {
      String v => v,
      null => null,
      num v => '$v',
      Object? v => v as String?,
    }
    ..createdAt = switch (m['created_at']) {
      DateTime? v => v,
      Object? v => DateTime.parse(v as String),
    }
    ..updatedAt = switch (m['updated_at']) {
      DateTime? v => v,
      Object? v => DateTime.parse(v as String),
    };
  @override
  Map<String, dynamic> columnsToMap() {
    Permission instance = this as Permission;
    Map<String, dynamic> map = <String, dynamic>{
      'id': instance.id,
      'name': instance.name,
      'created_at': instance.createdAt?.toIso8601String(),
      'updated_at': instance.updatedAt?.toIso8601String(),
    };

    return map;
  }

  @override
  dynamic $columnValue(String column) {
    Permission instance = this as Permission;
    switch (column) {
      case 'id':
        return instance.id;
      case 'name':
        return instance.name;
      case 'created_at':
        return instance.createdAt?.toIso8601String();
      case 'updated_at':
        return instance.updatedAt?.toIso8601String();
    }
    return super.$columnValue(column);
  }

  @override
  Map<String, dynamic> convertToMap(dynamic i) {
    Permission instance = i as Permission;
    Map<String, dynamic> map = instance.columnsToMap();

    List<String> preload = getPreload();
    if (preload.contains('roles')) {
      map['roles'] = toMap(instance.roles);
    }

    return map;
  }

  @override
  Map<String, Type> get $decimalColumns => const <String, Type>{'name': String};

  @override
  bool setColumnValue(String column, dynamic value) {
    Permission instance = this as Permission;
    switch (column) {
      case 'id':
        if (value is! int?) return false;
        instance.id = value;
        return true;
      case 'name':
        if (value is num) value = '$value';
        if (value is! String?) return false;
        instance.name = value;
        return true;
      case 'created_at':
        if (value is! DateTime?) return false;
        instance.createdAt = value;
        return true;
      case 'updated_at':
        if (value is! DateTime?) return false;
        instance.updatedAt = value;
        return true;
    }
    return false;
  }

  @override
  bool $copyColumnsFrom(Model<Permission> other) {
    Permission o = other as Permission;
    (this as Permission)
      ..id = o.id
      ..name = o.name
      ..createdAt = o.createdAt
      ..updatedAt = o.updatedAt;
    return true;
  }

  @override
  void writeJson(JsonWriter w) {
    List<String>? hide = $jsonHidden;
    // a class that extends the model can have its own toJson()
    if (hide == null || runtimeType != Permission) {
      w.value(toJson());
      return;
    }
    bool all = hide.isEmpty;
    Permission instance = this as Permission;
    w.startObject();
    if (all || !hide.contains('id')) {
      w.key('id');
      w.integer(instance.id);
    }
    if (all || !hide.contains('name')) {
      w.key('name');
      w.string(instance.name);
    }
    if (all || !hide.contains('created_at')) {
      w.key('created_at');
      w.dateTime(instance.createdAt);
    }
    if (all || !hide.contains('updated_at')) {
      w.key('updated_at');
      w.dateTime(instance.updatedAt);
    }
    List<String> preload = getPreload();
    if (preload.contains('roles') && (all || !hide.contains('roles'))) {
      w.key('roles');
      w.value(instance.roles);
    }
    w.endObject();
  }

  @override
  Object? readJson(String key, Object? missing) {
    List<String>? hide = $jsonHidden;
    // a class that extends the model can have its own toJson()
    if (hide == null || runtimeType != Permission || hide.contains(key)) {
      return missing;
    }
    Permission instance = this as Permission;
    switch (key) {
      case 'id':
        return instance.id;
      case 'name':
        return instance.name;
      case 'created_at':
        return instance.createdAt?.toIso8601String();
      case 'updated_at':
        return instance.updatedAt?.toIso8601String();
    }
    return missing;
  }
}
