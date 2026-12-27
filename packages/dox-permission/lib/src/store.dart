import 'package:dox_orm/dox_orm.dart';

import 'permission_tables.dart';
import 'permissions.dart';

/// The queries of dox_permission. Not exported. Every value is bound,
/// and every table and column name is a constant of this package.
class Store {
  /// a query on [name], on [connection] (or `Permissions.connection`)
  static QueryBuilder<Map<String, dynamic>> table(
    String name, [
    String? connection,
  ]) {
    QueryBuilder<Map<String, dynamic>> q = QueryBuilder.table(name);
    String? c = connection ?? Permissions.connection;
    return c == null ? q : q.withConnection(c);
  }

  static Future<R> transaction<R>(
    Future<R> Function() body, [
    String? connection,
  ]) {
    return QueryBuilder.transaction(
      body,
      connection: connection ?? Permissions.connection,
    );
  }

  static int toInt(Object? value) => int.parse('$value');

  /// The ids of [names] in `roles` or `permissions` ([target]). It throws
  /// [RoleNotFoundException] or [PermissionNotFoundException] when a name
  /// is not there.
  /// [connection] (here and in the other methods) is the connection of
  /// a model loaded with `withConnection`; null is
  /// `Permissions.connection`.
  static Future<List<int>> ids(
    String target,
    List<String> names, [
    String? connection,
  ]) async {
    names.forEach(checkName);
    Set<String> wanted = names.toSet();
    if (wanted.isEmpty) return <int>[];
    List<Map<String, dynamic>> rows = await table(
      target,
      connection,
    ).select(<String>['id', 'name']).whereIn('name', wanted).get();
    Map<String, int> found = <String, int>{
      for (Map<String, dynamic> row in rows) '${row['name']}': toInt(row['id']),
    };
    // compared in Dart too: a table made without the exact collation
    // finds `Admin` for `admin` on MySQL
    List<String> missing = <String>[
      for (String name in wanted)
        if (!found.containsKey(name)) name,
    ];
    if (missing.isNotEmpty) {
      throw target == PermissionTables.roles
          ? RoleNotFoundException(missing)
          : PermissionNotFoundException(missing);
    }
    return <int>[for (String name in wanted) found[name]!];
  }

  /// The id of the row named [name], made when it is not there. Safe when
  /// two calls make the same name at once.
  static Future<int> findOrCreate(String target, String name) async {
    checkName(name);
    DateTime now = DateTime.now().toUtc();
    await table(target).insertOrIgnore(<Map<String, dynamic>>[
      <String, dynamic>{'name': name, 'created_at': now, 'updated_at': now},
    ]);
    return (await ids(target, <String>[name])).single;
  }

  /// Every name that a write or a create uses comes here first. It
  /// throws [ArgumentError] for an empty name, a name with a space at
  /// the start or end (MySQL finds `admin` for `admin `, the others make
  /// a second role), or a name longer than the column (MySQL INSERT
  /// IGNORE would cut it).
  static void checkName(String name) {
    if (name.isEmpty || name.length > 255 || name != name.trim()) {
      throw InvalidNameException(name);
    }
  }

  /// Adds the rows of [owner] (eg. `{'role_id': 1}`) to each of [ids] in
  /// [column] of [pivot]. A row that is there already stays.
  static Future<void> link(
    String pivot,
    Map<String, Object> owner,
    String column,
    List<int> ids, [
    String? connection,
  ]) async {
    if (ids.isEmpty) return;
    QueryBuilder<Map<String, dynamic>> query = table(pivot, connection);
    List<Map<String, dynamic>> rows = <Map<String, dynamic>>[
      for (int id in ids) <String, dynamic>{...owner, column: id},
    ];
    // MySQL INSERT IGNORE also skips a row that breaks a foreign key, and
    // stores a bad value as 0. The upsert skips only a duplicate. The
    // others keep insertOrIgnore, which needs no unique index of exactly
    // these columns.
    if (query.dbDriver.getName() == Driver.mysql) {
      await query.upsert(rows, <String>[...owner.keys, column], <String>[]);
      return;
    }
    await query.insertOrIgnore(rows);
  }

  static Future<void> unlink(
    String pivot,
    Map<String, Object> owner,
    String column,
    int id, [
    String? connection,
  ]) async {
    await _own(pivot, owner, connection).where(column, id).delete();
  }

  /// Sets the rows of [owner] in [pivot] to [names] exactly, in one
  /// transaction. Nothing changes when a name is not found.
  // ponytail: two syncs of the same owner at once can end with the rows
  // of both (Postgres READ COMMITTED: each delete misses the other's new
  // rows). Lock the owner first (eg. SELECT ... FOR UPDATE on the user
  // row) if apps sync one user from two requests at once.
  static Future<void> sync(
    String pivot,
    Map<String, Object> owner,
    String column,
    String target,
    List<String> names, [
    String? connection,
  ]) {
    return transaction(() async {
      // The delete is first: it waits for another sync of this owner. A
      // read before it makes MariaDB (innodb_snapshot_isolation) refuse
      // the delete of rows that changed after the read (error 1020).
      await _own(pivot, owner, connection).delete();
      List<int> wanted = await ids(target, names, connection);
      await link(pivot, owner, column, wanted, connection);
    }, connection);
  }

  static QueryBuilder<Map<String, dynamic>> _own(
    String pivot,
    Map<String, Object> owner, [
    String? connection,
  ]) {
    QueryBuilder<Map<String, dynamic>> q = table(pivot, connection);
    for (MapEntry<String, Object> e in owner.entries) {
      q = q.where(e.key, e.value);
    }
    return q;
  }
}
