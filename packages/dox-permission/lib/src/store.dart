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

  /// [attempts] > 1 runs [body] again after a deadlock (not inside a
  /// transaction of the caller: that one has to run again as a whole).
  static Future<R> transaction<R>(
    Future<R> Function() body, {
    String? connection,
    int attempts = 1,
  }) {
    return QueryBuilder.transaction(
      body,
      attempts: attempts,
      connection: connection ?? Permissions.connection,
    );
  }

  static int toInt(Object? value) => int.parse('$value');

  /// The ids of [names] in `roles` or `permissions` ([target]). It throws
  /// [RoleNotFoundException] or [PermissionNotFoundException] when a name
  /// is not there. It reads the write database, not a replica: a write
  /// follows.
  /// [connection] (here and in the other methods) is the connection of
  /// a model loaded with `withConnection`; null is
  /// `Permissions.connection`.
  /// [lock]: see [sync].
  static Future<List<int>> ids(
    String target,
    List<String> names, [
    String? connection,
    bool lock = false,
  ]) async {
    names.forEach(checkName);
    Set<String> wanted = names.toSet();
    if (wanted.isEmpty) return <int>[];
    QueryBuilder<Map<String, dynamic>> query = table(
      target,
      connection,
    ).onWriteConnection().select(<String>['id', 'name']);
    if (lock && query.dbDriver.getName() == Driver.mysql) query.sharedLock();
    List<Map<String, dynamic>> rows = await query.whereIn('name', wanted).get();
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
  ///
  /// The order matters when syncs run at the same time:
  /// - The names are read before the transaction. MariaDB
  ///   (innodb_snapshot_isolation) refuses to change a row that changed
  ///   after the first plain read of the transaction (error 1020). In a
  ///   transaction of the caller they are read inside it, so on MySQL
  ///   the read takes a shared lock: it is not a plain read. A role that
  ///   is deleted after the read breaks the foreign key of the insert,
  ///   so the sync throws and changes nothing.
  /// - The insert is before the delete. On MySQL a delete that finds no
  ///   row locks the gap, and two new users then wait for each other.
  ///   The ids are sorted, so two inserts lock the rows in one order.
  ///   Syncs of one user can still deadlock there, so it tries again.
  ///
  /// The insert skips a row that is there by the unique index of
  /// `PermissionTables.up`. A table without it gets the row twice: the
  /// checks still work, and a remove takes both.
  static Future<void> sync(
    String pivot,
    Map<String, Object> owner,
    String column,
    String target,
    List<String> names, [
    String? connection,
  ]) async {
    List<int> wanted = (await ids(target, names, connection, true))..sort();
    await transaction(
      () async {
        await _lockOwner(pivot, owner, connection);
        await link(pivot, owner, column, wanted, connection);
        QueryBuilder<Map<String, dynamic>> old = _own(pivot, owner, connection);
        if (wanted.isNotEmpty) old = old.whereNotIn(column, wanted);
        await old.delete();
      },
      connection: connection,
      attempts: 3,
    );
  }

  /// Postgres only: a second sync of [owner] waits here until the first
  /// one is committed. Without it, neither sees the new rows of the
  /// other, and the owner keeps the rows of both. The lock is a number
  /// made from the text, and it ends with the transaction. MySQL locks
  /// the rows, and SQLite runs one write transaction at a time.
  static Future<void> _lockOwner(
    String pivot,
    Map<String, Object> owner,
    String? connection,
  ) async {
    if (table(pivot, connection).dbDriver.getName() != Driver.postgres) return;
    await QueryBuilder.query(
      'SELECT 1 FROM pg_advisory_xact_lock(hashtextextended(@key, 0))',
      substitutionValues: <String, dynamic>{
        'key': 'dox_permission:$pivot:${owner.values.join(':')}',
      },
      connection: connection ?? Permissions.connection,
    );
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
