import 'dart:async';
import 'dart:io';

import 'package:dox_core/command.dart';
import 'package:dox_permission/commands.dart';
import 'package:test/test.dart';

void main() {
  late Directory folder;

  setUp(() {
    folder = Directory.systemTemp.createTempSync('dox_permission_table_');
  });

  tearDown(() {
    exitCode = 0;
    folder.deleteSync(recursive: true);
  });

  List<File> files() => folder.listSync().whereType<File>().toList();

  PermissionTableCommand command() =>
      PermissionTableCommand(migrations: MigrationFile(folder: folder));

  test('commands has permission:table', () {
    expect(commands.map((Command c) => c.name), contains('permission:table'));
  });

  test('writes the migration once', () async {
    await command().run(<String>[]);
    expect(files(), hasLength(1));
    expect(files().first.path, endsWith('_create_permission_tables.dart'));
    String source = files().first.readAsStringSync();
    expect(source, contains('PermissionTables.up(schema);'));
    expect(source, contains('PermissionTables.down(schema);'));
    expect(exitCode, 0);

    await command().run(<String>[]);
    expect(files(), hasLength(1));
    expect(exitCode, 1);
  });

  test('flags set the options of PermissionTables.up', () async {
    await command().run(<String>[
      '--uuid',
      '--users-table=users',
      '--users-key=uid',
    ]);
    expect(exitCode, 0);
    expect(
      files().first.readAsStringSync(),
      contains(
        "PermissionTables.up(schema, uuidIds: true, usersTable: 'users', "
        "usersKey: 'uid');",
      ),
    );
  });

  test('--string-ids alone', () async {
    await command().run(<String>['--string-ids']);
    expect(exitCode, 0);
    expect(
      files().first.readAsStringSync(),
      contains('PermissionTables.up(schema, stringIds: true);'),
    );
  });

  test('a bad flag writes nothing', () async {
    for (List<String> args in <List<String>>[
      <String>['--nope'],
      <String>["--users-table=users'); drop"],
      <String>['--users-key=id id', '--users-table=users'],
      <String>['--users-table='],
      <String>['--uuid', '--string-ids'],
      <String>['--uuid', '--uuid'],
      <String>['--users-table=users', '--users-table=admins'],
    ]) {
      exitCode = 0;
      await command().run(args);
      expect(exitCode, 1, reason: '$args');
      expect(files(), isEmpty, reason: '$args');
    }
  });

  test('--users-key without --users-table warns', () async {
    List<String> lines = <String>[];
    await runZoned(
      () => command().run(<String>['--users-key=uid']),
      zoneSpecification: ZoneSpecification(
        print: (Zone self, ZoneDelegate parent, Zone zone, String line) {
          lines.add(line);
        },
      ),
    );
    expect(exitCode, 0);
    expect(lines, contains(contains('--users-key does nothing')));
    expect(
      files().first.readAsStringSync(),
      contains('PermissionTables.up(schema);'),
    );
  });
}
