// ignore_for_file: depend_on_referenced_packages
import 'dart:async';

import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart' hide Schema;
import 'package:dox_orm/dox_orm.dart';
import 'package:dox_permission/dox_permission.dart';
import 'package:dox_permission/src/store.dart';
import 'package:test/test.dart';

import 'support.dart';

void main() {
  setUpAll(() {
    Dox().initialize(AppConfig(appKey: 'k' * 32, totalIsolate: 1));
    SqlQueryBuilder.initializeWithDatabaseConfig(dbConfig);
  });

  for (String connection in <String>['sqlite', 'postgres', 'mysql']) {
    group(connection, skip: skipOf(connection), () => tests(connection));
  }
}

/// the queries that [body] runs
Future<int> queriesOf(Future<void> Function() body) async {
  int count = 0;
  void onQuery(QueryEvent e) => count++;
  SqlQueryBuilder().listen(onQuery);
  try {
    await body();
  } finally {
    SqlQueryBuilder().removeListener(onQuery);
  }
  return count;
}

void tests(String connection) {
  setUpAll(() => remakeTables(connection));

  setUp(() async {
    Gate.flush();
    Permissions.register(connection: connection);
    await emptyTables(connection);
    for (String name in <String>['edit posts', 'delete posts', 'publish']) {
      await Permission.findOrCreate(name);
    }
    Role editor = await Role.findOrCreate('editor');
    await editor.syncPermissions(<String>['edit posts', 'delete posts']);
    await Role.findOrCreate('admin');
  });

  tearDownAll(Gate.flush);

  test('a permission directly or through a role', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    await user.givePermissionTo('publish');

    expect(await user.hasPermissionTo('edit posts'), isTrue);
    expect(await user.hasPermissionTo('publish'), isTrue);
    expect(await user.hasDirectPermission('publish'), isTrue);
    expect(await user.hasDirectPermission('edit posts'), isFalse);
    expect(await user.hasPermissionTo('nope'), isFalse);
    expect((await user.permissionNames())..sort(), <String>[
      'delete posts',
      'edit posts',
      'publish',
    ]);
    expect(await user.roleNames(), <String>['editor']);

    // a fresh model reads the same from the database
    expect(await TestUser(1).hasPermissionTo('delete posts'), isTrue);
  });

  test('two user types with the same id do not share rows', () async {
    await TestUser(1).assignRole('admin');
    await TestUser(1).givePermissionTo('publish');
    TestAdmin admin = TestAdmin(1);
    expect(await admin.hasRole('admin'), isFalse);
    expect(await admin.hasPermissionTo('publish'), isFalse);
    expect(await admin.roleNames(), isEmpty);

    await admin.assignRole('editor');
    expect(await TestUser(1).hasRole('editor'), isFalse);
    expect(await TestAdmin(1).hasRole('editor'), isTrue);
    expect(await TestUser(2).roleNames(), isEmpty);
  });

  test('hasRole, hasAnyRole and hasAllRoles', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    expect(await user.hasRole('editor'), isTrue);
    expect(await user.hasRole('admin'), isFalse);
    expect(await user.hasAnyRole(<String>['admin', 'editor']), isTrue);
    expect(await user.hasAnyRole(<String>['admin']), isFalse);
    expect(await user.hasAllRoles(<String>['admin', 'editor']), isFalse);
    expect(await user.hasAllRoles(<String>['editor']), isTrue);
    expect(await user.hasAllRoles(<String>[]), isFalse);
  });

  test('removeRole and revokePermissionTo', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    await user.assignRole('editor'); // twice is fine
    await user.givePermissionTo('publish');
    await user.givePermissionTo('publish');
    await user.removeRole('editor');
    await user.revokePermissionTo('publish');
    expect(await user.roleNames(), isEmpty);
    expect(await user.permissionNames(), isEmpty);
  });

  test('sync sets the exact list', () async {
    TestUser user = TestUser(1);
    await user.syncRoles(<String>['editor', 'admin']);
    expect((await user.roleNames())..sort(), <String>['admin', 'editor']);
    await user.syncRoles(<String>['admin']);
    expect(await user.roleNames(), <String>['admin']);
    await user.syncRoles(<String>[]);
    expect(await user.roleNames(), isEmpty);

    await user.syncPermissions(<String>['publish', 'edit posts']);
    expect(await user.hasDirectPermission('edit posts'), isTrue);
    await user.syncPermissions(<String>['publish']);
    expect(await user.permissionNames(), <String>['publish']);
  });

  test('two syncs of the same user at the same time', () async {
    await TestUser(1).syncRoles(<String>['editor']);
    await TestUser(1).syncPermissions(<String>['edit posts']);
    await Future.wait(<Future<void>>[
      TestUser(1).syncRoles(<String>['admin']),
      TestUser(1).syncRoles(<String>['admin']),
    ]);
    await Future.wait(<Future<void>>[
      TestUser(1).syncPermissions(<String>['publish']),
      TestUser(1).syncPermissions(<String>['publish']),
    ]);
    expect(await TestUser(1).roleNames(), <String>['admin']);
    expect(await TestUser(1).permissionNames(), <String>['publish']);
  });

  test('syncs of different new users at the same time', () async {
    for (int round = 0; round < 10; round++) {
      await emptyUsers(connection);
      await Future.wait(<Future<void>>[
        for (int id = 1; id <= 8; id++)
          TestUser(id).syncRoles(<String>['admin']),
      ]);
      for (int id = 1; id <= 8; id++) {
        expect(await TestUser(id).roleNames(), <String>['admin']);
      }
    }
  });

  test('two syncs of one user to a lower role id', () async {
    for (int round = 0; round < 10; round++) {
      // `editor` is made before `admin`
      await TestUser(1).syncRoles(<String>['admin']);
      await Future.wait(<Future<void>>[
        TestUser(1).syncRoles(<String>['editor']),
        TestUser(1).syncRoles(<String>['editor']),
      ]);
      expect(await TestUser(1).roleNames(), <String>['editor']);
    }
  });

  test('two syncs of one user with other lists: one list wins', () async {
    await Role.findOrCreate('writer');
    for (List<String> start in <List<String>>[
      <String>[],
      <String>['editor'],
      <String>['writer'],
    ]) {
      for (int round = 0; round < 10; round++) {
        await TestUser(1).syncRoles(start);
        await Future.wait(<Future<void>>[
          TestUser(1).syncRoles(<String>['editor']),
          TestUser(1).syncRoles(<String>['admin']),
        ]);
        expect(
          await TestUser(1).roleNames(),
          anyOf(<Matcher>[
            equals(<String>['editor']),
            equals(<String>['admin']),
          ]),
        );
      }
    }
  });

  test('a role that is deleted during a sync is not found', () async {
    await TestUser(1).syncRoles(<String>['editor']);
    Completer<void> deleted = Completer<void>();
    Future<void> remove = QueryBuilder.transaction(() async {
      // holds the lock of the user, so the sync below has to wait
      await TestUser(1).syncRoles(<String>['editor']);
      await Store.table(PermissionTables.roles).where('name', 'admin').delete();
      deleted.complete();
      await Future<void>.delayed(const Duration(milliseconds: 100));
    }, connection: connection);
    await deleted.future;
    await expectLater(
      TestUser(1).syncRoles(<String>['admin']),
      throwsA(isA<RoleNotFoundException>()),
    );
    await remove;
    expect(await TestUser(1).roleNames(), <String>['editor']);
  });

  test('a sync in a transaction of the caller', () async {
    await TestUser(1).syncRoles(<String>['editor']);
    await QueryBuilder.transaction(() async {
      await expectLater(
        TestUser(1).syncRoles(<String>['admin', 'nope']),
        throwsA(isA<RoleNotFoundException>()),
      );
      await TestUser(2).syncRoles(<String>['admin']);
    }, connection: connection);
    expect(await TestUser(1).roleNames(), <String>['editor']);
    expect(await TestUser(2).roleNames(), <String>['admin']);

    await expectLater(
      QueryBuilder.transaction(() async {
        await TestUser(1).syncRoles(<String>['admin']);
        throw StateError('roll back');
      }, connection: connection),
      throwsStateError,
    );
    expect(await TestUser(1).roleNames(), <String>['editor']);
  });

  test('an unknown name throws and changes nothing', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    await expectLater(
      user.assignRole('nope'),
      throwsA(
        isA<RoleNotFoundException>().having(
          (RoleNotFoundException e) => e.names,
          'names',
          <String>['nope'],
        ),
      ),
    );
    await expectLater(
      user.syncRoles(<String>['admin', 'nope']),
      throwsA(isA<RoleNotFoundException>()),
    );
    expect(await user.roleNames(), <String>['editor']);
    await expectLater(
      user.givePermissionTo('nope'),
      throwsA(isA<PermissionNotFoundException>()),
    );
    await expectLater(
      user.syncPermissions(<String>['publish', 'nope']),
      throwsA(isA<PermissionNotFoundException>()),
    );
    expect(await user.hasDirectPermission('publish'), isFalse);
    await expectLater(
      user.removeRole('nope'),
      throwsA(isA<RoleNotFoundException>()),
    );
    await expectLater(
      Role.findByName('nope'),
      throwsA(isA<RoleNotFoundException>()),
    );
    // nothing was made
    expect(await countRows(connection, 'roles'), 2);
    expect(await countRows(connection, 'permissions'), 3);
  });

  test('names are exact: Admin is not admin', () async {
    await expectLater(
      Role.findByName('Admin'),
      throwsA(isA<RoleNotFoundException>()),
    );
    Role upper = await Role.findOrCreate('Admin');
    Role lower = await Role.findByName('admin');
    expect(upper.id, isNot(lower.id));
    TestUser user = TestUser(1);
    await user.assignRole('Admin');
    expect(await user.hasRole('admin'), isFalse);
    expect(await user.hasRole('Admin'), isTrue);
  });

  test('the first check runs one query, later checks none', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    await user.givePermissionTo('publish');
    expect(
      await queriesOf(() async {
        await user.hasPermissionTo('edit posts');
      }),
      1,
    );
    expect(
      await queriesOf(() async {
        await user.hasPermissionTo('publish');
        await user.hasRole('editor');
        await user.hasDirectPermission('publish');
        await user.permissionNames();
      }),
      0,
    );
  });

  test('a write through the mixin resets the kept names', () async {
    TestUser user = TestUser(1);
    expect(await user.hasRole('editor'), isFalse);
    await user.assignRole('editor');
    expect(await user.hasRole('editor'), isTrue);
    expect(await user.hasPermissionTo('publish'), isFalse);
    await user.givePermissionTo('publish');
    expect(await user.hasPermissionTo('publish'), isTrue);
    await user.syncRoles(<String>[]);
    expect(await user.hasPermissionTo('edit posts'), isFalse);

    // a write in another way is seen after forgetPermissions
    await TestUser(1).assignRole('admin');
    expect(await user.hasRole('admin'), isFalse);
    user.forgetPermissions();
    expect(await user.hasRole('admin'), isTrue);
  });

  test('a role: give, revoke, sync and list permissions', () async {
    Role admin = await Role.findByName('admin');
    expect(await admin.permissionNames(), isEmpty);
    await admin.givePermissionTo('publish');
    expect(await admin.hasPermissionTo('publish'), isTrue);
    await admin.syncPermissions(<String>['edit posts', 'delete posts']);
    expect(await admin.hasPermissionTo('publish'), isFalse);
    expect((await admin.permissionNames())..sort(), <String>[
      'delete posts',
      'edit posts',
    ]);
    await admin.revokePermissionTo('edit posts');
    expect(await admin.permissionNames(), <String>['delete posts']);
    await expectLater(
      admin.givePermissionTo('nope'),
      throwsA(isA<PermissionNotFoundException>()),
    );
    await expectLater(
      admin.syncPermissions(<String>['nope']),
      throwsA(isA<PermissionNotFoundException>()),
    );
    expect(await admin.permissionNames(), <String>['delete posts']);
  });

  test('a link to a deleted role throws, a second link is a no-op', () async {
    Role stale = await Role.findOrCreate('gone');
    Role editor = await Role.findOrCreate('editor');
    await editor.givePermissionTo('publish');
    await editor.givePermissionTo('publish');
    expect((await editor.permissionNames())..sort(), <String>[
      'delete posts',
      'edit posts',
      'publish',
    ]);

    await stale.delete();
    await expectLater(stale.givePermissionTo('publish'), throwsA(anything));
    await expectLater(
      stale.syncPermissions(<String>['publish']),
      throwsA(anything),
    );
  });

  test('findOrCreate twice gives the same row', () async {
    Role a = await Role.findOrCreate('writer');
    Role b = await Role.findOrCreate('writer');
    expect(a.id, b.id);
    expect(a.name, 'writer');
    Permission p = await Permission.findOrCreate('publish');
    expect((await Permission.findByName('publish')).id, p.id);
    expect(() => Role.findOrCreate(''), throwsArgumentError);
    expect(() => Role.findOrCreate('x' * 256), throwsArgumentError);
  });

  test('a name with a space at the start or end is refused', () async {
    for (String name in <String>['admin ', ' admin', '\tadmin', '']) {
      await expectLater(Role.findOrCreate(name), throwsArgumentError);
      await expectLater(Permission.findOrCreate(name), throwsArgumentError);
      await expectLater(TestUser(1).assignRole(name), throwsArgumentError);
      await expectLater(
        TestUser(1).syncPermissions(<String>['publish', name]),
        throwsArgumentError,
      );
      await expectLater(
        (await Role.findByName('admin')).givePermissionTo(name),
        throwsArgumentError,
      );
    }
    expect(await countRows(connection, 'roles'), 2);
    expect(await countRows(connection, 'permissions'), 3);
  });

  test('names of a rolled back transaction are not kept', () async {
    TestUser user = TestUser(1);
    await expectLater(
      QueryBuilder.transaction(() async {
        await user.assignRole('admin');
        expect(await user.hasRole('admin'), isTrue);
        expect(await user.hasPermissionTo('nope'), isFalse);
        throw StateError('roll back');
      }, connection: connection),
      throwsStateError,
    );
    expect(await user.hasRole('admin'), isFalse);
    expect(await TestUser(1).hasRole('admin'), isFalse);
  });

  test('deleting a role or permission removes its rows', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    await user.givePermissionTo('publish');
    await (await Role.findByName('editor')).delete();
    await (await Permission.findByName('publish')).delete();
    user.forgetPermissions();
    expect(await user.roleNames(), isEmpty);
    expect(await user.permissionNames(), isEmpty);
    expect(await countRows(connection, 'role_permissions'), 0);
  });

  test('a user with no id: checks are false, writes throw', () async {
    TestUser user = TestUser();
    expect(await user.hasPermissionTo('publish'), isFalse);
    expect(await user.hasRole('editor'), isFalse);
    expect(() => user.assignRole('editor'), throwsStateError);
  });

  test('the gate fallback allows a permission nothing else knows', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    Gate.define('archive', (TestUser u, _) => true);
    expect(await Gate.allows(user, 'edit posts'), isTrue);
    expect(await Gate.allows(user, 'edit posts', Post(99)), isTrue);
    expect(await Gate.allows(user, 'publish'), isFalse);
    expect(await Gate.allows(user, 'archive'), isTrue);
    expect(await Gate.allows(TestAdmin(1), 'edit posts'), isFalse);
    expect(await Gate.allows(PlainUser(1), 'edit posts'), isFalse);
    expect(await Gate.allows(null, 'edit posts'), isFalse);
  });

  test('a gate with the same name decides, not the permission', () async {
    TestUser user = TestUser(1);
    await user.assignRole('editor');
    Gate.define('edit posts', (TestUser u, _) => false);
    expect(await Gate.allows(user, 'edit posts'), isFalse);
    expect(user.checks, 0);
  });

  test('a policy with the same ability decides, for any subject', () async {
    await Permission.findOrCreate('update');
    TestUser user = TestUser(1);
    await user.givePermissionTo('update');
    Gate.policy<Post>(PostPolicy());
    expect(await Gate.allows(user, 'update', Post(99)), isFalse);
    expect(await Gate.allows(user, 'update', Post(1)), isTrue);
    expect(await Gate.allows(user, 'update', Post), isFalse);
    expect(await Gate.allows(user, 'update'), isFalse);
    expect(user.checks, 0);
  });

  test('a before deny added after register still denies', () async {
    TestUser user = TestUser(1);
    await user.givePermissionTo('publish');
    Gate.before((TestUser u, String ability) => false);
    expect(await Gate.allows(user, 'publish'), isFalse);
  });

  test('register twice: one hook runs', () async {
    Permissions.register(connection: connection);
    Permissions.register(connection: connection);
    TestUser user = TestUser(1);
    await user.givePermissionTo('publish');
    expect(await Gate.allows(user, 'publish'), isTrue);
    expect(user.checks, 1);
    expect(await Gate.allows(user, 'nope'), isFalse);
    expect(user.checks, 2);
  });

  group('rename', () {
    test('rename a role and a permission', () async {
      Role editor = await Role.findByName('editor');
      await TestUser(1).assignRole('editor');
      await editor.rename('writer');
      expect(editor.name, 'writer');
      expect((await Role.findByName('writer')).id, editor.id);
      await expectLater(
        Role.findByName('editor'),
        throwsA(isA<RoleNotFoundException>()),
      );
      expect(await TestUser(1).roleNames(), <String>['writer']);

      Permission edit = await Permission.findByName('edit posts');
      await edit.rename('change posts');
      expect(await TestUser(1).hasPermissionTo('change posts'), isTrue);
      expect(await TestUser(1).hasPermissionTo('edit posts'), isFalse);

      // the same name again changes nothing
      await edit.rename('change posts');
      expect(await Permission().where('name', 'change posts').count(), 1);
    });

    test('a bad or taken name throws and changes nothing', () async {
      Role editor = await Role.findByName('editor');
      for (String bad in <String>['', ' editor2', 'x' * 256]) {
        await expectLater(
          editor.rename(bad),
          throwsA(isA<InvalidNameException>()),
          reason: bad,
        );
        expect(editor.name, 'editor');
      }
      // still an ArgumentError, for code that catches that
      await expectLater(editor.rename(''), throwsArgumentError);
      await expectLater(
        editor.rename('admin'),
        throwsA(
          isA<NameTakenException>()
              .having((NameTakenException e) => e.kind, 'kind', 'role')
              .having((NameTakenException e) => e.name, 'name', 'admin'),
        ),
      );
      expect(editor.name, 'editor');
      Permission edit = await Permission.findByName('edit posts');
      await expectLater(
        edit.rename('publish'),
        throwsA(
          isA<NameTakenException>().having(
            (NameTakenException e) => e.kind,
            'kind',
            'permission',
          ),
        ),
      );
      expect((await Role.findByName('editor')).name, 'editor');
      expect(await Permission().where('name', 'publish').count(), 1);
    });

    test('a plain save with a new name is checked too', () async {
      Role editor = await Role.findByName('editor');
      editor.name = 'admin';
      await expectLater(editor.save(), throwsA(isA<NameTakenException>()));
      editor.name = ' admin';
      await expectLater(editor.save(), throwsA(isA<InvalidNameException>()));
      editor.name = 'boss';
      expect(await editor.save(), isTrue);
      expect((await Role.findByName('boss')).id, editor.id);
      // a new row too
      await expectLater(
        (Role()..name = '').save(),
        throwsA(isA<InvalidNameException>()),
      );
    });
  });

  group('generated models', () {
    Role roles() => Role()..withConnection(connection);
    Permission perms() => Permission()..withConnection(connection);

    test('Role and Permission use Permissions.connection', () async {
      expect(Permissions.connection, connection);
      // only in this database: the default one (sqlite) does not have it
      await Role.findOrCreate('only-$connection');
      expect(await Role().where('name', 'only-$connection').count(), 1);
      await (await Role.findByName('only-$connection')).delete();
      expect(await Role().count(), 2);
      expect(await Permission().count(), 3);
      List<Role> all = await Role().orderBy('name').get();
      expect(all.map((Role r) => r.name), <String>['admin', 'editor']);
      Pagination<Role> page = await Role()
          .orderBy('name')
          .paginate(currentPage: 1, perPage: 1);
      expect(page.total, 2);
      expect(page.data.single.name, 'admin');
      Role editor = (await Role()
          .preload('permissions')
          .where('name', 'editor')
          .getFirst())!;
      expect(editor.permissions, hasLength(2));
      List<Permission> perms = await Permission().preload('roles').get();
      expect(perms.expand((Permission p) => p.roles), hasLength(2));
    });

    test('an explicit withConnection wins', () async {
      Schema other = Schema(SqlQueryBuilder().getDBDriver('sqlite_other'));
      await PermissionTables.down(other);
      await PermissionTables.up(other);
      DBDriver db = SqlQueryBuilder().getDBDriver('sqlite_other');
      await db.execute("INSERT INTO roles (id, name) VALUES (1, 'other-role')");
      await db.execute(
        "INSERT INTO permissions (id, name) VALUES (1, 'other-perm')",
      );
      await db.execute(
        'INSERT INTO role_permissions (role_id, permission_id) VALUES (1, 1)',
      );
      List<Role> found = await (Role()..withConnection('sqlite_other'))
          .preload('permissions')
          .get();
      expect(found.single.name, 'other-role');
      expect(found.single.permissions.single.name, 'other-perm');
      // the rows keep it: a later query on them uses it too
      expect(found.single.connection, 'sqlite_other');
      expect(found.single.permissions.single.connection, 'sqlite_other');
      expect(await (Role()..withConnection('sqlite_other')).count(), 1);
    });

    test('a role on another connection writes there only', () async {
      Schema other = Schema(SqlQueryBuilder().getDBDriver('sqlite_other'));
      await PermissionTables.down(other);
      await PermissionTables.up(other);
      DBDriver db = SqlQueryBuilder().getDBDriver('sqlite_other');
      await db.execute("INSERT INTO roles (id, name) VALUES (1, 'far')");
      await db.execute("INSERT INTO permissions (id, name) VALUES (1, 'p1')");
      await db.execute("INSERT INTO permissions (id, name) VALUES (2, 'p2')");
      int before = await countRows(connection, 'role_permissions');

      Role far = (await (Role()..withConnection('sqlite_other'))
          .where('name', 'far')
          .getFirst())!;
      await far.givePermissionTo('p1');
      expect(await far.hasPermissionTo('p1'), isTrue);
      expect(await far.permissionNames(), <String>['p1']);
      await far.syncPermissions(<String>['p2']);
      expect(await far.permissionNames(), <String>['p2']);
      await far.revokePermissionTo('p2');
      expect(await far.permissionNames(), isEmpty);
      // a name of the default database is not known there
      await expectLater(
        far.givePermissionTo('edit posts'),
        throwsA(isA<PermissionNotFoundException>()),
      );
      expect(await countRows(connection, 'role_permissions'), before);
      expect(await countRows('sqlite_other', 'role_permissions'), 0);
    });

    test('preload permissions of roles', () async {
      List<Role> list = await roles()
          .preload('permissions')
          .orderBy('name')
          .get();
      expect(list.map((Role r) => r.name), <String>['admin', 'editor']);
      expect(list[0].permissions, isEmpty);
      expect(
        list[1].permissions.map((Permission p) => p.name).toList()..sort(),
        <String>['delete posts', 'edit posts'],
      );
    });

    test('preload roles of permissions', () async {
      await (await Role.findByName('admin')).givePermissionTo('edit posts');
      List<Permission> list = await perms()
          .preload('roles')
          .orderBy('name')
          .get();
      Map<String, List<String>> byName = <String, List<String>>{
        for (Permission p in list)
          p.name!: p.roles.map((Role r) => r.name!).toList()..sort(),
      };
      expect(byName, <String, List<String>>{
        'delete posts': <String>['editor'],
        'edit posts': <String>['admin', 'editor'],
        'publish': <String>[],
      });
    });

    test('queries on the named connection', () async {
      List<Role> found = await roles().where('name', 'editor').get();
      expect(found.single.name, 'editor');
      expect(found.single.id, isA<int>());
      expect(found.single.createdAt, isNotNull);
      expect(await roles().count(), 2);
      Pagination<Role> page = await roles()
          .orderBy('name')
          .paginate(currentPage: 2, perPage: 1);
      expect(page.total, 2);
      expect(page.data.single.name, 'editor');
      // the models of the helpers use the connection too
      expect((await Role.findByName('editor')).name, 'editor');
      expect(await Permission().withConnection(connection).count(), 3);
    });
  });

  group('role writes and the user cache', () {
    void useGuard(JwtAuthDriver driver) {
      Auth.initialize(
        AuthConfig(
          defaultGuard: 'jwt',
          guards: <String, AuthGuard>{
            'jwt': AuthGuard(
              driver: driver,
              provider: AuthProvider(model: () => TestUser()),
            ),
          },
        ),
      );
    }

    tearDown(() {
      Auth.initialize(AuthConfig(defaultGuard: 'none'));
      Dox().initialize(AppConfig(appKey: 'k' * 32, totalIsolate: 1));
    });

    test('no user query when no guard keeps users', () async {
      Role editor = await Role.findByName('editor');
      await TestUser(1).assignRole('editor');
      Future<int> revokeAndGive() => queriesOf(() async {
        await editor.revokePermissionTo('edit posts');
        await editor.givePermissionTo('edit posts');
      });

      int plain = await revokeAndGive();
      useGuard(JwtAuthDriver(secret: SecretKey('k' * 32)));
      expect(await revokeAndGive(), plain);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      expect(await revokeAndGive(), plain + 2);
    });

    test('a permission delete runs no user query without a cache', () async {
      await TestUser(1).assignRole('editor');
      await TestUser(2).givePermissionTo('publish');
      Future<int> deleteOne(String name) async {
        Permission p = await Permission.findOrCreate(name);
        await TestUser(2).givePermissionTo(name);
        return queriesOf(() async {
          await p.delete();
        });
      }

      int plain = await deleteOne('one');
      useGuard(JwtAuthDriver(secret: SecretKey('k' * 32)));
      expect(await deleteOne('two'), plain);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      // the direct users, and the users through a role
      expect(await deleteOne('three'), plain + 2);
    });

    test('relation writes: user reads only with a cache guard', () async {
      Role editor = await Role.findByName('editor');
      Permission publish = await Permission.findByName('publish');
      await TestUser(1).assignRole('editor');
      Future<int> writes() => queriesOf(() async {
        await editor.detach('permissions', publish.id);
        await editor.attach('permissions', publish.id);
        await publish.detach('roles', editor.id);
        await publish.attach('roles', editor.id);
      });

      int plain = await writes();
      useGuard(JwtAuthDriver(secret: SecretKey('k' * 32)));
      expect(await writes(), plain);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      // before and after each write: 1 query for a role, 2 for a
      // permission (direct users, users through a role)
      expect(await writes(), plain + 2 + 2 + 4 + 4);
    });

    test('relation writes change the rows like dox_orm', () async {
      Role editor = await Role.findByName('editor');
      Permission publish = await Permission.findByName('publish');
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      expect(await editor.detach('permissions', publish.id), 0);
      await editor.attach('permissions', publish.id);
      expect(await editor.hasPermissionTo('publish'), isTrue);
      PivotSyncResult synced = await editor.sync('permissions', <int>[
        publish.id!,
      ]);
      expect(synced.detached, hasLength(2));
      expect(await editor.permissionNames(), <String>['publish']);
      await editor.syncWithoutDetaching('permissions', <int>[]);
      expect(await editor.permissionNames(), <String>['publish']);
      await publish.toggle('roles', <int>[editor.id!]);
      expect(await editor.permissionNames(), isEmpty);
      await editor.attach('permissions', publish.id);
      expect(await editor.detach('permissions'), 1);
      await expectLater(
        editor.detach('nope', 1),
        throwsA(isA<ArgumentError>()),
      );
    });

    test('a query delete: user reads only with a cache guard', () async {
      await TestUser(1).assignRole('editor');
      Future<int> deleteRole(String name) async {
        await Role.findOrCreate(name);
        await TestUser(1).assignRole(name);
        return queriesOf(() async {
          expect(await Role().where('name', name).delete(), 1);
        });
      }

      int plain = await deleteRole('one');
      useGuard(JwtAuthDriver(secret: SecretKey('k' * 32)));
      expect(await deleteRole('two'), plain);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      // the ids of the rows, then their users
      expect(await deleteRole('three'), plain + 2);
      expect(await Role().count(), 2);
      expect(await TestUser(1).roleNames(), <String>['editor']);

      await Permission.findOrCreate('gone');
      await TestUser(1).givePermissionTo('gone');
      expect(await Permission().where('name', 'gone').forceDelete(), 1);
      expect(await Permission().where('name', 'gone').count(), 0);
    });

    test('a model on another connection reads and waits there', () async {
      Schema other = Schema(SqlQueryBuilder().getDBDriver('sqlite_other'));
      await PermissionTables.down(other);
      await PermissionTables.up(other);
      DBDriver db = SqlQueryBuilder().getDBDriver('sqlite_other');
      await db.execute("INSERT INTO roles (id, name) VALUES (1, 'far')");
      await db.execute("INSERT INTO permissions (id, name) VALUES (1, 'p')");
      await db.execute(
        'INSERT INTO user_roles (user_type, user_id, role_id) '
        "VALUES ('users', 42, 1)",
      );
      RecordingHandler handler = RecordingHandler();
      Dox().config = AppConfig(appKey: 'k' * 32, exceptionHandler: handler);
      // every cache write fails, so each drop shows up as an error
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          revocation: true,
          revocationStore: 'missing',
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      List<String> seen = <String>[];
      void onQuery(QueryEvent e) {
        if (e.sql.contains('user_roles')) seen.add(e.connection);
      }

      SqlQueryBuilder().listen(onQuery);
      addTearDown(() => SqlQueryBuilder().removeListener(onQuery));
      Role far = (await (Role()..withConnection('sqlite_other'))
          .where('name', 'far')
          .getFirst())!;
      await QueryBuilder.transaction(() async {
        await far.attach('permissions', 1);
        // the drop waits for the commit of sqlite_other
        expect(handler.errors, isEmpty);
      }, connection: 'sqlite_other');
      expect(handler.errors, hasLength(1));
      expect(seen, isNotEmpty);
      expect(seen.toSet(), <String>{'sqlite_other'});
    });

    test('rename: user reads only with a cache guard', () async {
      await TestUser(1).assignRole('editor');
      Role editor = await Role.findByName('editor');
      Permission edit = await Permission.findByName('edit posts');
      int step = 0;
      Future<int> renames() => queriesOf(() async {
        step++;
        await editor.rename('editor$step');
        await edit.rename('edit$step');
      });

      int plain = await renames();
      useGuard(JwtAuthDriver(secret: SecretKey('k' * 32)));
      expect(await renames(), plain);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      // role: 1 query for its users, permission: 2
      expect(await renames(), plain + 3);
    });

    test('a store error is reported, the role write stays', () async {
      RecordingHandler handler = RecordingHandler();
      Dox().config = AppConfig(appKey: 'k' * 32, exceptionHandler: handler);
      useGuard(
        JwtAuthDriver(
          secret: SecretKey('k' * 32),
          revocation: true,
          revocationStore: 'missing',
          userCacheTtl: const Duration(minutes: 1),
        ),
      );
      await TestUser(1).assignRole('editor');
      handler.errors.clear();
      Role editor = await Role.findByName('editor');
      await editor.revokePermissionTo('edit posts');
      expect(handler.errors, hasLength(1));
      expect(await editor.permissionNames(), <String>['delete posts']);
    });
  });

  group('text ids', () {
    setUpAll(() => remakeTables(connection, stringIds: true));
    tearDownAll(() => remakeTables(connection));

    test('ABC is not abc', () async {
      await TestUser('ABC').assignRole('editor');
      expect(await TestUser('ABC').hasRole('editor'), isTrue);
      expect(await TestUser('abc').hasRole('editor'), isFalse);
      expect(await TestUser('ABC ').hasRole('editor'), isFalse);
      expect(() => TestUser('ABC ').syncRoles(<String>[]), throwsArgumentError);
      await expectLater(
        TestUser('x' * 256).assignRole('editor'),
        throwsArgumentError,
      );
      await TestUser('x' * 255).assignRole('editor');
      expect(await TestUser('x' * 255).hasRole('editor'), isTrue);
      expect(await TestUser('x' * 254).hasRole('editor'), isFalse);
      await TestUser('abc').syncRoles(<String>[]);
      expect(await TestUser('ABC').hasRole('editor'), isTrue);
    });
  });

  group('users table', () {
    const String usersTable = 'test_perm_users';
    Schema schema() => Schema(SqlQueryBuilder().getDBDriver(connection));

    setUpAll(() async {
      await PermissionTables.down(schema());
      await schema().dropIfExists(usersTable);
      await schema().create(usersTable, (Table t) => t.id());
      await PermissionTables.up(schema(), usersTable: usersTable);
    });
    tearDownAll(() async {
      await PermissionTables.down(schema());
      await schema().dropIfExists(usersTable);
      await remakeTables(connection);
    });

    test('a user that is not there throws, twice is a no-op', () async {
      await expectLater(TestUser(404).assignRole('admin'), throwsA(anything));
      await expectLater(
        TestUser(404).givePermissionTo('publish'),
        throwsA(anything),
      );
      await expectLater(
        TestUser(404).syncRoles(<String>['admin']),
        throwsA(anything),
      );
      await expectLater(
        TestUser(404).syncPermissions(<String>['publish']),
        throwsA(anything),
      );
      expect(await TestUser(404).roleNames(), isEmpty);
      expect(await TestUser(404).permissionNames(), isEmpty);

      await QueryBuilder.table(usersTable)
          .withConnection(connection)
          .insert(<String, dynamic>{'id': 2});
      await TestUser(2).assignRole('admin');
      await TestUser(2).assignRole('admin');
      await TestUser(2).givePermissionTo('publish');
      await TestUser(2).givePermissionTo('publish');
      expect(await TestUser(2).roleNames(), <String>['admin']);
      expect(await TestUser(2).permissionNames(), <String>['publish']);
    });

    test('a deleted user loses its rows', () async {
      await QueryBuilder.table(usersTable)
          .withConnection(connection)
          .insert(<String, dynamic>{'id': 7});
      await TestUser(7).assignRole('editor');
      await TestUser(7).givePermissionTo('publish');
      await QueryBuilder.table(usersTable)
          .withConnection(connection)
          .where('id', 7)
          .delete();
      expect(await TestUser(7).roleNames(), isEmpty);
      expect(await TestUser(7).permissionNames(), isEmpty);
    });
  });

  group('text ids and a users table', () {
    const String usersTable = 'test_perm_text_users';
    Schema schema() => Schema(SqlQueryBuilder().getDBDriver(connection));

    test('up, use and down', () async {
      await PermissionTables.down(schema());
      await schema().dropIfExists(usersTable);
      await schema().create(usersTable, (Table t) => t.string('id').primary());
      try {
        await PermissionTables.up(
          schema(),
          stringIds: true,
          usersTable: usersTable,
        );
        await QueryBuilder.table(usersTable)
            .withConnection(connection)
            .insert(<String, dynamic>{'id': 'ABC'});
        await Role.findOrCreate('editor');
        await TestUser('ABC').assignRole('editor');
        expect(await TestUser('ABC').hasRole('editor'), isTrue);
        expect(await TestUser('abc').hasRole('editor'), isFalse);
        await PermissionTables.down(schema());
      } finally {
        await PermissionTables.down(schema());
        await schema().dropIfExists(usersTable);
        await remakeTables(connection);
      }
    });
  });

  group('delete', () {
    Schema schema() => Schema(SqlQueryBuilder().getDBDriver(connection));
    Future<void> insert(String table, int id) =>
        QueryBuilder.table(table)
            .withConnection(connection)
            .insert(<String, dynamic>{'id': id});

    DelUser del(int id) => DelUser(id)..withConnection(connection);
    SoftUser soft(int id) => SoftUser(id)..withConnection(connection);

    setUpAll(() async {
      await schema().dropIfExists(DelUser.table);
      await schema().create(DelUser.table, (Table t) => t.id());
      await schema().dropIfExists(SoftUser.table);
      await schema().create(SoftUser.table, (Table t) {
        t.id();
        t.softDeletes();
      });
    });
    tearDownAll(() async {
      await schema().dropIfExists(DelUser.table);
      await schema().dropIfExists(SoftUser.table);
    });

    Future<void> grant(HasRoles<dynamic> user) async {
      await user.assignRole('admin');
      await user.givePermissionTo('publish');
    }

    test('delete removes the rows, a new user with the id has none', () async {
      await insert(DelUser.table, 9);
      await grant(del(9));
      await TestAdmin(9).assignRole('admin'); // another user type
      expect(await del(9).delete(), 1);
      await insert(DelUser.table, 9);
      expect(await del(9).roleNames(), isEmpty);
      expect(await del(9).permissionNames(), isEmpty);
      expect(await TestAdmin(9).hasRole('admin'), isTrue);
    });

    test('forceDelete removes the rows', () async {
      await insert(DelUser.table, 8);
      await grant(del(8));
      expect(await del(8).forceDelete(), 1);
      expect(await del(8).roleNames(), isEmpty);
      expect(await del(8).permissionNames(), isEmpty);
    });

    test('a soft delete keeps the rows, a force delete removes them', () async {
      await insert(SoftUser.table, 7);
      await grant(soft(7));
      expect(await soft(7).delete(), 1);
      expect(await soft(7).roleNames(), <String>['admin']);
      expect(await soft(7).forceDelete(), 1);
      expect(await soft(7).roleNames(), isEmpty);
      expect(await soft(7).permissionNames(), isEmpty);
    });

    test('a query delete keeps the rows', () async {
      await insert(DelUser.table, 6);
      await grant(del(6));
      await (DelUser()..withConnection(connection)).where('id', 6).delete();
      expect(await del(6).roleNames(), <String>['admin']);
    });
  });

  group('uuid ids', () {
    setUpAll(() => remakeTables(connection, uuidIds: true));
    tearDownAll(() => remakeTables(connection));

    test('syncs of a uuid in two letter cases: one list wins', () async {
      String id = '0b6f8f4e-5d0f-4f7e-9a51-3b1c2d4e5f60';
      for (int round = 0; round < 10; round++) {
        await emptyUsers(connection);
        await Future.wait(<Future<void>>[
          TestUser(id).syncRoles(<String>['editor']),
          TestUser(id.toUpperCase()).syncRoles(<String>['admin']),
        ]);
        expect(await TestUser(id).roleNames(), hasLength(1));
      }
    }, skip: connection == 'postgres' ? null : 'only Postgres has a uuid type');

    test('a uuid user', () async {
      String id = '0b6f8f4e-5d0f-4f7e-9a51-3b1c2d4e5f60';
      await TestUser(id).assignRole('editor');
      expect(await TestUser(id).hasPermissionTo('edit posts'), isTrue);
      expect(
        await TestUser('1b6f8f4e-5d0f-4f7e-9a51-3b1c2d4e5f60').roleNames(),
        isEmpty,
      );
    });
  });
}

/// no user has a role
Future<void> emptyUsers(String connection) =>
    SqlQueryBuilder().getDBDriver(connection).execute('DELETE FROM user_roles');

/// the rows of [table], by plain SQL
Future<int> countRows(String connection, String table) async {
  List<Map<String, dynamic>> rows = await SqlQueryBuilder()
      .getDBDriver(connection)
      .query('SELECT COUNT(*) AS c FROM $table');
  return int.parse('${rows.single.values.first}');
}

/// Keeps the errors that Dox reports.
class RecordingHandler extends ExceptionHandler {
  final List<Object> errors = <Object>[];

  @override
  void report(Object error, StackTrace stackTrace) => errors.add(error);
}
