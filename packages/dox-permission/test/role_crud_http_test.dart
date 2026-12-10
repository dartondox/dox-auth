// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart';
import 'package:dox_core/testing.dart';
import 'package:dox_orm/dox_orm.dart';
import 'package:dox_permission/dox_permission.dart';
import 'package:test/test.dart';

import 'permission_http_test.dart' show HeaderDriver;
import 'support.dart';

/// A roles API, written the way an app writes it. It does not catch the
/// errors of dox_permission: Dox turns them into the HTTP answer.
class RoleController {
  /// the names in the `permissions` key of the body
  List<String> _names(DoxRequest req) {
    Object? value = req.input('permissions');
    return value is List ? <String>[for (Object? v in value) '$v'] : <String>[];
  }

  Future<List<Role>> index(DoxRequest req) {
    return Role().preload('permissions').orderBy('name').get();
  }

  Future<Role> store(DoxRequest req) async {
    Role role = await Role.findOrCreate('${req.input('name')}');
    await role.syncPermissions(_names(req));
    return _withPermissions(role.name!);
  }

  Future<Role> show(DoxRequest req, String name) => _withPermissions(name);

  Future<Role> update(DoxRequest req, String name) async {
    Role role = await Role.findByName(name);
    Object? rename = req.input('name');
    if (rename is String && rename != name) await role.rename(rename);
    await role.syncPermissions(_names(req));
    return _withPermissions(role.name!);
  }

  Future<Map<String, bool>> destroy(DoxRequest req, String name) async {
    await (await Role.findByName(name)).delete();
    return <String, bool>{'deleted': true};
  }

  Future<Role> _withPermissions(String name) async {
    Role role = await Role.findByName(name);
    Role found = (await Role()
        .preload('permissions')
        .where('id', role.id)
        .getFirst())!;
    found.permissions.sort(_byName);
    return found;
  }

  static int _byName(Permission a, Permission b) => a.name!.compareTo(b.name!);
}

class PermissionController {
  Future<List<Permission>> index(DoxRequest req) {
    return Permission().orderBy('name').get();
  }

  Future<Permission> store(DoxRequest req) {
    return Permission.findOrCreate('${req.input('name')}');
  }

  Future<Map<String, bool>> destroy(DoxRequest req, String name) async {
    await (await Permission.findByName(name)).delete();
    return <String, bool>{'deleted': true};
  }
}

class CrudRouter extends Router {
  @override
  void register() {
    RoleController roles = RoleController();
    PermissionController permissions = PermissionController();
    List<dynamic> admin = <dynamic>[AuthMiddleware(), HasRole('admin')];
    Route.get('roles', <dynamic>[...admin, roles.index]);
    Route.post('roles', <dynamic>[...admin, roles.store]);
    Route.get('roles/{name}', <dynamic>[...admin, roles.show]);
    Route.put('roles/{name}', <dynamic>[...admin, roles.update]);
    Route.delete('roles/{name}', <dynamic>[...admin, roles.destroy]);
    Route.get('permissions', <dynamic>[...admin, permissions.index]);
    Route.post('permissions', <dynamic>[...admin, permissions.store]);
    Route.delete('permissions/{name}', <dynamic>[
      ...admin,
      permissions.destroy,
    ]);
  }
}

void main() {
  late DoxTestClient client;

  setUpAll(() async {
    SqlQueryBuilder.initializeWithDatabaseConfig(dbConfig);
    await remakeTables('sqlite');
    Auth.initialize(
      AuthConfig(
        defaultGuard: 'api',
        guards: <String, AuthGuard>{
          'api': AuthGuard(
            driver: HeaderDriver(),
            provider: AuthProvider(model: () => TestUser()),
          ),
        },
      ),
    );
    Gate.flush();
    Permissions.register(connection: 'sqlite');
    await Role.findOrCreate('admin');
    await TestUser(1).assignRole('admin');
    client = await DoxTestClient.start(
      AppConfig(appKey: 'k' * 32, routers: <Router>[CrudRouter()]),
    );
  });

  tearDownAll(() async {
    await client.close();
    Gate.flush();
  });

  DoxTestClient admin() => client.withToken('users:1');

  /// the names of the permissions of a role in a JSON answer
  List<Object?> permsOf(TestResponse res) => <Object?>[
    for (Object? p
        in (res.json as Map<String, dynamic>)['permissions'] as List<dynamic>)
      (p as Map<String, dynamic>)['name'],
  ];

  test('permissions: create (twice gives one row), list, delete', () async {
    for (String name in <String>['edit posts', 'edit posts', 'publish']) {
      TestResponse res = await admin().post(
        '/permissions',
        body: <String, String>{'name': name},
      );
      expect(res.status, 200);
      expect((res.json as Map<String, dynamic>)['name'], name);
    }
    TestResponse list = await admin().get('/permissions');
    expect(list.status, 200);
    expect(
      <Object?>[
        for (Object? p in list.json as List<dynamic>)
          (p as Map<String, dynamic>)['name'],
      ],
      <String>['edit posts', 'publish'],
    );
    TestResponse gone = await admin().delete('/permissions/publish');
    expect(gone.status, 200);
    expect(gone.json, <String, bool>{'deleted': true});
    expect(await Permission().count(), 1);
  });

  test('roles: create, show, update, list, delete', () async {
    await Permission.findOrCreate('edit posts');
    await Permission.findOrCreate('publish');

    TestResponse made = await admin().post(
      '/roles',
      body: <String, Object>{
        'name': 'editor',
        'permissions': <String>['edit posts'],
      },
    );
    expect(made.status, 200);
    Map<String, dynamic> role = made.json as Map<String, dynamic>;
    expect(role['name'], 'editor');
    expect(role.keys.toSet(), <String>{
      'id',
      'name',
      'created_at',
      'updated_at',
      'permissions',
    });
    expect(permsOf(made), <String>['edit posts']);

    // create twice gives one row
    await admin().post(
      '/roles',
      body: <String, Object>{
        'name': 'editor',
        'permissions': <String>['edit posts'],
      },
    );
    expect(await Role().where('name', 'editor').count(), 1);

    TestResponse shown = await admin().get('/roles/editor');
    expect(shown.status, 200);
    expect(permsOf(shown), <String>['edit posts']);

    TestResponse updated = await admin().put(
      '/roles/editor',
      body: <String, Object>{
        'permissions': <String>['edit posts', 'publish'],
      },
    );
    expect(updated.status, 200);
    expect(permsOf(updated), <String>['edit posts', 'publish']);

    TestResponse renamed = await admin().put(
      '/roles/editor',
      body: <String, Object>{
        'name': 'writer',
        'permissions': <String>['publish'],
      },
    );
    expect(renamed.status, 200);
    expect((renamed.json as Map<String, dynamic>)['name'], 'writer');
    expect(permsOf(renamed), <String>['publish']);

    TestResponse list = await admin().get('/roles');
    expect(list.status, 200);
    List<dynamic> all = list.json as List<dynamic>;
    expect(
      <Object?>[for (Object? r in all) (r as Map<String, dynamic>)['name']],
      <String>['admin', 'writer'],
    );
    expect((all[0] as Map<String, dynamic>)['permissions'], isEmpty);

    TestResponse gone = await admin().delete('/roles/writer');
    expect(gone.status, 200);
    expect(await Role().count(), 1);
  });

  test('an unknown role is 404', () async {
    for (TestResponse res in <TestResponse>[
      await admin().get('/roles/nope'),
      await admin().put('/roles/nope', body: <String, Object>{}),
      await admin().delete('/roles/nope'),
    ]) {
      expect(res.status, 404);
      expect(res.json, <String, String>{
        'code': 'role_not_found',
        'message': 'No role named nope.',
      });
    }
  });

  test('an unknown permission is 404, and changes nothing', () async {
    TestResponse made = await admin().post(
      '/roles',
      body: <String, Object>{
        'name': 'mod',
        'permissions': <String>['nope'],
      },
    );
    expect(made.status, 404);
    expect(made.json, <String, String>{
      'code': 'permission_not_found',
      'message': 'No permission named nope.',
    });
    TestResponse updated = await admin().put(
      '/roles/mod',
      body: <String, Object>{
        'permissions': <String>['nope'],
      },
    );
    expect(updated.status, 404);
    expect((await admin().delete('/permissions/nope')).status, 404);
  });

  test('a bad name is 422', () async {
    for (String name in <String>['', ' admin', 'x' * 256]) {
      TestResponse res = await admin().post(
        '/permissions',
        body: <String, String>{'name': name},
      );
      expect(res.status, 422, reason: name);
      expect((res.json as Map<String, dynamic>)['code'], 'invalid_name');
    }
    TestResponse role = await admin().post(
      '/roles',
      body: <String, String>{'name': 'admin '},
    );
    expect(role.status, 422);
  });

  test('a name that is taken is 409', () async {
    await Role.findOrCreate('a');
    await Role.findOrCreate('b');
    TestResponse res = await admin().put(
      '/roles/a',
      body: <String, String>{'name': 'b'},
    );
    expect(res.status, 409);
    expect(res.json, <String, String>{
      'code': 'name_taken',
      'message': 'A role named b already exists.',
    });
  });

  test('a guest gets 401, a user without the role 403', () async {
    expect((await client.get('/roles')).status, 401);
    expect((await client.withToken('users:2').get('/roles')).status, 403);
    expect(
      (await client
              .withToken('users:2')
              .post('/permissions', body: <String, String>{'name': 'x'}))
          .status,
      403,
    );
  });
}
