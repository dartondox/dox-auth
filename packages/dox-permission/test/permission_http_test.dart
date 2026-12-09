// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart';
import 'package:dox_core/testing.dart';
import 'package:dox_orm/dox_orm.dart';
import 'package:dox_permission/dox_permission.dart';
import 'package:test/test.dart';

import 'support.dart';

/// `Authorization: Bearer users:1` gives `TestUser(1)`, `admins:1` gives
/// `TestAdmin(1)` and `plain:1` a user model with no `HasRoles`. Each
/// request gets a new model.
class HeaderDriver extends AuthDriver {
  @override
  Future<Model<dynamic>?> verifyToken(IDoxRequest req, String guard) async {
    String header = req.header('Authorization') ?? '';
    if (!header.startsWith('Bearer ')) return null;
    List<String> parts = header.substring(7).split(':');
    int? id = int.tryParse(parts.last);
    return switch (parts.first) {
      'users' => TestUser(id),
      'admins' => TestAdmin(id),
      'plain' => PlainUser(id),
      _ => null,
    };
  }

  @override
  Future<Model<dynamic>?> attempt(
    Map<String, dynamic> credentials,
    String guard,
  ) async => null;

  @override
  String? createToken(Map<String, dynamic>? userPayload, String guard) => null;
}

class RoleRouter extends Router {
  @override
  void register() {
    AuthMiddleware auth = AuthMiddleware();
    AuthMiddleware open = AuthMiddleware(optional: true);
    Route.get('admin', <dynamic>[
      auth,
      HasRole('admin'),
      (DoxRequest r) => 'ok',
    ]);
    Route.get('staff', <dynamic>[
      auth,
      HasRole.any(<String>['admin', 'editor']),
      (DoxRequest r) => 'ok',
    ]);
    Route.get('admin-open', <dynamic>[
      open,
      HasRole('admin'),
      (DoxRequest r) => 'ok',
    ]);
    Route.get('edit', <dynamic>[
      auth,
      const Can('edit posts'),
      (DoxRequest r) => 'ok',
    ]);
    Route.get('edit-open', <dynamic>[
      open,
      const Can('edit posts'),
      (DoxRequest r) => 'ok',
    ]);
    Route.get('helpers', <dynamic>[
      open,
      (DoxRequest req) async {
        bool role = await req.hasRole('editor');
        bool any = await req.hasAnyRole(<String>['admin', 'editor']);
        bool all = await req.hasAllRoles(<String>['admin', 'editor']);
        bool can = await req.can('edit posts');
        await req.authorize('edit posts');
        return '$role $any $all $can';
      },
    ]);
  }
}

void useFlags(AuthFlags flags) {
  AuthConfig old = AuthEngine().config;
  Auth.initialize(
    AuthConfig(
      defaultGuard: old.defaultGuard,
      guards: old.guards,
      flags: flags,
    ),
  );
  addTearDown(() => Auth.initialize(old));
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
    // twice, like a provider that runs again: still one hook
    Permissions.register(connection: 'sqlite');
    Permissions.register(connection: 'sqlite');

    await Permission.findOrCreate('edit posts');
    await (await Role.findOrCreate('editor')).givePermissionTo('edit posts');
    await Role.findOrCreate('admin');
    await TestUser(1).assignRole('admin');
    await TestUser(2).assignRole('editor');
    // same id as the admin user, but another user type
    await TestAdmin(2).syncRoles(<String>[]);

    client = await DoxTestClient.start(
      AppConfig(appKey: 'k' * 32, routers: <Router>[RoleRouter()]),
    );
  });

  tearDownAll(() async {
    await client.close();
    Gate.flush();
  });

  DoxTestClient as(String token) => client.withToken(token);

  test('HasRole: 401 for a guest, 403 without the role', () async {
    expect((await client.get('/admin')).status, 401);
    expect((await client.get('/admin-open')).status, 401);
    expect((await as('users:2').get('/admin')).status, 403);
    expect((await as('admins:1').get('/admin')).status, 403);
    expect((await as('plain:1').get('/admin')).status, 403);
    TestResponse ok = await as('users:1').get('/admin');
    expect(ok.status, 200);
    expect(ok.body, 'ok');
  });

  test('HasRole.any needs one of the roles', () async {
    expect((await as('users:1').get('/staff')).status, 200);
    expect((await as('users:2').get('/staff')).status, 200);
    expect((await as('users:3').get('/staff')).status, 403);
    expect(() => HasRole.any(<String>[]), throwsArgumentError);
  });

  test('Can uses the database permission through the gate hook', () async {
    expect((await as('users:2').get('/edit')).status, 200);
    expect((await as('users:1').get('/edit')).status, 403);
    expect((await as('admins:2').get('/edit')).status, 403);
    expect((await client.get('/edit')).status, 401);
    expect((await client.get('/edit-open')).status, 401);
  });

  test('the request helpers', () async {
    TestResponse res = await as('users:2').get('/helpers');
    expect(res.status, 200);
    expect(res.body, 'true true false true');
    expect((await as('users:1').get('/helpers')).status, 403);
    expect((await client.get('/helpers')).status, 401);
  });

  test('with forbidGuest on, a guest gets 403', () async {
    useFlags(const AuthFlags(forbidGuest: true));
    expect((await client.get('/admin-open')).status, 403);
    expect((await client.get('/edit-open')).status, 403);
    // AuthMiddleware runs first and still gives a guest 401
    expect((await client.get('/admin')).status, 401);
    expect((await as('users:1').get('/admin-open')).status, 200);
  });
}
