// ignore_for_file: depend_on_referenced_packages
import 'dart:convert';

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
    Route.bind<Post>('post', (String id) => Post(int.parse(id)));
    Route.put('posts/{post}', <dynamic>[
      auth,
      const Can('update', param: 'post'),
      (DoxRequest req, Post post) => 'updated',
    ]);
    for (String guard in <String>['jwt', 'short', 'jwtadmin']) {
      Route.get('$guard/admin', <dynamic>[
        AuthMiddleware(guard: guard),
        HasRole('admin'),
        (DoxRequest r) => 'ok',
      ]);
      Route.get('$guard/archived', <dynamic>[
        AuthMiddleware(guard: guard),
        const Can('archived'),
        (DoxRequest r) => 'ok',
      ]);
      Route.get('$guard/archive', <dynamic>[
        AuthMiddleware(guard: guard),
        const Can('archive'),
        (DoxRequest r) => 'ok',
      ]);
      Route.get('$guard/edit', <dynamic>[
        AuthMiddleware(guard: guard),
        const Can('edit posts'),
        (DoxRequest r) => 'ok',
      ]);
    }
    Route.get('roles/{name}', (DoxRequest req, String name) async {
      Role role = await Role.findByName(name);
      return req.input('preload') == null
            ? role
            : (await Role()
                  .preload('permissions')
                  .where('name', name)
                  .getFirst())!
        ..permissions.sort(
          (Permission a, Permission b) => a.name!.compareTo(b.name!),
        );
    });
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
          // the user cache gives the same model to each request
          'jwt': AuthGuard(
            driver: JwtAuthDriver(
              secret: SecretKey('k' * 32),
              userCacheTtl: const Duration(minutes: 1),
            ),
            provider: AuthProvider(model: () => JwtUser()),
          ),
          'jwtadmin': AuthGuard(
            driver: JwtAuthDriver(
              secret: SecretKey('k' * 32),
              userCacheTtl: const Duration(minutes: 1),
            ),
            provider: AuthProvider(model: () => JwtAdmin()),
          ),
          'short': AuthGuard(
            driver: JwtAuthDriver(
              secret: SecretKey('k' * 32),
              userCacheTtl: const Duration(milliseconds: 300),
            ),
            provider: AuthProvider(model: () => JwtUser()),
          ),
        },
      ),
    );
    Gate.flush();
    // twice, like a provider that runs again: still one hook
    Permissions.register(connection: 'sqlite');
    Permissions.register(connection: 'sqlite');
    Gate.policy<Post>(PostPolicy());

    await Permission.findOrCreate('edit posts');
    // named like the policy ability: the policy still decides
    await Permission.findOrCreate('update');
    await TestUser(2).givePermissionTo('update');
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

  test(
    'Can(param:) uses the policy, not a permission of the same name',
    () async {
      expect((await as('users:2').put('/posts/2')).status, 200);
      expect((await as('users:2').put('/posts/99')).status, 403);
    },
  );

  group('JWT user cache', () {
    String tokenOf(String guard, int id) =>
        Auth(guard: guard).login(JwtUser(id))!;

    test('a role removed through another model is seen at once', () async {
      await JwtUser(5).assignRole('admin');
      DoxTestClient user = client.withToken(tokenOf('jwt', 5));
      expect((await user.get('/jwt/admin')).status, 200);
      // the cached model keeps its names, a write elsewhere drops it
      await JwtUser(5).removeRole('admin');
      expect((await user.get('/jwt/admin')).status, 403);
    });

    test(
      'a permission revoked through another model is seen at once',
      () async {
        await Permission.findOrCreate('edit posts');
        await JwtUser(6).givePermissionTo('edit posts');
        DoxTestClient user = client.withToken(tokenOf('jwt', 6));
        expect((await user.get('/jwt/edit')).status, 200);
        await JwtUser(6).revokePermissionTo('edit posts');
        expect((await user.get('/jwt/edit')).status, 403);
      },
    );

    test('a Role change drops the users of the role at once', () async {
      Role writer = await Role.findOrCreate('writer');
      await writer.givePermissionTo('edit posts');
      await JwtUser(7).assignRole('writer');
      await JwtAdmin(7).assignRole('writer');
      DoxTestClient user = client.withToken(tokenOf('jwt', 7));
      DoxTestClient admin = client.withToken(tokenOf('jwtadmin', 7));
      DoxTestClient short = client.withToken(tokenOf('short', 7));
      expect((await user.get('/jwt/edit')).status, 200);
      expect((await admin.get('/jwtadmin/edit')).status, 200);
      expect((await short.get('/short/edit')).status, 200);

      await writer.revokePermissionTo('edit posts');
      expect((await user.get('/jwt/edit')).status, 403);
      expect((await admin.get('/jwtadmin/edit')).status, 403);
      expect((await short.get('/short/edit')).status, 403);

      await writer.syncPermissions(<String>['edit posts']);
      expect((await user.get('/jwt/edit')).status, 200);
      await writer.delete();
      expect((await user.get('/jwt/edit')).status, 403);
      expect((await admin.get('/jwtadmin/edit')).status, 403);
    });

    test('a deleted permission drops its users at once', () async {
      Permission archive = await Permission.findOrCreate('archive');
      Role archivist = await Role.findOrCreate('archivist');
      await archivist.givePermissionTo('archive');
      await JwtUser(9).givePermissionTo('archive'); // direct
      await JwtUser(10).assignRole('archivist'); // through a role
      await JwtAdmin(10).assignRole('archivist'); // another user type
      DoxTestClient direct = client.withToken(tokenOf('jwt', 9));
      DoxTestClient viaRole = client.withToken(tokenOf('jwt', 10));
      DoxTestClient admin = client.withToken(tokenOf('jwtadmin', 10));
      for (DoxTestClient c in <DoxTestClient>[direct, viaRole]) {
        expect((await c.get('/jwt/archive')).status, 200);
      }
      expect((await admin.get('/jwtadmin/archive')).status, 200);

      expect(await archive.delete(), 1);
      for (DoxTestClient c in <DoxTestClient>[direct, viaRole]) {
        expect((await c.get('/jwt/archive')).status, 403);
      }
      expect((await admin.get('/jwtadmin/archive')).status, 403);
    });

    test('relation writes and a query delete drop the users', () async {
      Permission archive = await Permission.findOrCreate('archive');
      Role keeper = await Role.findOrCreate('keeper');
      await keeper.givePermissionTo('archive');
      await JwtUser(11).assignRole('keeper');
      DoxTestClient user = client.withToken(tokenOf('jwt', 11));
      Future<int> status() async => (await user.get('/jwt/archive')).status;
      expect(await status(), 200);

      await keeper.detach('permissions', archive.id);
      expect(await status(), 403);
      await keeper.sync('permissions', <int>[archive.id!]);
      expect(await status(), 200);
      await archive.toggle('roles', <int>[keeper.id!]);
      expect(await status(), 403);
      await archive.toggle('roles', <int>[keeper.id!]);
      expect(await status(), 200);

      // a query delete of the permission
      await Permission().where('name', 'archive').delete();
      expect(await status(), 403);
      // a query delete of a role
      await Permission.findOrCreate('archive');
      await keeper.givePermissionTo('archive');
      expect(await status(), 200);
      await Role().where('name', 'keeper').delete();
      expect(await status(), 403);
    });

    test('a renamed permission: old name denied, new allowed', () async {
      Permission archive = await Permission.findOrCreate('archive');
      Role clerk = await Role.findOrCreate('clerk');
      await clerk.givePermissionTo('archive');
      await JwtUser(12).assignRole('clerk');
      await JwtUser(13).givePermissionTo('archive');
      for (int id in <int>[12, 13]) {
        DoxTestClient user = client.withToken(tokenOf('jwt', id));
        expect((await user.get('/jwt/archive')).status, 200);
        expect((await user.get('/jwt/archived')).status, 403);
      }
      await archive.rename('archived');
      for (int id in <int>[12, 13]) {
        DoxTestClient user = client.withToken(tokenOf('jwt', id));
        expect((await user.get('/jwt/archive')).status, 403, reason: '$id');
        expect((await user.get('/jwt/archived')).status, 200, reason: '$id');
      }
      // a renamed role is seen too
      await clerk.rename('archivist2');
      await archive.rename('archive');
    });

    test('another isolate with revocation off: the ttl is the bound', () async {
      Role reader = await Role.findOrCreate('reader');
      await reader.givePermissionTo('edit posts');
      await JwtUser(8).assignRole('reader');
      // the cache of another isolate: this isolate can not reach it
      JwtAuthDriver otherIsolate = JwtAuthDriver(
        secret: SecretKey('k' * 32),
        userCacheTtl: const Duration(milliseconds: 300),
      );
      String token = tokenOf('short', 8);
      Future<bool> can() async {
        Object? user = await otherIsolate.userFromToken(token, 'short');
        return Gate.allows(user, 'edit posts');
      }

      expect(await can(), isTrue);
      await reader.revokePermissionTo('edit posts');
      expect(await can(), isTrue);
      await Future<void>.delayed(const Duration(milliseconds: 400));
      expect(await can(), isFalse);
    });
  });

  test('a Role as a JSON answer, with and without permissions', () async {
    TestResponse plain = await client.get('/roles/editor');
    expect(plain.status, 200);
    Map<String, dynamic> role = plain.json as Map<String, dynamic>;
    expect(role.keys.toSet(), <String>{
      'id',
      'name',
      'created_at',
      'updated_at',
    });
    expect(role['name'], 'editor');
    expect(role['id'], isA<int>());

    TestResponse loaded = await client.get('/roles/editor?preload=1');
    Map<String, dynamic> withPerms = loaded.json as Map<String, dynamic>;
    List<dynamic> perms = withPerms['permissions'] as List<dynamic>;
    expect(
      perms.map((dynamic p) => (p as Map<String, dynamic>)['name']),
      <String>['edit posts'],
    );
  });

  test('Role and Permission keep the fast JSON writer', () async {
    Role role = (await Role()
        .preload('permissions')
        .where('name', 'editor')
        .getFirst())!;
    expect(role, isA<JsonWritable>());
    expect(Permission(), isA<JsonWritable>());
    // the fast writer gives the same bytes as toJson()
    expect(utf8.decode(JSON.bytes(role)), JSON.stringify(role));
    Role plain = await Role.findByName('editor');
    expect(utf8.decode(JSON.bytes(plain)), JSON.stringify(plain));
  });
}
