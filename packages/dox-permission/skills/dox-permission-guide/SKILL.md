---
name: dox-permission-guide
description: Use when you add roles and permissions in the database, the HasRoles mixin on a user model, the HasRole middleware, req.hasRole, or permission checks with Can, req.can and req.authorize in a Dox (Dart) app.
---

# Dox permission

`dox_permission` keeps roles and permissions in the database.
A role (like `editor`) has permissions (like `edit posts`). A user has roles, and can also have direct permissions.
The gates of `dox_auth` check the permissions, so `Can`, `req.can()` and `req.authorize()` work with a permission name.
For login, gates and policies, see the `dox-auth-guide` skill. For models and migrations, see `dox-orm-guide` and `dox-migration-guide`.

## Set up

The app needs `dox_auth` and the ORM with a user model.

```bash
dart pub add dox_permission
dox permission:table
dox migrate
```

Flags of `permission:table`: `--uuid` (uuid user ids), `--string-ids` (text user ids). The command never overwrites a `create_permission_tables` migration.

Option: `--users-table=users` adds a foreign key to the users table (`--users-key=uid` when its key column is not `id`). Then the database removes the role rows of a deleted user, also for a query delete.
Use it only when ALL users are in that one table. Do not use it with more than one user model: a role for an admin fails when no user has the same id, and a delete of a user also removes the rows of the admin with the same id.

Add the provider. Dox finds providers by itself. Run `dart run build_runner build` after you add it.

```dart
// lib/providers/permission_provider.dart
import 'package:dox_permission/dox_permission.dart';

class AppPermissionProvider extends PermissionProvider {}
```

For a named database connection: `AppPermissionProvider() : super(connection: 'mysql');`.

Add the mixin to the user model. The type argument is the model itself.

```dart
// lib/app/models/user/user.model.dart
@DoxModel()
class User extends UserGenerator with HasRoles<User> {}
```

## Recipes

### 1. Create roles and permissions (seeder)

```dart
await Permission.findOrCreate('edit posts');
await Permission.findOrCreate('delete posts');

Role editor = await Role.findOrCreate('editor');
await editor.syncPermissions(<String>['edit posts', 'delete posts']);
await Role.findOrCreate('admin');
```

- `findOrCreate(name)`: the row, made when it is not there. Safe to run again.
- `findByName(name)`: throws `RoleNotFoundException` or `PermissionNotFoundException` when there is none.
- A name has 1 to 255 characters, with no space at the start or end. Other names throw `InvalidNameException` (an `ArgumentError`). `Admin` and `admin` are two names.

### 2. Permissions of a role

```dart
await editor.givePermissionTo('edit posts');
await editor.revokePermissionTo('edit posts');
await editor.syncPermissions(<String>['edit posts']); // exactly this list
await editor.hasPermissionTo('edit posts');           // bool
await editor.permissionNames();                       // List<String>
await editor.rename('writer');                        // NameTakenException when taken
await editor.delete();                                // also takes it from every user
```

### 2b. List roles and permissions

`Role` and `Permission` are `dox_orm` models. Use the normal model queries.

```dart
List<Role> roles = await Role().preload('permissions').get();
roles.first.permissions;                               // List<Permission>
List<Permission> all = await Permission().preload('roles').get();

List<Role> found = await Role().where('name', 'editor').get();
int total = await Role().count();
Pagination<Role> page = await Role()
    .orderBy('name')
    .paginate(currentPage: 1, perPage: 20);
```

- A `Role` returned from a controller is JSON: `id`, `name`, `created_at`, `updated_at`, plus `permissions` when preloaded.
- Change the permissions of a role with the methods of recipe 2, not through the relation.

### 2c. A roles API (CRUD controller)

Do not catch the errors of the package in the controller. Dox turns them into the HTTP answer.

```dart
@Inject()
class RoleController {
  Future<List<Role>> index(DoxRequest req) {
    return Role().preload('permissions').orderBy('name').get();
  }

  Future<Role> store(DoxRequest req) async {
    Role role = await Role.findOrCreate('${req.input('name')}');
    await role.syncPermissions(_permissions(req));
    return role;
  }

  Future<Role> update(DoxRequest req, String name) async {
    Role role = await Role.findByName(name);
    Object? newName = req.input('name');
    if (newName is String) await role.rename(newName);
    await role.syncPermissions(_permissions(req));
    return role;
  }

  Future<Map<String, bool>> destroy(DoxRequest req, String name) async {
    await (await Role.findByName(name)).delete();
    return <String, bool>{'deleted': true};
  }

  List<String> _permissions(DoxRequest req) {
    Object? names = req.input('permissions');
    return names is List ? names.cast<String>() : <String>[];
  }
}
```

```dart
List<dynamic> admin = <dynamic>[AuthMiddleware(), HasRole('admin')];

Route.get('/roles', <dynamic>[...admin, (RoleController c) => c.index]);
Route.post('/roles', <dynamic>[...admin, (RoleController c) => c.store]);
Route.put('/roles/{name}', <dynamic>[
  ...admin,
  (RoleController c) => c.update,
]);
Route.delete('/roles/{name}', <dynamic>[
  ...admin,
  (RoleController c) => c.destroy,
]);
```

Errors that the app does not catch:

- `RoleNotFoundException`, `PermissionNotFoundException`: `404` (`role_not_found`, `permission_not_found`).
- `InvalidNameException` (empty, a space at the start or end, more than 255 characters): `422` (`invalid_name`).
- `NameTakenException` (a rename to a name that another row has): `409` (`name_taken`).
- `rename(name)` works on a `Role` and on a `Permission`. A `save()` with a changed `name` runs the same checks.

### 3. Roles and direct permissions of a user

```dart
await user.assignRole('editor');
await user.removeRole('editor');
await user.syncRoles(<String>['editor', 'writer']);    // exactly these roles

await user.givePermissionTo('publish posts');          // direct, not through a role
await user.revokePermissionTo('publish posts');        // a permission from a role stays
await user.syncPermissions(<String>['publish posts']); // exactly these direct ones
```

- The role or permission must be in the database first. An unknown name throws `RoleNotFoundException` or `PermissionNotFoundException` (`names` has the missing names).
- A sync runs in one transaction. When a name is not found, nothing changes.
- When two syncs of the same user or role run at the same time, one list wins. On Postgres, this is true only at the default isolation level (READ COMMITTED). On MySQL and MariaDB, a sync tries again after a deadlock, three times at most. In your own transaction it can not do that, so use `QueryBuilder.transaction(..., attempts: 3)`.
- The unique indexes that `PermissionTables.up` makes are required. If you make the tables yourself, add the same indexes. Without them, each sync adds the same rows again.
- The user must be saved (an int or String id). Else a write throws `StateError`.

### 4. Check a user

```dart
await user.hasRole('admin');
await user.hasAnyRole(<String>['admin', 'editor']);
await user.hasAllRoles(<String>['admin', 'editor']);
await user.roleNames();

await user.hasPermissionTo('edit posts');        // direct or through a role
await user.hasDirectPermission('publish posts'); // direct only
await user.permissionNames();                    // direct and through roles
```

All checks are async. Always `await` them. An unknown name gives false.

### 5. Check a permission on a route or in a controller

```dart
Route.put('/posts/{id}', <dynamic>[
  AuthMiddleware(),
  Can('edit posts'),
  (PostController c) => c.update,
]);
```

```dart
await req.authorize('edit posts'); // 401 for a guest, 403 without the permission
if (await req.can('delete posts')) { ... }
await Gate.allows(user, 'edit posts');
```

`PermissionProvider` adds a `Gate.fallback` for this. A `Gate.before` hook, a gate and a policy decide first.

### 6. Check a role on a route or in a controller

```dart
Route.get('/admin', <dynamic>[
  AuthMiddleware(),
  HasRole('admin'),
  (AdminController c) => c.index,
]);
Route.get('/staff', <dynamic>[
  AuthMiddleware(),
  HasRole.any(<String>['admin', 'editor']),
  (StaffController c) => c.index,
]);
```

```dart
if (await req.hasRole('admin')) { ... }
await req.hasAnyRole(<String>['admin', 'editor']);
await req.hasAllRoles(<String>['admin', 'editor']);
```

- Put `HasRole` after `AuthMiddleware`.
- A guest gets `401`, or `403` with `AuthFlags(forbidGuest: true)`. A user without the role gets `403`.

### 7. A permission in a policy

A policy decides before the permission. A policy that also wants the permission asks for it:

```dart
class PostPolicy extends Policy<User, Post> {
  Future<bool> update(User user, Post post) async {
    return post.userId == user.id ||
        await user.hasPermissionTo('edit posts');
  }

  @override
  Map<String, Function> get abilities => <String, Function>{
    Ability.update: update,
  };
}
```

### 8. More than one user model

```dart
@DoxModel()
class Admin extends AdminGenerator with HasRoles<Admin> {}
```

Each model has its own rows, so user 1 and admin 1 do not share roles. All models share the `roles` and `permissions` tables: a change to the role `editor` changes it for both.

### 9. The migration by hand

```dart
// ignore_for_file: file_names
import 'package:dox_migration/dox_migration.dart';
import 'package:dox_permission/dox_permission.dart';

class CreatePermissionTables extends Migration {
  @override
  Future<void> up(Schema schema) async {
    await PermissionTables.up(schema);
  }

  @override
  Future<void> down(Schema schema) async {
    await PermissionTables.down(schema);
  }
}
```

Options of `PermissionTables.up`: `uuidIds: true`, `stringIds: true`, and `usersTable: 'users'` with `usersKey: 'uid'` (one users table only, see Set up).

### 10. Tests

```dart
setUp(() {
  Gate.flush();
  Permissions.register(); // the gate fallback, with no provider
});
```

## Gotchas

- Same name as a gate or a policy ability: the gate or the policy decides, and the permission is not asked. This is true for a policy of any model. Give permissions names like `edit posts`, not `update`.
- A user model keeps its names after the first check. A write through that model clears them. After a change to a role, call `user.forgetPermissions()` on a model that was already checked.
- `JwtAuthDriver(userCacheTtl: ...)`: each change through this package (a write on a user, a change to the permissions of a role, a delete of a role or a permission) drops the users that it changes from the cache. Set `revocation: true` on the driver. With it off, only this isolate drops them, and the others see the change after `userCacheTtl`.
- After a change to the permissions of a role by hand (SQL), call `await role.forgetCachedUsers()`. It drops the users that have the role at that time. For a user whose `user_roles` row you removed by hand, call `await Auth.forgetCachedUser(user)`.
- The cache finds a user by the id as it was stored at login. When your id can differ in case (an upper-case uuid from a URL), load the user first and change that model.
- `user.delete()` and `user.forceDelete()` remove the role rows of the user. A soft delete keeps them. A query delete (`User().where(...).delete()`) does not remove them: delete through the model, or use `--users-table` (one users table only). Else a new user with the same id gets the old roles.
- A model that overrides `delete()` or `forceDelete()` must call `super`.
- The rows of a user use the table name of the model. If you rename the users table, the users lose their roles.
- The provider must run in every isolate. Extend `PermissionProvider` in `lib/`. Do not call `Permissions.register()` in `main()`.
