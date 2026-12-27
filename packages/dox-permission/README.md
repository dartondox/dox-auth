# dox_permission

Roles and permissions in the database for Dox apps. A user gets roles and permissions, and the gates of `dox_auth` check them.

[![pub package](https://img.shields.io/pub/v/dox_permission.svg)](https://pub.dev/packages/dox_permission)
[![license: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](https://github.com/dartondox/dox-auth/blob/main/LICENSE)

Part of [Dox](https://dartondox.dev), a web backend framework for Dart.
Source code: [github.com/dartondox/dox-auth](https://github.com/dartondox/dox-auth).

## Install

```bash
dart pub add dox_permission
dox permission:table
dox migrate
```

It needs `dox_auth` and `dox_orm`. `dox permission:table` writes a migration for the `roles`, `permissions`, `role_permissions`, `user_roles` and `user_permissions` tables.

Flags:

- `--uuid`: for users with uuid ids (`uuidIds: true`).
- `--string-ids`: for users with text ids (`stringIds: true`).

The command does not overwrite: when a `create_permission_tables` migration is already there, it prints so and stops. You can also write the migration by hand. `PermissionTables` makes the tables:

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

### Foreign key to the users table

`dox permission:table --users-table=users` adds a foreign key from the role and permission rows of a user to the users table (`usersTable:`). Then the database removes these rows when the user row is deleted, also by a query delete or plain SQL. `--users-key=uid` gives the key column, when it is not `id` (`usersKey:`).

Use it only when all users are in that one table. It does not work with more than one user model: a role for an admin fails when no user has the same id, and a delete of a user also removes the rows of the admin with the same id.

## Use it

Add the provider in `lib/`, so that Dox finds it. Then run `dart run build_runner build`:

```dart
import 'package:dox_permission/dox_permission.dart';

class AppPermissionProvider extends PermissionProvider {}
```

When the tables are not on the default database connection, give the name: `AppPermissionProvider() : super(connection: 'mysql');`.

Add `HasRoles` to the user model:

```dart
@DoxModel()
class User extends UserGenerator with HasRoles<User> {}
```

Create the roles and permissions one time, for example in a seeder:

```dart
await Permission.findOrCreate('edit posts');
await Permission.findOrCreate('delete posts');

Role editor = await Role.findOrCreate('editor');
await editor.syncPermissions(<String>['edit posts', 'delete posts']);
```

Give a role to a user, and check it:

```dart
await user.assignRole('editor');
await user.hasRole('editor'); // true
await user.hasPermissionTo('edit posts'); // true, through the role
```

Protect a route:

```dart
Route.put('/posts/{id}', <dynamic>[
  AuthMiddleware(),
  Can('edit posts'),
  postController.update,
]);

Route.get('/admin', <dynamic>[
  AuthMiddleware(),
  HasRole('admin'),
  adminController.index,
]);
```

## Features

- `Role` and `Permission` models with `findOrCreate(name)` and `findByName(name)`, the relations `Role.permissions` and `Permission.roles`, and the normal model queries.
- A role has permissions: `givePermissionTo`, `revokePermissionTo`, `syncPermissions`, `hasPermissionTo` and `permissionNames`.
- The `HasRoles` mixin gives a user model roles and direct permissions.
- `Can`, `req.can()`, `req.cannot()`, `req.authorize()` and `Gate.allows()` of `dox_auth` check the permissions. You do not change your routes.
- The `HasRole` middleware, and `req.hasRole()`, `req.hasAnyRole()` and `req.hasAllRoles()`.
- More than one user model, like users and admins. Each model has its own rows.
- Int, uuid or text user ids.
- Postgres, MySQL and SQLite.

### Roles of a user

```dart
await user.assignRole('editor');
await user.removeRole('editor');
await user.syncRoles(<String>['editor', 'writer']); // exactly these roles

await user.hasRole('admin');
await user.hasAnyRole(<String>['admin', 'editor']);
await user.hasAllRoles(<String>['admin', 'editor']);
await user.roleNames(); // [editor, writer]
```

### Direct permissions of a user

A direct permission belongs to one user, not to a role:

```dart
await user.givePermissionTo('publish posts');
await user.revokePermissionTo('publish posts'); // a permission from a role stays
await user.syncPermissions(<String>['publish posts']); // exactly these direct ones

await user.hasPermissionTo('edit posts'); // direct or through a role
await user.hasDirectPermission('publish posts'); // direct only
await user.permissionNames(); // direct and through roles
```

### Permissions of a role

```dart
Role editor = await Role.findByName('editor'); // throws RoleNotFoundException
await editor.givePermissionTo('edit posts');
await editor.revokePermissionTo('edit posts');
await editor.syncPermissions(<String>['edit posts', 'delete posts']);

await editor.hasPermissionTo('edit posts');
await editor.permissionNames(); // [edit posts, delete posts]
await editor.rename('writer'); // throws NameTakenException when the name is taken
await editor.delete(); // also takes the role from every user
```

### List roles and permissions

`Role` and `Permission` are `dox_orm` models, so the model queries work on them:

```dart
List<Role> roles = await Role().preload('permissions').get();
roles.first.permissions; // List<Permission>
List<Permission> all = await Permission().preload('roles').get();

List<Role> found = await Role().where('name', 'editor').get();
int total = await Role().count();
Pagination<Role> page = await Role()
    .orderBy('name')
    .paginate(currentPage: 1, perPage: 20);
```

A role that a controller returns is JSON: `id`, `name`, `created_at` and `updated_at`, plus `permissions` when you preload them.

### A roles API

A controller for an admin page. It does not catch the errors of the package: Dox answers for them (see Errors).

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

### Errors

When your code does not catch an error of the package, the client gets this answer:

| Error | Status | When |
| --- | --- | --- |
| `RoleNotFoundException` | 404 | No role has the name. |
| `PermissionNotFoundException` | 404 | No permission has the name. |
| `InvalidNameException` | 422 | The name is empty, has a space at the start or end, or has more than 255 characters. |
| `NameTakenException` | 409 | A rename to a name that another role or permission has. |

The JSON has a `code` and a `message`: `role_not_found`, `permission_not_found`, `invalid_name` or `name_taken`.

### Names

- A write with a name that is not in the database throws `RoleNotFoundException` or `PermissionNotFoundException`. Its `names` has the names that were not found. A check with such a name gives false.
- A name has 1 to 255 characters, with no space at the start or end. Other names throw an `InvalidNameException` (an `ArgumentError`) in a write or a create.
- Names are exact: `Admin` and `admin` are two names.
- `rename(name)` works on a `Role` and on a `Permission`. The users and roles that have it keep it. A `save()` with a changed `name` runs the same checks.
- A sync runs in one transaction. When a name is not found, nothing changes.
- When two syncs of the same user or role run at the same time, one list wins. On Postgres, this is true only at the default isolation level (READ COMMITTED). On MySQL and MariaDB, a sync tries again after a deadlock, three times at most. In your own transaction it can not do that, so use `QueryBuilder.transaction(..., attempts: 3)`.
- The unique indexes that `PermissionTables.up` makes are required. If you make the tables yourself, add the same indexes. Without them, each sync adds the same rows again.
- All user models share the roles and the permissions. If `User` and `Admin` both use the role `editor`, a change to its permissions changes both.

### Check a permission

`PermissionProvider` adds a `Gate.fallback`. A user with a permission of the same name as the ability is allowed. So every check of `dox_auth` works with a permission name:

```dart
await req.authorize('edit posts'); // 401 for a guest, 403 without the permission
if (await req.can('delete posts')) { ... }
await Gate.allows(user, 'edit posts');
```

A `Gate.before` hook, a gate and a policy decide first. When a gate, or a policy of any model, has an ability with the same name, the permission is not asked. So a permission can never allow what a gate or a policy denies. Give permissions names that no gate or policy uses, like `edit posts` and not `update`.

A policy that also wants a permission asks the user for it:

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

With no provider, for example in a test, call `Permissions.register()`. Call it again after `Gate.flush()`.

### Check a role

```dart
Route.get('/staff', <dynamic>[
  AuthMiddleware(),
  HasRole.any(<String>['admin', 'editor']),
  staffController.index,
]);

if (await req.hasRole('admin')) { ... }
await req.hasAnyRole(<String>['admin', 'editor']);
await req.hasAllRoles(<String>['admin', 'editor']);
```

Put `HasRole` after `AuthMiddleware`. A guest gets `401`, or `403` with `AuthFlags(forbidGuest: true)`. A user without the role gets `403`. A user model without `HasRoles` has no role.

### When a change is seen

The first check of a user model reads its role and permission names in one query, and keeps them on the model. The next checks on that model use memory.

- A write through the user model (`assignRole`, `givePermissionTo` and the others) clears the names of that model.
- A change to a role (`role.givePermissionTo`) does not know the user models. A new user model sees it. On a model that was already checked, call `user.forgetPermissions()`.
- Inside an open transaction nothing is kept, so a rollback leaves no old names.

With `JwtAuthDriver(userCacheTtl: ...)`, requests share one user model for that time:

- Each change through this package drops the users that it changes from that cache, after the commit. This is true for a write through the user model, a change to the permissions of a role, and a delete of a role or a permission.
- With `revocation: true`, the next request on every isolate and server loads these users again. With revocation off, only the isolate of the change does. The others see the change after `userCacheTtl`. So turn on `revocation`.
- `await role.forgetCachedUsers()` drops the users that have the role at that time from the cache. Call it after you change the permissions of a role by hand, for example in SQL. It does not throw. For a user whose `user_roles` row you removed by hand, call `await Auth.forgetCachedUser(user)` for that user.
- The cache key is the user id as it was stored at login. When the id you have can differ in case, like an upper-case uuid from a URL, load the user first and change that model.

### Delete a user

- `user.delete()` and `user.forceDelete()` also remove the role and permission rows of the user. Then a new user with the same id does not get them.
- A soft delete keeps the rows, for a restore.
- A model that overrides `delete()` or `forceDelete()` must call `super`.
- A query delete (`User().where('id', 1).delete()`) or plain SQL does not remove the rows. Remove the rows yourself, or use `--users-table` when all users are in one table.

### User ids

- A user model needs an int or String id. A write on a user that is not saved throws a `StateError`. A check gives false.
- A String id with a space at the start or end, or longer than 255 characters, throws an `ArgumentError` in a write.
- The rows of a user are kept with the table name of the model. If you rename the users table, the users lose their roles.

## Documentation

- [Roles and permissions](https://dartondox.dev/latest/packages/permission/)
- [Authorization](https://dartondox.dev/latest/security/authorization/)
- [API reference](https://pub.dev/documentation/dox_permission/latest/)

## License

MIT. See [LICENSE](https://github.com/dartondox/dox-auth/blob/main/LICENSE).
