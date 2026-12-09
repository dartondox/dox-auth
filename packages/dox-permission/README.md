# dox_permission

Roles and permissions in the database for [Dox](https://dartondox.dev).
It works with the gates and policies of `dox_auth`.

- A role (for example `editor`) has permissions (for example `edit posts`).
- A user has roles and direct permissions.
- `Can('edit posts')`, `req.can()` and `req.authorize()` check the
  permissions of the user. You do not change your routes.
- `HasRole('admin')` and `req.hasRole('admin')` check the roles.

## Install

```bash
dart pub add dox_permission
dox permission:table
dox migrate
```

The command writes a migration for the tables. Use `--uuid` or
`--string-ids` if the user ids are not numbers.

## Example

Add the provider in `lib/`, so that Dox finds it:

```dart
class AppPermissionProvider extends PermissionProvider {}
```

Add `HasRoles` to the user model:

```dart
class User extends UserGenerator with HasRoles<User> {}
```

Give roles and permissions, then check them:

```dart
await Permission.findOrCreate('edit posts');
Role editor = await Role.findOrCreate('editor');
await editor.givePermissionTo('edit posts');

await user.assignRole('editor');
await user.hasPermissionTo('edit posts'); // true

Route.put('posts/{id}', <dynamic>[
  AuthMiddleware(),
  const Can('edit posts'),
  update,
]);
```

The first check of a user model reads the names in one query. The next
checks on the same model use memory.
