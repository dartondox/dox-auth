# dox_permission example

Roles and permissions for a Dox app: the tables, a provider, the user model,
a seeder and routes. The full guide is on
[dartondox.dev](https://dartondox.dev/latest/security/roles-and-permissions/).

## 1. The tables

```bash
dart pub add dox_permission
dox permission:table --users-table=users
dox migrate
```

## 2. The provider

```dart title="lib/providers/permission_provider.dart"
import 'package:dox_permission/dox_permission.dart';

class AppPermissionProvider extends PermissionProvider {}
```

Dox finds the provider by itself. Run `dart run build_runner build`.

## 3. The user model

```dart title="lib/app/models/user/user.model.dart"
@DoxModel()
class User extends UserGenerator with HasRoles<User> {}
```

## 4. Roles and permissions

```dart title="db/seeders/permission.seeder.dart"
await Permission.findOrCreate('edit posts');
await Permission.findOrCreate('delete posts');

Role editor = await Role.findOrCreate('editor');
await editor.syncPermissions(<String>['edit posts', 'delete posts']);
await Role.findOrCreate('admin');

User user = (await User().find(1))!;
await user.assignRole('editor');
await user.hasPermissionTo('edit posts'); // true, through the role
```

## 5. Routes

```dart title="lib/routes/api.dart"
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

Route.get('/staff', <dynamic>[
  AuthMiddleware(),
  HasRole.any(<String>['admin', 'editor']),
  staffController.index,
]);
```

## 6. A controller

```dart
if (await req.hasRole('admin')) { ... }
await req.authorize('delete posts'); // 403 without the permission
```
