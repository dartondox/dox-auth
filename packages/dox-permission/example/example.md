# dox_permission example

## 1. The provider and the tables

```dart title="lib/providers/permission_provider.dart"
import 'package:dox_permission/dox_permission.dart';

class AppPermissionProvider extends PermissionProvider {}
```

```bash
dox permission:table
dox migrate
```

## 2. The user model

```dart title="lib/app/models/user/user.model.dart"
@DoxModel()
class User extends UserGenerator with HasRoles<User> {}
```

## 3. Roles and permissions

```dart title="db/seeders/permission_seeder.dart"
await Permission.findOrCreate('edit posts');
await Permission.findOrCreate('delete posts');

Role editor = await Role.findOrCreate('editor');
await editor.syncPermissions(<String>['edit posts', 'delete posts']);
await Role.findOrCreate('admin');

User user = (await User().find(1))!;
await user.assignRole('editor');
```

## 4. Routes

```dart title="lib/routes/api.dart"
Route.put('posts/{id}', <dynamic>[
  AuthMiddleware(),
  const Can('edit posts'),
  postController.update,
]);

Route.get('admin', <dynamic>[
  AuthMiddleware(),
  HasRole('admin'),
  adminController.index,
]);

Route.get('staff', <dynamic>[
  AuthMiddleware(),
  HasRole.any(<String>['admin', 'editor']),
  staffController.index,
]);
```

In a controller:

```dart
if (await req.hasRole('admin')) { ... }
await req.authorize('delete posts'); // 403 without the permission
```
