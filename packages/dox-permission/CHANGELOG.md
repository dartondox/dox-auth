## Unreleased

- First version.
- New: `PermissionTables.up()` and `down()` make the `roles`, `permissions`, `role_permissions`, `user_roles` and `user_permissions` tables. User ids are int by default. Use `uuidIds: true` or `stringIds: true` for other ids. `usersTable:` adds a foreign key to the users table. `dox permission:table` writes the migration.
- New: the `Role` and `Permission` models. `findOrCreate(name)` and `findByName(name)`. A role can `givePermissionTo`, `revokePermissionTo`, `syncPermissions`, `hasPermissionTo` and `permissionNames`.
- New: the `HasRoles` mixin for a user model: `assignRole`, `removeRole`, `syncRoles`, `hasRole`, `hasAnyRole`, `hasAllRoles`, `roleNames`, `givePermissionTo`, `revokePermissionTo`, `syncPermissions`, `hasPermissionTo`, `hasDirectPermission`, `permissionNames` and `forgetPermissions`. The rows of a user use the table name of the model, so two user models with the same ids do not share roles. A write with an unknown name throws `RoleNotFoundException` or `PermissionNotFoundException`. A check with an unknown name gives false. A sync runs in one transaction.
- New: the first check of a user model reads its role and permission names in one query, and keeps them on the model. A write through the mixin clears them.
- New: `PermissionProvider` (or `Permissions.register()`) adds a `Gate.before` hook. A user with a permission of the same name as the ability is allowed, so `Can`, `req.can()` and `req.authorize()` check the database permissions.
- New: the `HasRole('admin')` and `HasRole.any([...])` middleware, and `req.hasRole()`, `req.hasAnyRole()` and `req.hasAllRoles()`. A guest gets 401, or 403 with `AuthFlags(forbidGuest: true)`. A user without the role gets 403.
