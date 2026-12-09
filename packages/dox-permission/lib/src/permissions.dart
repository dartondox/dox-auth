// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart';

import 'has_roles.dart';

/// Turns on dox_permission in this isolate. It adds a `Gate.before` hook:
/// a user with a permission of the same name as the ability is allowed.
/// Else the gates and policies decide, as before. So
/// `req.can('edit posts')`, `req.authorize('edit posts')` and
/// `Can('edit posts')` check the database permissions.
///
/// Most apps use [PermissionProvider], which calls [register].
/// ```
/// Permissions.register();
/// await Gate.allows(user, 'edit posts'); // true when user has it
/// ```
/// A permission allows the ability for every subject, also in a policy.
/// So do not name a permission like a policy ability (`update`): use a
/// name like `edit posts`.
class Permissions {
  /// The dox_orm connection of the tables. null is the default
  /// connection.
  static String? connection;

  /// The hook of the last [register]. An older hook does nothing, so a
  /// second call (or a call after `Gate.flush()`) leaves one hook that
  /// works.
  static int _generation = 0;

  /// Adds the gate hook and sets [connection]. Safe to call more than
  /// once.
  static void register({String? connection}) {
    Permissions.connection = connection;
    int mine = ++_generation;
    Gate.before<HasRoles<dynamic>>((
      HasRoles<dynamic> user,
      String ability,
    ) async {
      if (mine != _generation) return null;
      return await user.hasPermissionTo(ability) ? true : null;
    });
  }
}

/// Sets up dox_permission in every isolate. Extend it in `lib/` so the
/// generated container finds it:
/// ```
/// class AppPermissionProvider extends PermissionProvider {}
/// ```
/// For a named database connection:
/// ```
/// class AppPermissionProvider extends PermissionProvider {
///   AppPermissionProvider() : super(connection: 'mysql');
/// }
/// ```
class PermissionProvider extends DoxProvider {
  PermissionProvider({this.connection});

  /// The dox_orm connection of the tables. null is the default.
  final String? connection;

  @override
  void setup() => Permissions.register(connection: connection);
}

/// A role name that is not in the `roles` table. Make the role first
/// with `Role.findOrCreate`.
class RoleNotFoundException implements Exception {
  /// the names that were not found
  final List<String> names;

  const RoleNotFoundException(this.names);

  @override
  String toString() =>
      'RoleNotFoundException: no role named ${names.join(', ')}. '
      'Make it first with Role.findOrCreate().';
}

/// A permission name that is not in the `permissions` table. Make the
/// permission first with `Permission.findOrCreate`.
class PermissionNotFoundException implements Exception {
  /// the names that were not found
  final List<String> names;

  const PermissionNotFoundException(this.names);

  @override
  String toString() =>
      'PermissionNotFoundException: no permission named ${names.join(', ')}. '
      'Make it first with Permission.findOrCreate().';
}
