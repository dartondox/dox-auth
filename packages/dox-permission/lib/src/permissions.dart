// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart';

import 'has_roles.dart';

/// Turns on dox_permission in this isolate. It adds a `Gate.fallback`: a
/// user with a permission of the same name as the ability is allowed. So
/// `req.can('edit posts')`, `req.authorize('edit posts')` and
/// `Can('edit posts')` check the database permissions.
///
/// The fallback runs last: a `Gate.before` hook, a gate of `Gate.define`
/// and every policy decide first. A permission never allows an ability
/// that a gate or a policy (of any model) has. A policy that wants a
/// permission asks for it itself:
/// ```
/// Future<bool> update(User user, Post post) async =>
///     post.userId == user.id || await user.hasPermissionTo('edit posts');
/// ```
///
/// Most apps use [PermissionProvider], which calls [register].
/// ```
/// Permissions.register();
/// await Gate.allows(user, 'edit posts'); // true when user has it
/// ```
class Permissions {
  /// The dox_orm connection of the tables. null is the default
  /// connection.
  static String? connection;

  /// The fallback of the last [register]. An older one gives false, so a
  /// second call (or a call after `Gate.flush()`) leaves one fallback
  /// that works.
  static int _generation = 0;

  /// Adds the gate fallback and sets [connection]. Safe to call more than
  /// once.
  static void register({String? connection}) {
    Permissions.connection = connection;
    int mine = ++_generation;
    Gate.fallback<HasRoles<dynamic>>((HasRoles<dynamic> user, String ability) {
      if (mine != _generation) return false;
      return user.hasPermissionTo(ability);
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
