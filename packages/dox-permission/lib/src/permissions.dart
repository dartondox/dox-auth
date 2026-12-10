// ignore_for_file: depend_on_referenced_packages
import 'dart:io' show HttpStatus;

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
/// with `Role.findOrCreate`. When a controller does not catch it, the
/// answer is 404 `{"code": "role_not_found", "message": "No role named
/// x."}`.
class RoleNotFoundException extends IHttpException implements Exception {
  /// the names that were not found
  final List<String> names;

  RoleNotFoundException(this.names) {
    code = HttpStatus.notFound;
    errorCode = 'role_not_found';
    message = 'No role named ${names.join(', ')}.';
  }

  @override
  String toString() =>
      'RoleNotFoundException: no role named ${names.join(', ')}. '
      'Make it first with Role.findOrCreate().';
}

/// A permission name that is not in the `permissions` table. Make the
/// permission first with `Permission.findOrCreate`. When a controller
/// does not catch it, the answer is 404 `{"code":
/// "permission_not_found", ...}`.
class PermissionNotFoundException extends IHttpException implements Exception {
  /// the names that were not found
  final List<String> names;

  PermissionNotFoundException(this.names) {
    code = HttpStatus.notFound;
    errorCode = 'permission_not_found';
    message = 'No permission named ${names.join(', ')}.';
  }

  @override
  String toString() =>
      'PermissionNotFoundException: no permission named ${names.join(', ')}. '
      'Make it first with Permission.findOrCreate().';
}

/// A role or permission name that is empty, has a space at the start or
/// end, or is longer than 255 characters. It is an [ArgumentError], so
/// code that catches one keeps working. When a controller does not catch
/// it, the answer is 422 `{"code": "invalid_name", ...}`.
class InvalidNameException extends ArgumentError implements IHttpException {
  InvalidNameException(String name)
    : super.value(
        name,
        'name',
        'needs 1 to 255 characters, with no space at the start or end',
      );

  @override
  int code = 422;

  @override
  String errorCode = 'invalid_name';

  // ponytail: IHttpException has a message field; the one of
  // ArgumentError is final, so this setter does nothing
  @override
  set message(dynamic value) {}

  @override
  dynamic toResponse() => <String, String>{
    'code': errorCode,
    'message':
        'A name needs 1 to 255 characters, with no space at the '
        'start or end.',
  };
}

/// A rename to a name that another role (or permission) has. When a
/// controller does not catch it, the answer is 409 `{"code":
/// "name_taken", ...}`.
class NameTakenException extends IHttpException implements Exception {
  /// the name that is taken
  final String name;

  /// `role` or `permission`
  final String kind;

  NameTakenException(this.kind, this.name) {
    code = HttpStatus.conflict;
    errorCode = 'name_taken';
    message = 'A $kind named $name already exists.';
  }

  @override
  String toString() => 'NameTakenException: $message';
}
