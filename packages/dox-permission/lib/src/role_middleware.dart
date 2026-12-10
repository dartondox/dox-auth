// ignore_for_file: depend_on_referenced_packages
import 'package:dox_auth/dox_auth.dart';
import 'package:dox_core/dox_core.dart';

import 'has_roles.dart';

/// Role checks for the logged-in user of the request (`req.auth`).
/// A guest, or a user model without [HasRoles], has no role.
/// ```
/// if (await req.hasRole('admin')) { ... }
/// ```
extension RoleRequest on IDoxRequest {
  HasRoles<dynamic>? get _roleUser {
    Object? user = auth?.user<Object>();
    return user is HasRoles<dynamic> ? user : null;
  }

  /// true when the user has the role [name].
  Future<bool> hasRole(String name) async {
    return await _roleUser?.hasRole(name) ?? false;
  }

  /// true when the user has at least one of the roles [names].
  Future<bool> hasAnyRole(List<String> names) async {
    return await _roleUser?.hasAnyRole(names) ?? false;
  }

  /// true when the user has every role of [names].
  Future<bool> hasAllRoles(List<String> names) async {
    return await _roleUser?.hasAllRoles(names) ?? false;
  }
}

/// Middleware: go on only when the user has the role (or one of the
/// roles). Put it after `AuthMiddleware`, so `req.auth` is set.
/// A guest gets 401, a user without the role gets 403. With
/// `AuthFlags(forbidGuest: true)`, a guest gets 403 too.
/// ```
/// Route.get('admin', <dynamic>[AuthMiddleware(), HasRole('admin'), handler]);
/// Route.get('posts', <dynamic>[
///   AuthMiddleware(),
///   HasRole.any(<String>['admin', 'editor']),
///   handler,
/// ]);
/// ```
class HasRole implements IDoxMiddleware {
  /// the user needs at least one of these roles
  final List<String> roles;

  /// the user needs the role [role]
  HasRole(String role) : roles = <String>[role];

  /// the user needs at least one of [roles]
  HasRole.any(this.roles) {
    if (roles.isEmpty) throw ArgumentError('HasRole.any needs a role.');
  }

  @override
  Future<dynamic> handle(IDoxRequest req) async {
    Object? user = req.auth?.user<Object>();
    if (user is HasRoles<dynamic> && await user.hasAnyRole(roles)) return req;
    if (user == null && !AuthEngine().flags.forbidGuest) {
      throw UnAuthorizedException();
    }
    throw ForbiddenHttpException();
  }
}
