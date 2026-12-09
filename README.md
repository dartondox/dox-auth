# dox-auth

The auth packages of [Dox](https://dartondox.dev), a web backend framework for Dart.

| Package | What it is |
| --- | --- |
| [`dox_auth`](packages/dox-auth) | Authentication with session, JWT and access token drivers. |
| [`dox_permission`](packages/dox-permission) | Roles and permissions in the database, for the gates of `dox_auth`. |

All packages share one version. Docs: [dartondox.dev](https://dartondox.dev).

## Local development

The repo is a [Dart pub workspace](https://dart.dev/tools/pub/workspaces).
One `dart pub get` at the root links all packages.

`ci/use-siblings.sh` clones the other Dox repos next to this repo and
writes a `pubspec_overrides.yaml` at the root (it is in `.gitignore`), so
the packages use their newest code, not pub.dev.

## Tests

```bash
cd packages/dox-auth
dart test
cd ../dox-permission
dart test
```
