<p>
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark.svg">
    <img src="https://raw.githubusercontent.com/PhrameCMS/.github/main/brand/logo-mark.svg" alt="PhrameCMS" width="40" height="40">
  </picture>
</p>

# PhrameCMS User, Auth & Audit (`phramecms/user`)

Identity, RBAC/ABAC authorization, first-class AI Agent credentials, browser sessions & CSRF protection, one-time login tokens, and persistent immutable audit logging module for **PhrameCMS**.

## Installation

```bash
composer require phramecms/user
```

## Quick Start (`UserModule` Bootstrap)

Register `UserModule` alongside `DatabaseModule` in the PhrameCMS `Kernel`:

```php
<?php

declare(strict_types=1);

use PhrameCms\Core\Kernel;
use PhrameCms\Database\DatabaseModule;
use PhrameCms\User\UserModule;

$kernel = new Kernel([
    new DatabaseModule('sqlite:///:memory:'),
    new UserModule(), // autoInstallSchema: true by default
]);
$kernel->boot();
```

`UserModule` automatically wires:
- Schema installer (`UserSchemaInstaller`, tagged with `SchemaInstallerInterface::SERVICE_TAG` at priority `100`) creating `phrame_users`, `phrame_roles`, `phrame_user_roles`, `phrame_agent_tokens`, `phrame_audit_log`, `phrame_sessions`, and `phrame_user_one_time_tokens`.
- Policy & operation discovery enforcement (`RbacPolicyEnforcer` aliased to both `PolicyEnforcerInterface` and `OperationVisibilityEnforcerInterface`).
- Immutable audit logging (`DatabaseAuditLogger` aliased to `AuditLoggerInterface` and `AuditRepositoryInterface`).
- Repositories (`DatabaseUserRepository`, `DatabaseRoleRepository`, `DatabaseAgentTokenRepository`, `DatabaseSessionRepository`, `DatabaseOneTimeLoginTokenRepository`).
- Authenticators & helpers (`AgentTokenManager`, `SessionManager`, `OneTimeLoginManager`, `ActorLabelResolver`).
- HTTP middleware (`BearerAuthMiddleware` tagged on `HttpKernel::MIDDLEWARE_TAG` at priority `100`, plus `SessionAuthMiddleware`) when `phramecms/routing` is installed.
- All 15 Core `OperationInterface` implementations registered on `OperationRegistry`.

## Capabilities

- **Human Users & Roles**: Manage user accounts, Argon2id password hashing (`PasswordHasher`), roles, and granular permission grants (e.g., `entity.content.article.create`, `entity.content.article.publish`, `config.write`, `schema.modify`, wildcards like `entity.*` or `*`).
- **First-Class AI Agent Tokens**:
  - Dedicated agent credentials (`AgentTokenManager` / `TokenAuthenticatorInterface`) distinct from human accounts (`ActorType::Agent`), stored as SHA-256 hashes and verified with `hash_equals()`, with optional `expires_at` and revocation.
  - Strict **capability scope allowlists** — agent actors never inherit human role permissions, even when `on_behalf_of` is set.
  - Optional `on_behalf_of` human attribution and `session_id` tracking via the `X-Session-Id` HTTP header (max 191 bytes).
- **Browser Sessions & CSRF**:
  - Cookie-backed human sessions via `SessionManager` (`SessionAuthenticatorInterface`), `SessionCookie`, and `SessionAuthMiddleware`.
  - Per-session CSRF token validation on mutating HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`) via the `_csrf` form field or `X-CSRF-Token` header.
- **One-Time Login Tokens**:
  - `OneTimeLoginManager` (`OneTimeLoginManagerInterface`) supporting `issue()`, `peek()`, atomic `redeem()`, `revokeAllForUser()`, and `purgeExpired()` for `OneTimeLoginPurpose::Login` and `OneTimeLoginPurpose::PasswordReset`.
- **Anonymous Actor & Route Modes**:
  - `AuthenticatedActor::anonymous()` (`id: 'anonymous'`, role `role_anonymous`) for routes marked `optional_auth: true` in `BearerAuthMiddleware`.
  - Route metadata flags supported by `BearerAuthMiddleware`: `public: true`, `optional_auth: true`, and `auth: 'session'` (defers to `SessionAuthMiddleware`).
- **Policy & Operation Discovery Enforcement**:
  - `RbacPolicyEnforcer` implements both `PolicyEnforcerInterface` and `OperationVisibilityEnforcerInterface` with deny-by-default semantics across REST API, MCP, and CLI, enabling permission-aware operation discovery.
- **Actor Label Resolution**:
  - `ActorLabelResolver` resolves human-readable display labels for users and agent tokens with per-instance caching.
- **Immutable Audit Trail**:
  - `DatabaseAuditLogger` implements `AuditLoggerInterface` and `AuditRepositoryInterface`, recording `actor_id`, `actor_type`, `on_behalf_of`, `session_id`, `operation`, `target`, `dry_run`, `success`, `before_hash`, `after_hash`, `correlation_id`, `metadata`, and `occurred_at`.

## Registered Operations (15)

| Operation | Required Permission | Mutates State | Dry-Run |
| :--- | :--- | :---: | :---: |
| `user.list` | `user.read` | No | No |
| `user.create` | `user.write` | Yes | Yes |
| `user.update` | `user.write` | Yes | Yes |
| `user.assign_role` | `user.admin` | Yes | Yes |
| `user.revoke_role` | `user.admin` | Yes | Yes |
| `user.set_password` | `user.write` | Yes | Yes |
| `role.list` | `role.read` | No | No |
| `role.create` | `role.admin` | Yes | Yes |
| `role.update` | `role.admin` | Yes | Yes |
| `role.delete` | `role.admin` | Yes | Yes |
| `agent_token.list` | `agent_token.read` | No | No |
| `agent_token.create` | `agent_token.write` | Yes | Yes |
| `agent_token.revoke` | `agent_token.write` | Yes | Yes |
| `audit.list` | `audit.read` | No | No |
| `auth.whoami` | *(authenticated actor)* | No | No |

## AI-First Design Role

Security for autonomous AI agents cannot rely on shared admin passwords or UI-only checks. By distinguishing agent principals, scoping capabilities per token, enforcing policies and operation visibility inside the Core Operation Pipeline, and persisting immutable audit logs with `on_behalf_of` and `session_id` attribution, PhrameCMS lets teams grant AI agents precise, revocable, observable authority.

## Dependencies

- PHP `^8.5`
- `phramecms/core` (`^0.2`)
- `phramecms/database` (`^0.2`)
- `psr/clock` (`^1.0`), `psr/container` (`^2.0`)
- `psr/http-factory` (`^1.0`), `psr/http-message` (`^2.0`), `psr/http-server-handler` (`^1.0`), `psr/http-server-middleware` (`^1.0`)
- `phramecms/routing` (`^0.2`, optional — enables `BearerAuthMiddleware` and `SessionAuthMiddleware` integration when installed)

## Local Verification

```bash
composer check
```

Runs PHP syntax linting, PHPStan (`max`), PHP-CS-Fixer (`--dry-run`), and the PHPUnit test suite.

## Ecosystem

Part of the [PhrameCMS](https://github.com/PhrameCMS) multi-repo suite. See [`PhrameCMS/cms`](https://github.com/PhrameCMS/cms) for the starter distribution and architecture docs.
