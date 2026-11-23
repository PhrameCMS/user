# AGENTS.md — `phramecms/user`

> Shared ecosystem rules: [`PhrameCMS/cms/docs/agentic-workflow.md`](https://git.itsup.dk/PhrameCMS/cms/src/branch/main/docs/agentic-workflow.md)

## Module Purpose
`phramecms/user` implements identity, RBAC/ABAC authorization, first-class scoped AI Agent Tokens, auth middleware, and persistent immutable audit logging.

## Strict Boundaries (Non-Goals)
- No entity/field content modeling (`phramecms/entity`)
- Never log plaintext passwords or raw bearer/agent tokens in audit logs or exceptions
- Security-sensitive changes (auth bypass rules, token hashing, privilege escalation boundaries) MUST NOT carry `agent/auto-merge`

## Dependencies (Early `0.x` Forgejo VCS)
- `phramecms/core`, `phramecms/database` (and optional `phramecms/routing`) via `https://git.itsup.dk/PhrameCMS/*.git`

## Coding Standards
- PHP `^8.5`, `declare(strict_types=1);` in every PHP file.
- PSR-4 namespace: `PhrameCms\User\` -> `src/`, tests: `PhrameCms\User\Tests\` -> `tests/`.
- Hash agent tokens with a strong cryptographic hash (`hash('sha256', ...)` with high-entropy random tokens) and compare using `hash_equals()`.
- Enforce deny-by-default authorization in `PolicyEnforcerInterface`.

## Workflow & Verification
1. Pick issues with `status/ready` + zero open Forgejo dependencies.
2. Flip to `status/in-progress`, branch `feat/issue-<id>-<slug>`, implement + security-focused unit tests.
3. Run `composer check` before pushing.
4. Open PR with `Closes #<id>`, flip issue to `status/in-review`. Always require human merge for security/auth code.
