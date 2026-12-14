<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\User\Contract\OneTimeLoginTokenRepositoryInterface;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\SessionRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Exception\InvalidUserStateException;
use PhrameCms\User\Exception\ResourceNotFoundException;
use PhrameCms\User\Model\User;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use Psr\Clock\ClockInterface;

final readonly class UserUpdateOperation implements OperationInterface
{
    public const string NAME = 'user.update';

    private ClockInterface $clock;

    public function __construct(
        private UserRepositoryInterface $users,
        private RoleRepositoryInterface $roles,
        private SessionRepositoryInterface $sessions,
        ?ClockInterface $clock = null,
        private ?OneTimeLoginTokenRepositoryInterface $oneTimeTokens = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Update an existing user account email and/or active status with lockout protection.',
            inputSchema: [
                'type' => 'object',
                'required' => ['user_id'],
                'properties' => [
                    'user_id' => OperationSupport::idSchema(),
                    'email' => ['type' => 'string', 'minLength' => 3, 'maxLength' => 191],
                    'active' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['user', 'updated', 'sessions_revoked'],
                'properties' => [
                    'user' => ['type' => 'object'],
                    'updated' => ['type' => 'boolean'],
                    'sessions_revoked' => ['type' => 'boolean'],
                    'would_revoke_sessions' => ['type' => 'boolean'],
                ],
                'additionalProperties' => false,
            ],
            requiredPermissions: ['user.write'],
            mutatesState: true,
            supportsDryRun: true,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(array $input, ExecutionContext $context): OperationResult
    {
        $userId = OperationSupport::requireNonEmptyString($input, 'user_id');

        $hasEmail = array_key_exists('email', $input);
        $hasActive = array_key_exists('active', $input);

        if (!$hasEmail && !$hasActive) {
            throw OperationSupport::validationError(
                '/',
                'At least one of "email" or "active" must be provided.',
                'required',
            );
        }

        $email = null;
        if ($hasEmail) {
            $email = User::normalizeEmail(OperationSupport::requireNonEmptyString($input, 'email'));
            if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
                throw OperationSupport::validationError('/email', 'Email address is not valid.', 'format');
            }
        }

        $active = null;
        if ($hasActive) {
            if (!is_bool($input['active'])) {
                throw OperationSupport::validationError('/active', 'Field "active" must be a boolean.', 'type');
            }
            $active = $input['active'];
        }

        $user = $this->users->findById($userId);
        if ($user === null) {
            throw new ResourceNotFoundException(sprintf('User "%s" was not found.', $userId));
        }

        ActorAuthorizationResolver::assertActorDominatesUser(
            actor: $context->actor,
            targetUser: $user,
            roles: $this->roles,
            users: $this->users,
            operation: self::NAME,
            requiredPermissions: ['user.write'],
        );

        if ($email !== null && $email !== $user->email) {
            $existingByEmail = $this->users->findByEmail($email);
            if ($existingByEmail !== null && $existingByEmail->id !== $user->id) {
                throw new DuplicateUserException(sprintf('A user with email "%s" already exists.', $email));
            }
        }

        $newEmail = $email ?? $user->email;
        $newActive = $active ?? $user->active;
        $isDeactivating = $user->active && !$newActive;

        if ($active === false && $context->actor->id() === $user->id) {
            throw new InvalidUserStateException('An actor cannot deactivate their own user account.');
        }

        if ($isDeactivating) {
            $adminRoleIds = OperationSupport::collectPrivilegedRoleIds($this->roles, 'user.admin');
            if (
                OperationSupport::hasAnyRoleId($user->roleIds, $adminRoleIds)
                && !OperationSupport::hasAnotherActiveUserWithAnyRole($this->users, $adminRoleIds, $user->id)
            ) {
                throw new InvalidUserStateException('Cannot deactivate the last active admin user.');
            }
        }

        $changed = $newEmail !== $user->email || $newActive !== $user->active;
        $now = $this->clock->now();

        $afterUser = $changed
            ? new User(
                id: $user->id,
                username: $user->username,
                email: $newEmail,
                active: $newActive,
                roleIds: $user->roleIds,
                createdAt: $user->createdAt,
                updatedAt: $now,
                passwordHash: $user->passwordHash(),
            )
            : $user;

        if (!$context->dryRun && $changed) {
            $this->users->save($afterUser);

            if ($isDeactivating) {
                $this->sessions->revokeAllForUser($user->id, $now);
                $this->oneTimeTokens?->revokeAllForUser($user->id, $now);
            }
        }

        $beforeArray = $user->toArray();
        $afterArray = $afterUser->toArray();

        $data = [
            'user' => $afterArray,
            'updated' => !$context->dryRun && $changed,
            'sessions_revoked' => !$context->dryRun && $isDeactivating,
        ];

        if ($context->dryRun) {
            $data['would_revoke_sessions'] = $isDeactivating;
        }

        return new OperationResult(
            data: $data,
            dryRun: $context->dryRun,
            diff: [
                'before' => [
                    'email' => $user->email,
                    'active' => $user->active,
                ],
                'after' => [
                    'email' => $afterUser->email,
                    'active' => $afterUser->active,
                    'revoke_sessions' => $isDeactivating,
                ],
            ],
            target: 'user:' . $user->id,
            beforeHash: OperationSupport::hashPayload($beforeArray),
            afterHash: OperationSupport::hashPayload($afterArray),
        );
    }
}
