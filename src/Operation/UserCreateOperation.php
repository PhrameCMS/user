<?php

declare(strict_types=1);

namespace PhrameCms\User\Operation;

use PhrameCms\Core\Clock\SystemClock;
use PhrameCms\Core\Contract\OperationInterface;
use PhrameCms\Core\Exception\AuthorizationException;
use PhrameCms\Core\Operation\ExecutionContext;
use PhrameCms\Core\Operation\OperationMetadata;
use PhrameCms\Core\Operation\OperationResult;
use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Contract\RoleRepositoryInterface;
use PhrameCms\User\Contract\UserRepositoryInterface;
use PhrameCms\User\Exception\DuplicateUserException;
use PhrameCms\User\Model\User;
use PhrameCms\User\Security\ActorAuthorizationResolver;
use PhrameCms\User\Security\AuthenticatedActor;
use PhrameCms\User\Security\PasswordHasher;
use Psr\Clock\ClockInterface;
use SensitiveParameter;

final readonly class UserCreateOperation implements OperationInterface
{
    public const string NAME = 'user.create';
    public const int MIN_PASSWORD_LENGTH = PasswordHasher::MIN_PASSWORD_LENGTH;

    private ClockInterface $clock;

    public function __construct(
        private UserRepositoryInterface $users,
        private RoleRepositoryInterface $roles,
        ?ClockInterface $clock = null,
    ) {
        $this->clock = $clock ?? new SystemClock();
    }

    public function metadata(): OperationMetadata
    {
        return new OperationMetadata(
            name: self::NAME,
            description: 'Create a new user account.',
            inputSchema: [
                'type' => 'object',
                'required' => ['username', 'email'],
                'properties' => [
                    'id' => OperationSupport::idSchema(),
                    'username' => OperationSupport::labelSchema(),
                    'email' => ['type' => 'string', 'minLength' => 3, 'maxLength' => 191],
                    'password' => ['type' => ['string', 'null'], 'minLength' => self::MIN_PASSWORD_LENGTH],
                    'active' => ['type' => 'boolean'],
                    'role_ids' => [
                        'type' => 'array',
                        'items' => OperationSupport::idSchema(),
                    ],
                ],
                'additionalProperties' => false,
            ],
            outputSchema: [
                'type' => 'object',
                'required' => ['user', 'created'],
                'properties' => [
                    'user' => ['type' => 'object'],
                    'created' => ['type' => 'boolean'],
                ],
            ],
            requiredPermissions: ['user.write'],
            mutatesState: true,
            supportsDryRun: true,
            supportsProposals: false,
            supportsIdempotencyReplay: false,
        );
    }

    /**
     * @param array<string, mixed> $input
     */
    public function execute(#[SensitiveParameter] array $input, ExecutionContext $context): OperationResult
    {
        $username = trim(OperationSupport::requireNonEmptyString($input, 'username'));
        $email = User::normalizeEmail(OperationSupport::requireNonEmptyString($input, 'email'));

        if (filter_var($email, FILTER_VALIDATE_EMAIL) === false) {
            throw OperationSupport::validationError('/email', 'Email address is not valid.', 'format');
        }

        $active = true;
        if (array_key_exists('active', $input)) {
            if (!is_bool($input['active'])) {
                throw OperationSupport::validationError('/active', 'Field "active" must be a boolean.', 'type');
            }
            $active = $input['active'];
        }

        $roleIds = OperationSupport::extractStringList($input, 'role_ids');
        sort($roleIds);

        $callerPermissions = null;
        if ($roleIds !== [] && $context->actor->type() !== ActorType::System) {
            $callerPermissions = ActorAuthorizationResolver::resolve(
                actor: $context->actor,
                roles: $this->roles,
                users: $this->users,
                operation: self::NAME,
                requiredPermissions: ['user.admin'],
            )['permissions'];

            if (!OperationSupport::permissionsGrant($callerPermissions, 'user.admin')) {
                throw AuthorizationException::denied(
                    actorId: $context->actor->id(),
                    operation: self::NAME,
                    requiredPermissions: ['user.admin'],
                    reason: 'Assigning roles during user creation requires the "user.admin" permission.',
                );
            }
        }

        $assignedRolePermissions = [];
        foreach ($roleIds as $index => $roleId) {
            if ($roleId === AuthenticatedActor::ANONYMOUS_ROLE_ID) {
                throw OperationSupport::validationError(
                    sprintf('/role_ids/%d', $index),
                    sprintf(
                        'Role "%s" is reserved for unauthenticated anonymous visitors and cannot be assigned to user accounts.',
                        AuthenticatedActor::ANONYMOUS_ROLE_ID,
                    ),
                    'protected',
                );
            }

            $role = $this->roles->findById($roleId);
            if ($role === null) {
                throw OperationSupport::validationError(
                    sprintf('/role_ids/%d', $index),
                    sprintf('Role "%s" does not exist.', $roleId),
                    'exists',
                );
            }

            foreach ($role->permissions as $permission) {
                $assignedRolePermissions[] = $permission;
            }
        }

        if (
            $callerPermissions !== null
            && !ActorAuthorizationResolver::permissionsCover($callerPermissions, $assignedRolePermissions)
        ) {
            throw AuthorizationException::denied(
                actorId: $context->actor->id(),
                operation: self::NAME,
                requiredPermissions: ['user.admin'],
                reason: 'Actor cannot assign roles granting permissions outside their own effective permissions.',
            );
        }

        $explicitId = OperationSupport::optionalNonEmptyString($input, 'id');
        if ($explicitId !== null && $this->users->findById($explicitId) !== null) {
            throw new DuplicateUserException(sprintf('A user with id "%s" already exists.', $explicitId));
        }

        if ($this->users->findByUsername($username) !== null) {
            throw new DuplicateUserException(sprintf('A user with username "%s" already exists.', $username));
        }

        if ($this->users->findByEmail($email) !== null) {
            throw new DuplicateUserException(sprintf('A user with email "%s" already exists.', $email));
        }

        $passwordHash = null;
        if (array_key_exists('password', $input) && $input['password'] !== null) {
            if (!is_string($input['password']) || strlen($input['password']) < self::MIN_PASSWORD_LENGTH) {
                throw OperationSupport::validationError(
                    '/password',
                    sprintf('Password must be a string of at least %d characters.', self::MIN_PASSWORD_LENGTH),
                    'minLength',
                );
            }

            if (!$context->dryRun) {
                $passwordHash = PasswordHasher::hash($input['password']);
            }
        }

        $userId = $explicitId ?? ($context->dryRun ? 'usr_preview' : 'usr_' . bin2hex(random_bytes(16)));
        $now = $this->clock->now();

        $user = new User(
            id: $userId,
            username: $username,
            email: $email,
            active: $active,
            roleIds: $roleIds,
            createdAt: $now,
            updatedAt: $now,
            passwordHash: $passwordHash,
        );

        if (!$context->dryRun) {
            $this->users->save($user);
        }

        $userArray = $user->toArray();

        return new OperationResult(
            data: [
                'user' => $userArray,
                'created' => !$context->dryRun,
            ],
            dryRun: $context->dryRun,
            diff: [
                'before' => null,
                'after' => $userArray,
            ],
            target: 'user:' . $user->id,
            beforeHash: null,
            afterHash: OperationSupport::hashPayload($userArray),
        );
    }
}
