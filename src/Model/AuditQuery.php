<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use PhrameCms\Core\Security\ActorType;
use PhrameCms\User\Exception\UserException;

final readonly class AuditQuery
{
    /** @var list<string> */
    public array $excludeOperations;

    /**
     * @param list<string> $excludeOperations
     *
     * @throws UserException
     */
    public function __construct(
        public int $limit = 50,
        public int $offset = 0,
        public ?string $actorId = null,
        public ?ActorType $actorType = null,
        public ?string $operation = null,
        public ?bool $success = null,
        public ?string $correlationId = null,
        array $excludeOperations = [],
    ) {
        if ($limit < 0) {
            throw new UserException('Audit log limit must be a non-negative integer.');
        }

        if ($offset < 0) {
            throw new UserException('Audit log offset must be a non-negative integer.');
        }

        $normalizedExclusions = [];
        foreach ($excludeOperations as $index => $excluded) {
            if (trim($excluded) === '') {
                throw new UserException(sprintf(
                    'Audit log excluded operation at index %d must be a non-empty string.',
                    $index,
                ));
            }

            $normalizedExclusions[] = $excluded;
        }

        $this->excludeOperations = array_values(array_unique($normalizedExclusions));
    }
}
