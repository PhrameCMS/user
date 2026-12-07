<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\User\Exception\UserException;

final readonly class AuditQueryResult
{
    /**
     * @param list<AuditRecord> $records
     *
     * @throws UserException
     */
    public function __construct(
        public array $records,
        public int $total,
        public int $limit,
        public int $offset,
    ) {
        if ($total < 0) {
            throw new UserException('Audit query total must be a non-negative integer.');
        }

        if ($limit < 0) {
            throw new UserException('Audit query limit must be a non-negative integer.');
        }

        if ($offset < 0) {
            throw new UserException('Audit query offset must be a non-negative integer.');
        }
    }
}
