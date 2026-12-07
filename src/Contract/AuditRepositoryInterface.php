<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\Core\Audit\AuditRecord;
use PhrameCms\User\Model\AuditQuery;
use PhrameCms\User\Model\AuditQueryResult;

interface AuditRepositoryInterface
{
    public function append(AuditRecord $record): void;

    /**
     * @return list<AuditRecord>
     */
    public function recent(int $limit = 50, ?string $actorId = null, ?string $operation = null): array;

    public function query(AuditQuery $query): AuditQueryResult;
}
