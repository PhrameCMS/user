<?php

declare(strict_types=1);

namespace PhrameCms\User\Contract;

use PhrameCms\Core\Audit\AuditRecord;

interface AuditRepositoryInterface
{
    public function append(AuditRecord $record): void;

    /**
     * @return list<AuditRecord>
     */
    public function recent(int $limit = 50, ?string $actorId = null, ?string $operation = null): array;
}
