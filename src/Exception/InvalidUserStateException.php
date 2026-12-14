<?php

declare(strict_types=1);

namespace PhrameCms\User\Exception;

use PhrameCms\Core\Contract\ClientErrorExceptionInterface;
use PhrameCms\Core\Exception\DomainErrorCategory;

class InvalidUserStateException extends UserException implements ClientErrorExceptionInterface
{
    public function errorCategory(): DomainErrorCategory
    {
        return DomainErrorCategory::InvalidState;
    }
}
