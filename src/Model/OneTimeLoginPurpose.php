<?php

declare(strict_types=1);

namespace PhrameCms\User\Model;

enum OneTimeLoginPurpose: string
{
    case Login = 'login';
    case PasswordReset = 'password_reset';
}
