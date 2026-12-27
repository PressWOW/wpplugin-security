<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\CeremonyStep;

interface TopOriginValidator
{
    public function validate(string $topOrigin): void;
}
