<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Counter;

use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
interface CounterChecker
{
    public function check(CredentialRecord $credentialRecord, int $currentCounter): void;
}
