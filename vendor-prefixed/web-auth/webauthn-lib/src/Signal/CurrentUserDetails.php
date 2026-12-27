<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Signal;

use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRpEntity;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialUserEntity;
readonly class CurrentUserDetails implements Signal
{
    public function __construct(public PublicKeyCredentialRpEntity $rp, public PublicKeyCredentialUserEntity $user)
    {
    }
}
