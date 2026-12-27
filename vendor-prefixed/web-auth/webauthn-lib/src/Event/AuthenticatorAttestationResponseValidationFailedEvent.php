<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Event;

use Throwable;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponse;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialCreationOptions;
readonly class AuthenticatorAttestationResponseValidationFailedEvent
{
    public function __construct(public AuthenticatorAttestationResponse $authenticatorAttestationResponse, public PublicKeyCredentialCreationOptions $publicKeyCredentialCreationOptions, public string $host, public Throwable $throwable)
    {
    }
}
