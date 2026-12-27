<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Event;

use PressWOW\Security\Vendor\Webauthn\AttestationStatement\AttestationObject;
class AttestationObjectLoaded implements WebauthnEvent
{
    public function __construct(public readonly AttestationObject $attestationObject)
    {
    }
    public static function create(AttestationObject $attestationObject): self
    {
        return new self($attestationObject);
    }
}
