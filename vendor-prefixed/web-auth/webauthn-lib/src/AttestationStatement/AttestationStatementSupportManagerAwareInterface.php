<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\AttestationStatement;

interface AttestationStatementSupportManagerAwareInterface
{
    public function setAttestationStatementSupportManager(AttestationStatementSupportManager $manager): void;
}
