<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Counter;

use PressWOW\Security\Vendor\Psr\Log\LoggerInterface;
use PressWOW\Security\Vendor\Psr\Log\NullLogger;
use function PressWOW\Security\Vendor\trigger_deprecation;
use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
use PressWOW\Security\Vendor\Webauthn\Exception\CounterException;
use PressWOW\Security\Vendor\Webauthn\MetadataService\CanLogData;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialSource;
final class ThrowExceptionIfInvalid implements CounterChecker, CanLogData
{
    public function __construct(private LoggerInterface $logger = new NullLogger())
    {
    }
    public function setLogger(LoggerInterface $logger): void
    {
        $this->logger = $logger;
    }
    public function check(CredentialRecord $credentialRecord, int $currentCounter): void
    {
        if ($credentialRecord instanceof PublicKeyCredentialSource) {
            trigger_deprecation('web-auth/webauthn-lib', '5.3', 'Passing a PublicKeyCredentialSource to "%s::check()" is deprecated, pass a CredentialRecord instead.', self::class);
        }
        try {
            $currentCounter > $credentialRecord->counter || throw CounterException::create($currentCounter, $credentialRecord->counter, 'Invalid counter.');
        } catch (CounterException $throwable) {
            $this->logger->error('The counter is invalid', ['current' => $currentCounter, 'new' => $credentialRecord->counter]);
            throw $throwable;
        }
    }
}
