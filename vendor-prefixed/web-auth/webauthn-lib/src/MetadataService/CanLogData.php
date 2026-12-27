<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\MetadataService;

use PressWOW\Security\Vendor\Psr\Log\LoggerInterface;
interface CanLogData
{
    public function setLogger(LoggerInterface $logger): void;
}
