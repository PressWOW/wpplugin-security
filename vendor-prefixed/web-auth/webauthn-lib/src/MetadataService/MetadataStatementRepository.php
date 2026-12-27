<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\MetadataService;

use PressWOW\Security\Vendor\Webauthn\MetadataService\Statement\MetadataStatement;
interface MetadataStatementRepository
{
    public function findOneByAAGUID(string $aaguid): ?MetadataStatement;
}
