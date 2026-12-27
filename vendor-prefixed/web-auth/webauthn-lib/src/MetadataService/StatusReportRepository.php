<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\MetadataService;

use PressWOW\Security\Vendor\Webauthn\MetadataService\Statement\StatusReport;
interface StatusReportRepository
{
    /**
     * @return StatusReport[]
     */
    public function findStatusReportsByAAGUID(string $aaguid): array;
}
