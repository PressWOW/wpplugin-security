<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\SpomkyLabs\Pki\ASN1\Type\Tagged;

use PressWOW\Security\Vendor\SpomkyLabs\Pki\ASN1\Feature\ElementBase;
use PressWOW\Security\Vendor\SpomkyLabs\Pki\ASN1\Type\UnspecifiedType;
/**
 * Interface for classes providing explicit tagging.
 */
interface ExplicitTagging extends ElementBase
{
    /**
     * Get explicitly tagged wrapped element.
     */
    public function explicit(): UnspecifiedType;
}
