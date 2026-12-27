<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\CBOR\Tag;

use PressWOW\Security\Vendor\CBOR\CBORObject;
interface TagManagerInterface
{
    public function createObjectForValue(int $additionalInformation, ?string $data, CBORObject $object): TagInterface;
}
