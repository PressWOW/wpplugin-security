<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\CBOR;

interface Stream
{
    public function read(int $length): string;
}
