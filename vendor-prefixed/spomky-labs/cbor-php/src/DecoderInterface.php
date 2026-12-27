<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\CBOR;

interface DecoderInterface
{
    public function decode(Stream $stream): CBORObject;
}
