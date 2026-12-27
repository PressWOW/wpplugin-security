<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\CBOR;

interface Normalizable
{
    /**
     * @return mixed|null
     */
    public function normalize();
}
