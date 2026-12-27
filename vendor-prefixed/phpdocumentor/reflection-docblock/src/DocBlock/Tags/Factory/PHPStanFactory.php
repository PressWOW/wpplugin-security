<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\Tags\Factory;

use PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\Tag;
use PressWOW\Security\Vendor\phpDocumentor\Reflection\Types\Context;
use PressWOW\Security\Vendor\PHPStan\PhpDocParser\Ast\PhpDoc\PhpDocTagNode;
interface PHPStanFactory
{
    public function create(PhpDocTagNode $node, Context $context): Tag;
    public function supports(PhpDocTagNode $node, Context $context): bool;
}
