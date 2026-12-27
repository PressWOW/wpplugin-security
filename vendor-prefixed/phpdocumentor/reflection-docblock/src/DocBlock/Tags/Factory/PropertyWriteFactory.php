<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\Tags\Factory;

use PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\DescriptionFactory;
use PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\Tag;
use PressWOW\Security\Vendor\phpDocumentor\Reflection\DocBlock\Tags\PropertyWrite;
use PressWOW\Security\Vendor\phpDocumentor\Reflection\TypeResolver;
use PressWOW\Security\Vendor\phpDocumentor\Reflection\Types\Context;
use PressWOW\Security\Vendor\PHPStan\PhpDocParser\Ast\PhpDoc\PhpDocTagNode;
use PressWOW\Security\Vendor\PHPStan\PhpDocParser\Ast\PhpDoc\PropertyTagValueNode;
use PressWOW\Security\Vendor\Webmozart\Assert\Assert;
use function is_string;
use function trim;
/**
 * @internal This class is not part of the BC promise of this library.
 */
final class PropertyWriteFactory implements PHPStanFactory
{
    private DescriptionFactory $descriptionFactory;
    private TypeResolver $typeResolver;
    public function __construct(TypeResolver $typeResolver, DescriptionFactory $descriptionFactory)
    {
        $this->descriptionFactory = $descriptionFactory;
        $this->typeResolver = $typeResolver;
    }
    public function create(PhpDocTagNode $node, Context $context): Tag
    {
        $tagValue = $node->value;
        Assert::isInstanceOf($tagValue, PropertyTagValueNode::class);
        $description = $tagValue->getAttribute('description');
        if (is_string($description) === \false) {
            $description = $tagValue->description;
        }
        return new PropertyWrite(trim($tagValue->propertyName, '$'), $this->typeResolver->createType($tagValue->type, $context), $this->descriptionFactory->create($description, $context));
    }
    public function supports(PhpDocTagNode $node, Context $context): bool
    {
        return $node->value instanceof PropertyTagValueNode && $node->name === '@property-write';
    }
}
