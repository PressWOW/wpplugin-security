<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: feature.json manifests
 * Regenerate with: scripts/generate-metadata-registries
 */

declare( strict_types=1 );

return array(
	'maintenance-mode'    => array(
		'slug'          => 'maintenance-mode',
		'name'          => 'Maintenance Mode',
		'version'       => '1.0.0',
		'description'   => 'Temporarily return a maintenance response to anonymous visitors.',
		'feature_class' => 'PressWOW\\Security\\Features\\MaintenanceMode\\Feature',
		'path'          => 'features/maintenance-mode/',
	),
	'passkeys'            => array(
		'slug'          => 'passkeys',
		'name'          => 'Passkeys',
		'version'       => '0.1.0',
		'description'   => 'Let users create, manage, and use passkeys for secure passwordless login.',
		'feature_class' => 'PressWOW\\Security\\Features\\Passkeys\\Feature',
		'path'          => 'features/passkeys/',
	),
	'secret-preview-link' => array(
		'slug'          => 'secret-preview-link',
		'name'          => 'Secret Preview Link',
		'version'       => '1.0.0',
		'description'   => 'Copy a tokenized preview URL for WordPress content.',
		'feature_class' => 'PressWOW\\Security\\Features\\SecretPreviewLink\\Feature',
		'path'          => 'features/secret-preview-link/',
	),
);
