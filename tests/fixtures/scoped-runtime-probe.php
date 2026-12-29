<?php
/**
 * Clean-process probe for the shipped plugin bootstrap.
 */

declare( strict_types=1 );

$plugin_dir = rtrim( (string) ( $argv[1] ?? '' ), '/\\' );
if ( '' === $plugin_dir || ! is_file( $plugin_dir . '/presswow-security.php' ) ) {
	fwrite( STDERR, "Plugin directory is invalid.\n" );
	exit( 64 );
}

define( 'ABSPATH', dirname( $plugin_dir, 4 ) . '/' );

function plugin_dir_path( string $file ): string {
	return dirname( $file ) . '/';
}

function plugin_dir_url( string $file ): string {
	unset( $file );
	return 'https://example.test/wp-content/plugins/presswow-security/';
}

function plugin_basename( string $file ): string {
	return 'presswow-security/' . basename( $file );
}

function add_action( string $hook, mixed $callback ): bool {
	unset( $hook, $callback );
	return true;
}

function register_activation_hook( string $file, mixed $callback ): void {
	unset( $file, $callback );
}

function register_deactivation_hook( string $file, mixed $callback ): void {
	unset( $file, $callback );
}

require $plugin_dir . '/presswow-security.php';

$loaded = \PressWOW\Security\Generated\Plugin_Kernel::load_autoloader();
$result = array(
	'loaded'                => $loaded,
	'webauthn_loaded_by_bootstrap' => class_exists(
		'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential',
		false
	),
	'scoped_loader'         => class_exists(
		'PressWOW\\Security\\Vendor\\Composer\\Autoload\\ClassLoader',
		false
	),
	'scoped_webauthn'       => class_exists(
		'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential'
	),
	'scoped_updater_absent' => ! class_exists(
		'PressWOW\\Security\\Vendor\\YahnisElsts\\PluginUpdateChecker\\v5\\PucFactory'
	),
	'scoped_parsers_absent' => ! class_exists( 'PressWOW\\Security\\Vendor\\Parsedown' )
		&& ! class_exists( 'PressWOW\\Security\\Vendor\\PucReadmeParser' ),
	'scoped_installed'      => class_exists(
		'PressWOW\\Security\\Vendor\\Composer\\InstalledVersions'
	),
	'scoped_static_init'    => class_exists(
		'PressWOW\\Security\\Vendor\\Composer\\Autoload\\ComposerStaticInitPressWOWSecurityScoped',
		false
	),
	'unprefixed_loader'     => class_exists( 'Composer\\Autoload\\ClassLoader', false ),
	'unprefixed_webauthn'   => class_exists( 'Webauthn\\PublicKeyCredential', false ),
	'unprefixed_updater_absent' => ! class_exists(
		'YahnisElsts\\PluginUpdateChecker\\v5\\PucFactory',
		false
	),
	'unprefixed_installed'  => class_exists( 'Composer\\InstalledVersions', false ),
	'unprefixed_composer'   => array_values(
		array_filter(
			get_declared_classes(),
			static fn ( string $class ): bool => str_starts_with( $class, 'Composer\\' )
		)
	),
	'unique_composer_init'  => class_exists(
		'ComposerAutoloaderInitPressWOWSecurityScoped',
		false
	),
	'scoper_bootstrap_file' => is_file( $plugin_dir . '/vendor-prefixed/scoper-autoload.php' ),
);

echo json_encode( $result, JSON_THROW_ON_ERROR );
