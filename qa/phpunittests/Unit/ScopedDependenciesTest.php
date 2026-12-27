<?php
/**
 * Scoped production dependency tests.
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;

final class ComposerAutoloaderInitPwsecCollisionProbe {
}

final class ScopedDependenciesTest extends TestCase {

	private static ?object $scoped_loader = null;

	public function test_scoped_composer_bootstrap_has_plugin_unique_identity(): void {
		self::assertTrue( class_exists( 'ComposerAutoloaderInitPwsecCollisionProbe', false ) );
		$loader = self::load_scoped_dependencies();

		self::assertTrue( class_exists( 'ComposerAutoloaderInitPwsecCollisionProbe', false ) );
		self::assertTrue( class_exists( 'ComposerAutoloaderInitPressWOWSecurityScoped', false ) );
		self::assertTrue(
			class_exists(
				'PressWOW\\Security\\Vendor\\Composer\\Autoload\\ComposerStaticInitPressWOWSecurityScoped',
				false
			)
		);
		self::assertTrue( class_exists( 'Composer\\Autoload\\ClassLoader', false ) );
		self::assertNotInstanceOf( 'Composer\\Autoload\\ClassLoader', $loader );

		$composer_bootstraps = array_filter(
			get_declared_classes(),
			static fn ( string $class ): bool => str_starts_with( $class, 'ComposerAutoloaderInit' )
		);
		self::assertGreaterThanOrEqual( 3, count( $composer_bootstraps ) );
		self::assertFileDoesNotExist( PWSEC_PATH . 'vendor-prefixed/scoper-autoload.php' );
	}

	public function test_scoped_webauthn_dependency_is_isolated(): void {
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );
		self::assertFileExists( PWSEC_PATH . 'vendor-prefixed/autoload.php' );

		$loader = self::load_scoped_dependencies();

		self::assertInstanceOf(
			'PressWOW\\Security\\Vendor\\Composer\\Autoload\\ClassLoader',
			$loader
		);
		self::assertTrue( $loader->isClassMapAuthoritative() );
		self::assertTrue( class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ) );
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );
	}

	public function test_scoped_composer_runtime_claims_no_unprefixed_classes(): void {
		self::load_scoped_dependencies();

		self::assertTrue(
			class_exists( 'PressWOW\\Security\\Vendor\\Composer\\InstalledVersions' )
		);
		self::assertSame(
			'5.3.18',
			\PressWOW\Security\Vendor\Composer\InstalledVersions::getPrettyVersion(
				'web-auth/webauthn-lib'
			)
		);

		$classmap = require PWSEC_PATH . 'vendor-prefixed/composer/autoload_classmap.php';
		self::assertArrayHasKey(
			'PressWOW\\Security\\Vendor\\Composer\\InstalledVersions',
			$classmap
		);
		self::assertArrayNotHasKey( 'Composer\\InstalledVersions', $classmap );
		foreach ( array_keys( $classmap ) as $class ) {
			self::assertFalse( str_starts_with( $class, 'Composer\\' ), $class );
		}
	}

	public function test_release_autoloader_maps_first_party_classes_deterministically(): void {
		self::load_scoped_dependencies();

		$classmap = require PWSEC_PATH . 'vendor-prefixed/composer/autoload_classmap.php';
		self::assertArrayHasKey( 'PressWOW\\Security\\Plugin', $classmap );
		self::assertArrayHasKey( 'PressWOW\\Security\\Features\\Passkeys\\Feature', $classmap );
		self::assertSame( PWSEC_PATH . 'src/Plugin.php', $classmap['PressWOW\\Security\\Plugin'] );
		self::assertSame(
			PWSEC_PATH . 'features/passkeys/src/Feature.php',
			$classmap['PressWOW\\Security\\Features\\Passkeys\\Feature']
		);
	}

	public function test_scoped_webauthn_entity_imports_scoped_deprecation_function(): void {
		$entity = PWSEC_PATH
			. 'vendor-prefixed/web-auth/webauthn-lib/src/PublicKeyCredentialEntity.php';
		self::assertFileExists( $entity );

		$contents = (string) file_get_contents( $entity );
		self::assertStringContainsString(
			'use function PressWOW\\Security\\Vendor\\trigger_deprecation;',
			$contents
		);
	}

	public function test_scoped_tree_contains_no_plugin_update_checker(): void {
		self::load_scoped_dependencies();

		self::assertDirectoryDoesNotExist( PWSEC_PATH . 'vendor-prefixed/yahnis-elsts/plugin-update-checker' );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\YahnisElsts\\PluginUpdateChecker\\v5\\PucFactory' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\Parsedown' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\PucReadmeParser' ) );
		self::assertFalse(
			\PressWOW\Security\Vendor\Composer\InstalledVersions::isInstalled(
				'yahnis-elsts/plugin-update-checker'
			)
		);
	}

	public function test_scoped_manifest_matches_committed_files(): void {
		$root          = PWSEC_PATH . 'vendor-prefixed/';
		$manifest_file = $root . 'scoped-manifest.sha256';

		self::assertFileExists( $manifest_file );

		$expected = array();
		foreach ( file( $manifest_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) ?: array() as $line ) {
			$parts = explode( '  ', $line, 2 );
			self::assertCount( 2, $parts, 'Invalid scoped manifest line: ' . $line );
			$expected[ $parts[1] ] = $parts[0];
		}

		$files = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS )
		);
		$actual = array();
		foreach ( $files as $file ) {
			if ( ! $file->isFile() || $file->getPathname() === $manifest_file ) {
				continue;
			}

			$relative            = substr( $file->getPathname(), strlen( $root ) );
			$actual[ $relative ] = hash_file( 'sha256', $file->getPathname() );
		}
		ksort( $actual, SORT_STRING );

		self::assertSame( $expected, $actual );
	}

	private static function load_scoped_dependencies(): object {
		if ( null === self::$scoped_loader ) {
			$loader = require PWSEC_PATH . 'vendor-prefixed/autoload.php';
			self::assertIsObject( $loader );
			self::$scoped_loader = $loader;
		}

		return self::$scoped_loader;
	}
}
