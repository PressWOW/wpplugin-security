<?php
/**
 * Provider-neutral Maintenance Mode multilingual behavior.
 *
 * This exact test file runs once with real Polylang and once with real
 * PressWOW Multi-Language. Provider-specific storage mechanics stay behind
 * the small test harness methods below.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\MaintenanceMode\Maintenance_Controller;
use PressWOW\Security\Features\MaintenanceMode\Settings;

final class MaintenanceModeProviderBehaviorTest extends WP_UnitTestCase {

	private const OPTION_NAME = 'pwsec_feature_maintenance_mode_settings';

	private string $polylang_context = 'en';

	/** @var array<string, array<string, string>> */
	private array $polylang_translations = array();

	public function set_up(): void {
		parent::set_up();
		delete_option( self::OPTION_NAME );
		delete_option( 'pwmlang_option_values' );
		update_option(
			self::OPTION_NAME,
			array(
				'pwsec_maintenance_mode_enabled'          => true,
				'pwsec_maintenance_mode_message'          => 'Default message.',
				'pwsec_maintenance_mode_retry_after'      => 1800,
				'pwsec_maintenance_mode_bypass_parameter' => 'bypass',
			),
			false
		);

		$this->polylang_context      = 'en';
		$this->polylang_translations = array();
		if ( 'polylang' === PWSEC_TEST_MULTILINGUAL_PROVIDER ) {
			add_filter( 'gettext', array( $this, 'filter_polylang_translation' ), 10, 3 );
		}
		wp_set_current_user( 0 );
	}

	public function tear_down(): void {
		remove_filter( 'gettext', array( $this, 'filter_polylang_translation' ), 10 );
		delete_option( self::OPTION_NAME );
		delete_option( 'pwmlang_option_values' );
		wp_set_current_user( 0 );
		parent::tear_down();
	}

	public function test_only_the_selected_real_provider_is_loaded(): void {
		$settings = new Settings();

		if ( 'polylang' === PWSEC_TEST_MULTILINGUAL_PROVIDER ) {
			self::assertTrue( function_exists( 'pll__' ) );
			self::assertTrue( function_exists( 'pll_register_string' ) );
			self::assertFalse( function_exists( 'pwmlang_with_language' ) );
			self::assertSame( 'polylang', $settings->get_multilingual_provider() );
			return;
		}

		self::assertTrue( function_exists( 'pwmlang_with_language' ) );
		self::assertTrue( function_exists( 'pwmlang_get_current_language' ) );
		self::assertFalse( function_exists( 'pll__' ) );
		self::assertSame( 'presswow-multilanguage', $settings->get_multilingual_provider() );
	}

	public function test_language_specific_message_fallback_writes_context_switching_and_response(): void {
		$repository = new Feature_Settings();
		$settings   = new Settings( $repository );

		$this->assert_site_wide_settings( $settings, 'Default message.' );

		$this->with_language(
			'de',
			function () use ( $repository, $settings ): void {
				$this->assert_site_wide_settings( $settings, 'Default message.' );
				$this->write_translation( $repository, 'Deutsche Wartungsmeldung.' );
				$this->assert_site_wide_settings( $settings, 'Deutsche Wartungsmeldung.' );

				$blocked = ( new Maintenance_Controller( $settings ) )->filter_rest_authentication( null );
				self::assertWPError( $blocked );
				self::assertSame( 'Deutsche Wartungsmeldung.', $blocked->get_error_message() );

				$this->with_language(
					'en',
					function () use ( $settings ): void {
						$this->assert_site_wide_settings( $settings, 'Default message.' );
					}
				);

				$this->assert_site_wide_settings( $settings, 'Deutsche Wartungsmeldung.' );
			}
		);

		$this->assert_site_wide_settings( $settings, 'Default message.' );
		$raw = get_option( self::OPTION_NAME );
		self::assertIsArray( $raw );
		self::assertSame( 'Default message.', $raw['pwsec_maintenance_mode_message'] );
		self::assertTrue( $raw['pwsec_maintenance_mode_enabled'] );
		self::assertSame( 1800, $raw['pwsec_maintenance_mode_retry_after'] );
		self::assertSame( 'bypass', $raw['pwsec_maintenance_mode_bypass_parameter'] );
	}

	public function filter_polylang_translation( string $translation, string $source, string $domain ): string {
		if ( 'pll_string' !== $domain || 'en' === $this->polylang_context ) {
			return $translation;
		}

		return $this->polylang_translations[ $this->polylang_context ][ $source ] ?? $translation;
	}

	private function with_language( string $language, callable $callback ): mixed {
		if ( 'multilanguage' === PWSEC_TEST_MULTILINGUAL_PROVIDER ) {
			return pwmlang_with_language( $language, $callback );
		}

		$previous                = $this->polylang_context;
		$this->polylang_context = $language;
		try {
			return $callback();
		} finally {
			$this->polylang_context = $previous;
		}
	}

	private function write_translation( Feature_Settings $repository, string $message ): void {
		if ( 'multilanguage' === PWSEC_TEST_MULTILINGUAL_PROVIDER ) {
			$repository->save(
				'maintenance-mode',
				array( 'path' => dirname( __DIR__, 3 ) . '/features/maintenance-mode/' ),
				array(
					'pwsec_maintenance_mode_enabled'          => false,
					'pwsec_maintenance_mode_message'          => $message,
					'pwsec_maintenance_mode_retry_after'      => 60,
					'pwsec_maintenance_mode_bypass_parameter' => 'andere-tuer',
				)
			);
			return;
		}

		$this->polylang_translations[ $this->polylang_context ]['Default message.'] = $message;
	}

	private function assert_site_wide_settings( Settings $settings, string $message ): void {
		self::assertSame( $message, $settings->get_message() );
		self::assertTrue( $settings->is_enabled() );
		self::assertSame( 1800, $settings->get_retry_after() );
		self::assertSame( 'bypass', $settings->get_bypass_parameter() );
	}
}
