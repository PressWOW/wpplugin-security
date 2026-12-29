<?php
/**
 * PressWOW Multi-Language integration tests for Maintenance Mode.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\MaintenanceMode\Maintenance_Controller;
use PressWOW\Security\Features\MaintenanceMode\Settings;

final class MaintenanceModeMultilingualTest extends WP_UnitTestCase {

	private const OPTION_NAME = 'pwsec_feature_maintenance_mode_settings';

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
		wp_set_current_user( 0 );
	}

	public function tear_down(): void {
		delete_option( self::OPTION_NAME );
		delete_option( 'pwmlang_option_values' );
		wp_set_current_user( 0 );
		parent::tear_down();
	}

	public function test_presswow_multilanguage_is_loaded_exclusively(): void {
		self::assertTrue( function_exists( 'pwmlang_with_language' ) );
		self::assertTrue( function_exists( 'pwmlang_get_current_language' ) );
	}

	/**
	 * @dataProvider content_modes
	 *
	 * @param array<string, string> $post_type_modes Post type mode overrides.
	 * @param array<string, string> $taxonomy_modes  Taxonomy mode overrides.
	 */
	public function test_language_message_fallback_writes_context_switching_and_rest_response(
		array $post_type_modes,
		array $taxonomy_modes,
	): void {
		$provider_settings                    = get_option( 'pwmlang_settings', array() );
		$provider_settings['post_type_modes'] = $post_type_modes;
		$provider_settings['taxonomy_modes']  = $taxonomy_modes;
		update_option( 'pwmlang_settings', $provider_settings, false );

		$repository = new Feature_Settings();
		$settings   = new Settings( $repository );
		$this->assert_site_wide_settings( $settings, 'Default message.' );

		pwmlang_with_language(
			'de',
			function () use ( $repository, $settings ): void {
				$this->assert_site_wide_settings( $settings, 'Default message.' );

				$repository->save(
					'maintenance-mode',
					array( 'path' => dirname( __DIR__, 2 ) . '/features/maintenance-mode/' ),
					array(
						'pwsec_maintenance_mode_enabled'          => false,
						'pwsec_maintenance_mode_message'          => 'Deutsche Wartungsmeldung.',
						'pwsec_maintenance_mode_retry_after'      => 60,
						'pwsec_maintenance_mode_bypass_parameter' => 'andere-tuer',
					)
				);

				$this->assert_site_wide_settings( $settings, 'Deutsche Wartungsmeldung.' );

				$blocked = ( new Maintenance_Controller( $settings ) )->filter_rest_authentication( null );
				self::assertWPError( $blocked );
				self::assertSame( 'Deutsche Wartungsmeldung.', $blocked->get_error_message() );

				pwmlang_with_language(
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

		// Writing default-language settings invalidates memoized snapshots on the same repository instance.
		$repository->save(
			'maintenance-mode',
			array( 'path' => dirname( __DIR__, 2 ) . '/features/maintenance-mode/' ),
			array(
				'pwsec_maintenance_mode_enabled'          => true,
				'pwsec_maintenance_mode_message'          => 'Updated default message.',
				'pwsec_maintenance_mode_retry_after'      => 1800,
				'pwsec_maintenance_mode_bypass_parameter' => 'bypass',
			)
		);
		self::assertSame( 'Updated default message.', $settings->get_message() );
	}

	/**
	 * @return array<string, array{array<string, string>, array<string, string>}>
	 */
	public function content_modes(): array {
		return array(
			'linked'     => array( array(), array() ),
			'integrated' => array(
				array( 'post' => 'integrated' ),
				array( 'category' => 'integrated' ),
			),
		);
	}

	private function assert_site_wide_settings( Settings $settings, string $message ): void {
		self::assertSame( $message, $settings->get_message() );
		self::assertTrue( $settings->is_enabled() );
		self::assertSame( 1800, $settings->get_retry_after() );
		self::assertSame( 'bypass', $settings->get_bypass_parameter() );
	}
}
