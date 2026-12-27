<?php
/**
 * PressWOW Multi-Language-only Maintenance Mode behavior.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PressWOW\Security\Admin\Feature_Settings;
use PressWOW\Security\Features\MaintenanceMode\Settings;

final class MaintenanceModeMultilanguageBehaviorTest extends WP_UnitTestCase {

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
	}

	public function tear_down(): void {
		delete_option( self::OPTION_NAME );
		delete_option( 'pwmlang_option_values' );
		parent::tear_down();
	}

	public function test_language_aware_option_is_independent_of_integrated_content_mode(): void {
		$provider_settings                     = get_option( 'pwmlang_settings', array() );
		$provider_settings['post_type_modes']   = array( 'post' => 'integrated' );
		$provider_settings['taxonomy_modes']    = array( 'category' => 'integrated' );
		update_option( 'pwmlang_settings', $provider_settings, false );

		$repository = new Feature_Settings();
		$settings   = new Settings( $repository );
		pwmlang_with_language(
			'de',
			static function () use ( $repository, $settings ): void {
				$repository->save(
					'maintenance-mode',
					array( 'path' => dirname( __DIR__, 3 ) . '/features/maintenance-mode/' ),
					array(
						'pwsec_maintenance_mode_enabled'          => false,
						'pwsec_maintenance_mode_message'          => 'Integrierte Wartungsmeldung.',
						'pwsec_maintenance_mode_retry_after'      => 60,
						'pwsec_maintenance_mode_bypass_parameter' => 'andere-tuer',
					)
				);

				self::assertSame( 'Integrierte Wartungsmeldung.', $settings->get_message() );
				self::assertTrue( $settings->is_enabled() );
				self::assertSame( 1800, $settings->get_retry_after() );
				self::assertSame( 'bypass', $settings->get_bypass_parameter() );
			}
		);

		self::assertSame( 'Default message.', $settings->get_message() );
	}
}
