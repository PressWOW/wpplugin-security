<?php
/**
 * WordPress 7.2 Abilities API and Entity Actions integration tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types = 1 );

use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Features\Feature_Loader;
use PressWOW\Security\Features\MaintenanceMode\Feature as Maintenance_Feature;
use PressWOW\Security\Features\MaintenanceMode\Settings as Maintenance_Settings;
use PressWOW\Security\Features\SecretPreviewLink\Endpoints as Preview_Link_Endpoints;
use PressWOW\Security\Features\SecretPreviewLink\Feature as Preview_Link_Feature;
use PressWOW\Security\Features\SecretPreviewLink\Preview_Link;
use PressWOW\Security\Plugin;

final class AbilitiesAndEntityActionsIntegrationTest extends WP_UnitTestCase {

	private int $admin_id = 0;

	private int $subscriber_id = 0;

	public function set_up(): void {
		parent::set_up();
		$this->admin_id      = self::factory()->user->create( array( 'role' => 'administrator' ) );
		$this->subscriber_id = self::factory()->user->create( array( 'role' => 'subscriber' ) );
		wp_set_current_user( $this->admin_id );
		delete_option( 'pwsec_active_features' );
		delete_option( 'pwsec_feature_maintenance_mode_settings' );
		$this->reset_wp_registries();
	}

	public function tear_down(): void {
		delete_option( 'pwsec_active_features' );
		delete_option( 'pwsec_feature_maintenance_mode_settings' );
		$this->reset_wp_registries();
		parent::tear_down();
	}

	private function reset_wp_registries(): void {
		foreach (
			array(
				\WP_Ability_Categories_Registry::class,
				\WP_Abilities_Registry::class,
				\WP_Entity_Actions_Registry::class,
			) as $registry_class
		) {
			if ( class_exists( $registry_class ) ) {
				$instance = new ReflectionProperty( $registry_class, 'instance' );
				$instance->setValue( null, null );
			}
		}
	}

	public function test_feature_loader_wires_maintenance_and_preview_link_abilities_and_entity_actions(): void {
		update_option( 'pwsec_active_features', array( 'maintenance-mode', 'secret-preview-link' ) );
		update_option(
			'pwsec_feature_maintenance_mode_settings',
			array(
				'pwsec_maintenance_mode_enabled'          => true,
				'pwsec_maintenance_mode_message'          => 'Scheduled maintenance window.',
				'pwsec_maintenance_mode_retry_after'      => 1800,
				'pwsec_maintenance_mode_bypass_parameter' => 'vip_access',
			)
		);

		$loader = new Feature_Loader( new Feature_Manager() );
		$loader->register_hooks();
		self::assertNotNull( $loader->get_loaded_feature( 'maintenance-mode' ) );
		self::assertNotNull( $loader->get_loaded_feature( 'secret-preview-link' ) );

		$category = wp_get_ability_category( Plugin::ABILITY_CATEGORY );
		self::assertInstanceOf( \WP_Ability_Category::class, $category );

		$maintenance  = wp_get_ability( Maintenance_Feature::ABILITY );
		$preview_link = wp_get_ability( Preview_Link_Endpoints::ABILITY );
		self::assertInstanceOf( \WP_Ability::class, $maintenance );
		self::assertInstanceOf( \WP_Ability::class, $preview_link );

		$maintenance_result = $maintenance->execute( array() );
		self::assertIsArray( $maintenance_result );
		self::assertTrue( $maintenance_result['enabled'] );
		self::assertSame( 'Scheduled maintenance window.', $maintenance_result['message'] );
		self::assertSame( 1800, $maintenance_result['retry_after'] );
		self::assertSame( 'vip_access', $maintenance_result['bypass_parameter'] );

		$post_id      = self::factory()->post->create( array( 'post_status' => 'draft' ) );
		$preview_data = $preview_link->execute( array( 'post_id' => $post_id ) );
		self::assertIsArray( $preview_data );
		self::assertSame( $post_id, $preview_data['post_id'] );
		self::assertStringContainsString( 'access=', $preview_data['url'] );

		$missing = $preview_link->execute( array( 'post_id' => 99999999 ) );
		self::assertInstanceOf( \WP_Error::class, $missing );
		self::assertSame( 'pwsec_preview_link_not_found', $missing->get_error_code() );

		$preview_feature = new Preview_Link_Feature();
		$preview_feature->register_script_modules();
		$actions = wp_get_registered_entity_actions( 'postType', 'post' );
		$modules = wp_get_registered_entity_action_modules( 'postType', 'post' );
		self::assertContains( Preview_Link_Feature::ENTITY_ACTION_ID, array_column( $actions, 'id' ) );
		self::assertContains( Preview_Link_Feature::ENTITY_ACTION_SCRIPT_MODULE, array_column( $modules, 'id' ) );

		wp_set_current_user( $this->subscriber_id );
		self::assertInstanceOf( \WP_Error::class, $maintenance->execute( array() ) );
		self::assertInstanceOf( \WP_Error::class, $preview_link->execute( array( 'post_id' => $post_id ) ) );

		$preview_service = new Preview_Link();
		$maintenance_cfg = new Maintenance_Settings();
		self::assertSame( $preview_service->for_post( get_post( $post_id ) ), $preview_data['url'] );
		self::assertSame( 'vip_access', $maintenance_cfg->get_bypass_parameter() );
	}
}
