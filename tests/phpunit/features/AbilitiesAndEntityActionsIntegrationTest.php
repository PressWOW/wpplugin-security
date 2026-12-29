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

	public function test_abilities_and_entity_actions_enforce_capabilities_and_per_post_idor(): void {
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

		self::assertInstanceOf( \WP_Ability_Category::class, wp_get_ability_category( Plugin::ABILITY_CATEGORY ) );

		$maintenance  = wp_get_ability( Maintenance_Feature::ABILITY );
		$preview_link = wp_get_ability( Preview_Link_Endpoints::ABILITY );
		self::assertInstanceOf( \WP_Ability::class, $maintenance );
		self::assertInstanceOf( \WP_Ability::class, $preview_link );

		$maintenance_result = $maintenance->execute( array() );
		self::assertSame(
			array(
				'enabled'          => true,
				'message'          => 'Scheduled maintenance window.',
				'retry_after'      => 1800,
				'bypass_parameter' => 'vip_access',
			),
			$maintenance_result
		);

		$author_a = self::factory()->user->create( array( 'role' => 'author' ) );
		$author_b = self::factory()->user->create( array( 'role' => 'author' ) );
		$post_id  = self::factory()->post->create( array( 'post_status' => 'draft', 'post_author' => $author_b ) );

		$preview_data = $preview_link->execute( array( 'post_id' => $post_id ) );
		self::assertIsArray( $preview_data );
		self::assertSame( ( new Preview_Link() )->for_post( get_post( $post_id ) ), $preview_data['url'] );
		self::assertSame( 'vip_access', ( new Maintenance_Settings() )->get_bypass_parameter() );

		$missing = $preview_link->execute( array( 'post_id' => 99999999 ) );
		self::assertInstanceOf( \WP_Error::class, $missing );
		self::assertSame( 'pwsec_preview_link_not_found', $missing->get_error_code() );

		// Entity actions registered for admin on editable post types.
		do_action( 'init' );
		self::assertContains( Preview_Link_Feature::ENTITY_ACTION_ID, array_column( wp_get_registered_entity_actions( 'postType', 'post' ), 'id' ) );
		self::assertContains( Preview_Link_Feature::ENTITY_ACTION_SCRIPT_MODULE, array_column( wp_get_registered_entity_action_modules( 'postType', 'post' ), 'id' ) );

		// Per-post IDOR: Author A cannot generate preview link for Author B's draft.
		wp_set_current_user( $author_a );
		self::assertInstanceOf( \WP_Error::class, $preview_link->execute( array( 'post_id' => $post_id ) ) );

		// Subscriber is denied both abilities (including missing post_id, preventing existence oracle) and entity actions.
		wp_set_current_user( $this->subscriber_id );
		self::assertInstanceOf( \WP_Error::class, $maintenance->execute( array() ) );
		$sub_existing = $preview_link->execute( array( 'post_id' => $post_id ) );
		$sub_missing  = $preview_link->execute( array( 'post_id' => 99999999 ) );
		self::assertInstanceOf( \WP_Error::class, $sub_existing );
		self::assertInstanceOf( \WP_Error::class, $sub_missing );
		self::assertSame( $sub_existing->get_error_code(), $sub_missing->get_error_code() );

		$this->reset_wp_registries();
		self::assertNotContains( Preview_Link_Feature::ENTITY_ACTION_ID, array_column( wp_get_registered_entity_actions( 'postType', 'post' ), 'id' ) );
	}
}
