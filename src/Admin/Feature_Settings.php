<?php
/**
 * GENERATED FILE - DO NOT EDIT.
 * Source: scripts/templates/plugin-kernel/Feature_Settings.validated.php.tpl
 * Regenerate with: scripts/sync-plugin-kernel
 */
/**
 * Native feature settings helper.
 *
 * @package PressWOW\Security\Admin
 */

declare( strict_types=1 );

namespace PressWOW\Security\Admin;

/**
 * Renders and stores feature-local settings from feature schema files.
 */
class Feature_Settings {

	/** @var array<string, array<string, mixed>> Request-level option snapshots by language context. */
	private array $memo = array();

	/** @var array<string, array<int, array<string, mixed>>> Request-level decoded settings schemas keyed by file path. */
	private array $schema_cache = array();

	private static ?self $shared = null;

	public function __construct() {
		$this->register_cache_hooks();
	}

	/**
	 * Supported schema row types.
	 *
	 * @var array<int, string>
	 */
	private const SUPPORTED_TYPES = array(
		'text',
		'textarea',
		'number',
		'email',
		'url',
		'time',
		'boolean',
		'checkbox',
		'select',
		'radio',
		'tab',
		'message',
	);

	/**
	 * Check whether a feature ships a settings schema.
	 *
	 * @param array<string, mixed> $feature Feature data.
	 * @return bool
	 */
	public function has_settings( array $feature ): bool {
		$file = $this->get_settings_file( $feature );

		return '' !== $file && is_file( $file );
	}

	/**
	 * Get the option name that stores a feature's settings.
	 *
	 * @param string $slug Feature slug.
	 * @return string
	 */
	public function get_option_name( string $slug ): string {
		return 'pwsec_feature_' . str_replace( '-', '_', sanitize_key( $slug ) ) . '_settings';
	}

	/**
	 * Get settings for a feature, falling back to schema defaults.
	 *
	 * @param string               $slug    Feature slug.
	 * @param array<string, mixed> $feature Feature data.
	 * @return array<string, mixed>
	 */
	public function get_settings( string $slug, array $feature ): array {
		$schema   = $this->get_schema( $feature );
		$stored   = $this->read_option( $this->get_option_name( $slug ), array() );
		$stored   = is_array( $stored ) ? $stored : array();
		$settings = array();

		foreach ( $schema as $field ) {
			$name = (string) ( $field['name'] ?? '' );
			$type = (string) ( $field['type'] ?? '' );
			if ( '' === $name || in_array( $type, array( 'tab', 'message' ), true ) ) {
				continue;
			}

			$value             = array_key_exists( $name, $stored ) ? $stored[ $name ] : $this->get_default( $field );
			$settings[ $name ] = $this->sanitize_value( $field, $value );
		}

		return $settings;
	}

	/**
	 * Save feature settings from submitted data.
	 *
	 * @param string               $slug    Feature slug.
	 * @param array<string, mixed> $feature Feature data.
	 * @param array<string, mixed> $raw     Raw submitted settings.
	 * @return void
	 */
	public function save( string $slug, array $feature, array $raw ): void {
		$option_name = $this->get_option_name( $slug );
		$existing    = $this->read_option( $option_name, array() );
		$settings    = $this->sanitize_settings( $this->get_schema( $feature ), $raw, is_array( $existing ) ? $existing : array() );

		$updated = update_option( $option_name, $settings, false );
		if ( ! $updated ) {
			wp_set_option_autoload( $option_name, false );
		}
		$this->handle_option_change( $option_name );
	}

	/**
	 * Render a native settings form.
	 *
	 * @param string               $slug     Feature slug.
	 * @param array<string, mixed> $feature  Feature data.
	 * @param string               $form_url Form action URL.
	 * @return void
	 */
	public function render_form( string $slug, array $feature, string $form_url ): void {
		$schema   = $this->get_schema( $feature );
		$settings = $this->get_settings( $slug, $feature );
		?>
		<form method="post" action="<?php echo esc_url( $form_url ); ?>" class="pwsec-feature-settings-form">
		<?php wp_nonce_field( 'pwsec_save_settings_' . $slug ); ?>
			<input type="hidden" name="pwsec_save_settings" value="1" />
			<input type="hidden" name="pwsec_feature" value="<?php echo esc_attr( $slug ); ?>" />
			<table class="form-table" role="presentation">
				<tbody>
		<?php foreach ( $schema as $field ) : ?>
			<?php $this->render_field( $field, $settings ); ?>
					<?php endforeach; ?>
				</tbody>
			</table>
		<?php submit_button( __( 'Save Settings', 'presswow-security' ), 'primary', 'submit', false ); ?>
		</form>
		<?php
	}

	/**
	 * Get a saved setting value from a feature option.
	 *
	 * @param string $option_name   Feature option name.
	 * @param string $key           Setting key.
	 * @param mixed  $default_value Default value.
	 * @return mixed
	 */
	public static function get_value( string $option_name, string $key, mixed $default_value = null ): mixed {
		$settings = self::shared()->read_option( $option_name, array() );

		return is_array( $settings ) && array_key_exists( $key, $settings )
		? $settings[ $key ]
		: $default_value;
	}

	public static function has_value( string $option_name, string $key ): bool {
		$settings = self::shared()->read_option( $option_name, array() );

		return is_array( $settings ) && array_key_exists( $key, $settings );
	}

	public static function set_value( string $option_name, string $key, mixed $value ): bool {
		$repository       = self::shared();
		$settings         = $repository->read_option( $option_name, array() );
		$settings         = is_array( $settings ) ? $settings : array();
		$settings[ $key ] = $value;
		$updated          = update_option( $option_name, $settings, false );
		if ( ! $updated ) {
			wp_set_option_autoload( $option_name, false );
		}
		$repository->handle_option_change( $option_name );

		return $updated;
	}

	public static function get_string( string $option_name, string $key, string $default_value = '' ): string {
		$value = self::get_value( $option_name, $key, $default_value );

		return is_scalar( $value ) ? (string) $value : $default_value;
	}

	public static function get_int( string $option_name, string $key, int $default_value = 0 ): int {
		$value = self::get_value( $option_name, $key, $default_value );

		return is_numeric( $value ) ? (int) $value : $default_value;
	}

	public static function get_bool( string $option_name, string $key, bool $default_value = false ): bool {
		$value = self::get_value( $option_name, $key, $default_value );

		return is_bool( $value ) ? $value : ( ( is_int( $value ) || is_string( $value ) ) ? rest_sanitize_boolean( $value ) : $default_value );
	}

	/**
	 * @param array<mixed> $default_value Default value.
	 * @return array<mixed>
	 */
	public static function get_array( string $option_name, string $key, array $default_value = array() ): array {
		$value = self::get_value( $option_name, $key, $default_value );

		return is_array( $value ) ? $value : $default_value;
	}

	public function handle_option_change( string $option ): void {
		unset( $this->memo[ $option ] );
	}

	/**
	 * Render a field row.
	 *
	 * @param array<string, mixed> $field    Field schema.
	 * @param array<string, mixed> $settings Saved settings.
	 * @return void
	 */
	private function render_field( array $field, array $settings ): void {
		$type  = (string) ( $field['type'] ?? '' );
		$name  = (string) ( $field['name'] ?? '' );
		$label = (string) ( $field['label'] ?? $name );

		if ( 'tab' === $type ) {
			echo '<tr><th colspan="2"><h3>' . esc_html( $label ) . '</h3></th></tr>';
			return;
		}

		if ( 'message' === $type ) {
			echo '<tr><th scope="row">' . esc_html( $label ) . '</th><td>';
			$message = (string) ( $field['message'] ?? '' );
			if ( '' !== $message ) {
				echo wp_kses_post( wpautop( $message ) );
			}
			$this->render_description( $field );
			echo '</td></tr>';
			return;
		}

		if ( '' === $name ) {
			return;
		}

		$value = $settings[ $name ] ?? $this->get_default( $field );
		echo '<tr><th scope="row"><label for="' . esc_attr( $name ) . '">' . esc_html( $label ) . '</label></th><td>';
		$this->render_input( $field, $value );
		$this->render_description( $field );
		echo '</td></tr>';
	}

	/**
	 * Render an input by field type.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param mixed                $value Saved value.
	 * @return void
	 */
	private function render_input( array $field, mixed $value ): void {
		$type = (string) ( $field['type'] ?? 'text' );
		$name = (string) ( $field['name'] ?? '' );

		match ( $type ) {
			'boolean'  => $this->render_boolean( $name, $value ),
			'textarea' => printf( '<textarea id="%1$s" name="settings[%1$s]" class="large-text" rows="4">%2$s</textarea>', esc_attr( $name ), esc_textarea( (string) $value ) ),
			'number'   => $this->render_number( $field, (string) $value ),
			'email'    => printf( '<input type="email" id="%1$s" name="settings[%1$s]" value="%2$s" class="regular-text" />', esc_attr( $name ), esc_attr( (string) $value ) ),
			'url'      => printf( '<input type="url" id="%1$s" name="settings[%1$s]" value="%2$s" class="regular-text" />', esc_attr( $name ), esc_attr( (string) $value ) ),
			'time'     => printf( '<input type="time" id="%1$s" name="settings[%1$s]" value="%2$s" class="regular-text" />', esc_attr( $name ), esc_attr( (string) $value ) ),
			'checkbox' => $this->render_checkbox_group( $field, is_array( $value ) ? $value : array() ),
			'select'   => $this->render_select( $field, (string) $value ),
			'radio'    => $this->render_radio( $field, (string) $value ),
			default    => printf( '<input type="text" id="%1$s" name="settings[%1$s]" value="%2$s" class="regular-text" />', esc_attr( $name ), esc_attr( (string) $value ) ),
		};
	}

	/**
	 * Render a number input with optional min/max bounds.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param string               $value Saved value.
	 * @return void
	 */
	private function render_number( array $field, string $value ): void {
		$name = (string) ( $field['name'] ?? '' );
		$min  = isset( $field['min'] ) ? ' min="' . esc_attr( (string) $field['min'] ) . '"' : '';
		$max  = isset( $field['max'] ) ? ' max="' . esc_attr( (string) $field['max'] ) . '"' : '';
		$step = isset( $field['step'] ) ? ' step="' . esc_attr( (string) $field['step'] ) . '"' : '';

		printf(
			'<input type="number" id="%1$s" name="settings[%1$s]" value="%2$s" class="small-text"%3$s%4$s%5$s />',
			esc_attr( $name ),
			esc_attr( $value ),
			$min, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Pre-escaped attribute fragment.
			$max, // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Pre-escaped attribute fragment.
			$step // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Pre-escaped attribute fragment.
		);
	}

	/**
	 * Render a true/false toggle.
	 *
	 * @param string $name  Field name.
	 * @param mixed  $value Saved value.
	 * @return void
	 */
	private function render_boolean( string $name, mixed $value ): void {
		printf(
			'<label><input type="checkbox" id="%1$s" name="settings[%1$s]" value="1" %2$s /> %3$s</label>',
			esc_attr( $name ),
			checked( true, (bool) $value, false ),
			esc_html__( 'Enabled', 'presswow-security' )
		);
	}

	/**
	 * Render checkbox choices.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param array<int, mixed>    $value Saved values.
	 * @return void
	 */
	private function render_checkbox_group( array $field, array $value ): void {
		$name = (string) ( $field['name'] ?? '' );

		foreach ( $this->get_choices( $field ) as $choice_value => $choice_label ) {
			printf(
				'<label style="display:block;margin-bottom:4px;"><input type="checkbox" name="settings[%1$s][]" value="%2$s" %3$s /> %4$s</label>',
				esc_attr( $name ),
				esc_attr( (string) $choice_value ),
				checked( in_array( (string) $choice_value, array_map( 'strval', $value ), true ), true, false ),
				esc_html( (string) $choice_label )
			);
		}
	}

	/**
	 * Render a select control.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param string               $value Saved value.
	 * @return void
	 */
	private function render_select( array $field, string $value ): void {
		$name = (string) ( $field['name'] ?? '' );
		echo '<select id="' . esc_attr( $name ) . '" name="settings[' . esc_attr( $name ) . ']">';
		foreach ( $this->get_choices( $field ) as $choice_value => $choice_label ) {
			printf( '<option value="%s" %s>%s</option>', esc_attr( (string) $choice_value ), selected( $value, (string) $choice_value, false ), esc_html( (string) $choice_label ) );
		}
		echo '</select>';
	}

	/**
	 * Render a radio group.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param string               $value Saved value.
	 * @return void
	 */
	private function render_radio( array $field, string $value ): void {
		$name = (string) ( $field['name'] ?? '' );

		foreach ( $this->get_choices( $field ) as $choice_value => $choice_label ) {
			printf(
				'<label style="display:block;margin-bottom:4px;"><input type="radio" name="settings[%1$s]" value="%2$s" %3$s /> %4$s</label>',
				esc_attr( $name ),
				esc_attr( (string) $choice_value ),
				checked( $value, (string) $choice_value, false ),
				esc_html( (string) $choice_label )
			);
		}
	}

	/**
	 * Render a field description.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @return void
	 */
	private function render_description( array $field ): void {
		$description = (string) ( $field['description'] ?? '' );
		if ( '' !== $description ) {
			echo '<p class="description">' . esc_html( $description ) . '</p>';
		}
	}

	/**
	 * Get a field's static choices.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @return array<string, string>
	 */
	private function get_choices( array $field ): array {
		$choices = $field['choices'] ?? null;

		return is_array( $choices ) ? $choices : array();
	}

	/**
	 * Read and validate a feature's settings schema.
	 *
	 * @param array<string, mixed> $feature Feature data.
	 * @return array<int, array<string, mixed>>
	 */
	private function get_schema( array $feature ): array {
		$file = $this->get_settings_file( $feature );
		if ( '' === $file ) {
			return array();
		}

		if ( array_key_exists( $file, $this->schema_cache ) ) {
			return $this->schema_cache[ $file ];
		}

		if ( ! is_file( $file ) ) {
			$this->schema_cache[ $file ] = array();
			return array();
		}

		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- Reads plugin-local feature settings schema.
		$json = file_get_contents( $file );
		$data = false !== $json ? json_decode( $json, true ) : null;
		if ( ! is_array( $data ) || ! is_array( $data['fields'] ?? null ) ) {
			$this->schema_cache[ $file ] = array();
			return array();
		}

		$schema = array();
		foreach ( $data['fields'] as $raw_field ) {
			$field = $this->normalize_schema_field( $raw_field );
			if ( null !== $field ) {
				$schema[] = $field;
			}
		}

		$this->schema_cache[ $file ] = $schema;
		return $schema;
	}

	/**
	 * Validate and normalize one schema row before it reaches rendering or persistence.
	 *
	 * @param mixed $raw_field Raw decoded schema row.
	 * @return array<string, mixed>|null
	 */
	private function normalize_schema_field( mixed $raw_field ): ?array {
		if ( ! is_array( $raw_field ) || ! is_string( $raw_field['type'] ?? null ) ) {
			return null;
		}

		$type = $raw_field['type'];
		if ( ! in_array( $type, self::SUPPORTED_TYPES, true ) ) {
			return null;
		}

		$is_layout = in_array( $type, array( 'tab', 'message' ), true );
		if ( ! $is_layout && ( ! is_string( $raw_field['name'] ?? null ) || '' === $raw_field['name'] ) ) {
			return null;
		}

		$field = array( 'type' => $type );
		if ( ! $is_layout ) {
			$field['name'] = $raw_field['name'];
		}

		foreach ( array( 'label', 'description', 'message' ) as $attribute ) {
			if ( isset( $raw_field[ $attribute ] ) && is_scalar( $raw_field[ $attribute ] ) ) {
				$field[ $attribute ] = (string) $raw_field[ $attribute ];
			}
		}

		if ( 'number' === $type ) {
			foreach ( array( 'min', 'max' ) as $bound ) {
				if ( isset( $raw_field[ $bound ] ) && is_scalar( $raw_field[ $bound ] ) && is_numeric( $raw_field[ $bound ] ) ) {
					$field[ $bound ] = (int) $raw_field[ $bound ];
				}
			}
			if ( isset( $raw_field['step'] ) && is_scalar( $raw_field['step'] ) ) {
				if ( 'any' === $raw_field['step'] ) {
					$field['step'] = 'any';
				} elseif ( is_numeric( $raw_field['step'] ) && (float) $raw_field['step'] > 0 ) {
					$field['step'] = (float) (int) $raw_field['step'] === (float) $raw_field['step']
					? (int) $raw_field['step']
					: (float) $raw_field['step'];
				}
			}
		}

		if ( in_array( $type, array( 'checkbox', 'select', 'radio' ), true ) ) {
			$field['choices'] = $this->normalize_choices( $raw_field['choices'] ?? null );
		}

		if ( array_key_exists( 'default', $raw_field ) ) {
			$default = $this->normalize_default( $field, $raw_field['default'] );
			if ( $default['valid'] ) {
				$field['default'] = $default['value'];
			}
		}

		return $field;
	}

	/**
	 * Normalize a static choices map, dropping non-scalar labels.
	 *
	 * @param mixed $raw_choices Raw choices value.
	 * @return array<string, string>
	 */
	private function normalize_choices( mixed $raw_choices ): array {
		if ( ! is_array( $raw_choices ) ) {
			return array();
		}

		$choices = array();
		foreach ( $raw_choices as $value => $label ) {
			if ( is_scalar( $label ) ) {
				$choices[ (string) $value ] = (string) $label;
			}
		}

		return $choices;
	}

	/**
	 * Normalize a schema default according to its field type.
	 *
	 * @param array<string, mixed> $field       Normalized field schema.
	 * @param mixed                $raw_default Raw default value.
	 * @return array{valid: bool, value: mixed}
	 */
	private function normalize_default( array $field, mixed $raw_default ): array {
		$type = (string) $field['type'];

		if ( 'checkbox' === $type ) {
			if ( ! is_array( $raw_default ) ) {
				return array(
					'valid' => false,
					'value' => null,
				);
			}

			return array(
				'valid' => true,
				'value' => $this->sanitize_checkbox_values( $field, $raw_default ),
			);
		}

		if ( 'boolean' === $type ) {
			if ( ! is_bool( $raw_default ) && ! is_int( $raw_default ) && ! is_string( $raw_default ) ) {
				return array(
					'valid' => false,
					'value' => null,
				);
			}

			return array(
				'valid' => true,
				'value' => rest_sanitize_boolean( $raw_default ),
			);
		}

		if ( 'number' === $type ) {
			if ( ! is_scalar( $raw_default ) || ! is_numeric( $raw_default ) ) {
				return array(
					'valid' => false,
					'value' => null,
				);
			}

			return array(
				'valid' => true,
				'value' => $this->sanitize_number( $field, $raw_default ),
			);
		}

		if ( ! is_scalar( $raw_default ) ) {
			return array(
				'valid' => false,
				'value' => null,
			);
		}

		$value = $this->sanitize_scalar_value( $type, (string) $raw_default );
		if ( in_array( $type, array( 'select', 'radio' ), true ) && ! array_key_exists( $value, $this->get_choices( $field ) ) ) {
			return array(
				'valid' => false,
				'value' => null,
			);
		}

		return array(
			'valid' => true,
			'value' => $value,
		);
	}

	/**
	 * Get the settings schema file path.
	 *
	 * @param array<string, mixed> $feature Feature data.
	 * @return string
	 */
	private function get_settings_file( array $feature ): string {
		$path = $feature['path'] ?? '';
		if ( ! is_string( $path ) ) {
			return '';
		}

		return '' === $path ? '' : trailingslashit( $path ) . 'settings.json';
	}

	/**
	 * Sanitize all settings against the schema.
	 *
	 * @param array<int, array<string, mixed>> $schema Schema fields.
	 * @param array<string, mixed>             $raw      Raw settings.
	 * @param array<string, mixed>             $existing Existing settings.
	 * @return array<string, mixed>
	 */
	private function sanitize_settings( array $schema, array $raw, array $existing = array() ): array {
		$settings = $existing;

		foreach ( $schema as $field ) {
			$name = (string) ( $field['name'] ?? '' );
			$type = (string) ( $field['type'] ?? '' );
			if ( '' === $name || in_array( $type, array( 'tab', 'message' ), true ) ) {
				continue;
			}

			$fallback = match ( $type ) {
				'boolean'  => false,
				'checkbox' => array(),
				default    => $this->get_default( $field ),
			};
			$settings[ $name ] = $this->sanitize_value( $field, $raw[ $name ] ?? $fallback );
		}

		return $settings;
	}

	private static function shared(): self {
		if ( null === self::$shared ) {
			self::$shared = new self();
		}
		self::$shared->register_cache_hooks();

		return self::$shared;
	}

	private function register_cache_hooks(): void {
		$callback = array( $this, 'handle_option_change' );
		if ( false !== has_action( 'updated_option', $callback ) ) {
			return;
		}
		$this->memo = array();
		add_action( 'added_option', $callback );
		add_action( 'updated_option', $callback );
		add_action( 'deleted_option', $callback );
	}

	private function read_option( string $option_name, mixed $default_value ): mixed {
		$context = $this->get_option_read_context();
		if ( ! array_key_exists( $context, $this->memo[ $option_name ] ?? array() ) ) {
			$this->memo[ $option_name ][ $context ] = get_option( $option_name, $default_value );
		}

		return $this->memo[ $option_name ][ $context ];
	}

	private function get_option_read_context(): string {
		return function_exists( 'pwmlang_get_current_language' )
		? 'presswow-multilanguage:' . pwmlang_get_current_language()
		: 'neutral';
	}

	/**
	 * Sanitize a single value by field type.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param mixed                $value Raw value.
	 * @return mixed
	 */
	private function sanitize_value( array $field, mixed $value ): mixed {
		$type = (string) ( $field['type'] ?? 'text' );

		if ( 'boolean' === $type ) {
			if ( is_bool( $value ) ) {
				return $value;
			}

			return ( is_int( $value ) || is_string( $value ) ) ? rest_sanitize_boolean( $value ) : false;
		}

		if ( 'number' === $type ) {
			$candidate = is_scalar( $value ) && is_numeric( $value ) ? $value : $this->get_default( $field );
			return $this->sanitize_number( $field, is_scalar( $candidate ) ? $candidate : 0 );
		}

		if ( 'checkbox' === $type ) {
			return is_array( $value ) ? $this->sanitize_checkbox_values( $field, $value ) : array();
		}

		if ( 'select' === $type || 'radio' === $type ) {
			$candidate = is_scalar( $value ) ? sanitize_text_field( (string) $value ) : '';
			$default   = $this->get_default( $field );
			return array_key_exists( $candidate, $this->get_choices( $field ) )
			? $candidate
			: ( is_string( $default ) ? $default : '' );
		}

		$candidate = is_scalar( $value ) ? (string) $value : $this->get_default( $field );
		return $this->sanitize_scalar_value( $type, is_scalar( $candidate ) ? (string) $candidate : '' );
	}

	/**
	 * Sanitize and clamp a numeric setting.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @param mixed                $value Scalar numeric value.
	 * @return int
	 */
	private function sanitize_number( array $field, mixed $value ): int {
		$raw    = is_scalar( $value ) && is_numeric( $value ) ? $value : $this->get_default( $field );
		$number = is_scalar( $raw ) && is_numeric( $raw ) ? (int) $raw : 0;

		if ( isset( $field['min'] ) && is_numeric( $field['min'] ) ) {
			$number = max( (int) $field['min'], $number );
		} elseif ( $number < 0 ) {
			$number = 0;
		}

		if ( isset( $field['max'] ) && is_numeric( $field['max'] ) ) {
			$number = min( (int) $field['max'], $number );
		}

		return $number;
	}

	/**
	 * Sanitize checkbox values against the normalized choices map.
	 *
	 * @param array<string, mixed> $field  Field schema.
	 * @param array<int, mixed>    $values Raw values.
	 * @return array<int, string>
	 */
	private function sanitize_checkbox_values( array $field, array $values ): array {
		$choices   = array_keys( $this->get_choices( $field ) );
		$sanitized = array();
		foreach ( $values as $value ) {
			if ( is_scalar( $value ) ) {
				$sanitized[] = sanitize_text_field( (string) $value );
			}
		}

		return array_values( array_unique( array_intersect( $sanitized, $choices ) ) );
	}

	/**
	 * Sanitize one scalar field value.
	 *
	 * @param string $type  Field type.
	 * @param string $value Raw scalar value.
	 * @return string
	 */
	private function sanitize_scalar_value( string $type, string $value ): string {
		return match ( $type ) {
			'textarea' => sanitize_textarea_field( $value ),
			'email'    => sanitize_email( $value ),
			'url'      => esc_url_raw( $value ),
			default    => sanitize_text_field( $value ),
		};
	}

	/**
	 * Get a schema field default.
	 *
	 * @param array<string, mixed> $field Field schema.
	 * @return mixed
	 */
	private function get_default( array $field ): mixed {
		return $field['default'] ?? null;
	}
}
