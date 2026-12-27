<?php
/**
 * Passkey profile credential row template.
 *
 * @var \PressWOW\Security\Features\Passkeys\Credential   $credential
 * @var string                                            $mode
 * @var \PressWOW\Security\Features\Passkeys\Profile_Page $profile_page
 *
 * @package PressWOW\Security\Features\Passkeys
 */

$record_id       = (int) $credential->id;
$input_id        = 'pwsec-passkey-label-' . $record_id;
$accessible_name = $profile_page->accessible_name( $credential );
?>
<tr data-pwsec-credential data-credential-id="<?php echo esc_attr( (string) $record_id ); ?>">
	<td>
	<?php if ( \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_OWNER_EDITABLE === $mode ) : ?>
		<label class="screen-reader-text" for="<?php echo esc_attr( $input_id ); ?>" data-pwsec-label-description>
		<?php
		echo esc_html(
			sprintf(
				/* translators: %s: passkey label. */
				__( 'Passkey label for %s', 'presswow-security' ),
				$accessible_name
			)
		);
		?>
		</label>
		<input
			type="text"
			id="<?php echo esc_attr( $input_id ); ?>"
			value="<?php echo esc_attr( $credential->label ); ?>"
			data-pwsec-label
			maxlength="100"
		/>
	<?php else : ?>
		<?php echo esc_html( $accessible_name ); ?>
	<?php endif; ?>
	</td>
	<td><?php echo esc_html( $profile_page->authenticator_description( $credential ) ); ?></td>
	<td><?php echo esc_html( $profile_page->format_date( $credential->created_at->getTimestamp() ) ); ?></td>
	<td>
	<?php
	echo esc_html(
		null === $credential->last_used_at
			? __( 'Never', 'presswow-security' )
			: $profile_page->format_date( $credential->last_used_at->getTimestamp() )
	);
	?>
	</td>
	<?php if ( \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_OWNER_READ_ONLY !== $mode ) : ?>
	<td>
		<?php if ( \PressWOW\Security\Features\Passkeys\Profile_Page::MODE_OWNER_EDITABLE === $mode ) : ?>
		<button
			type="button"
			class="button"
			data-pwsec-rename
			aria-label="<?php echo esc_attr( sprintf( /* translators: %s: passkey label. */ __( 'Rename %s', 'presswow-security' ), $accessible_name ) ); ?>"
		>
			<?php esc_html_e( 'Rename', 'presswow-security' ); ?>
		</button>
	<?php endif; ?>
		<button
			type="button"
			class="button button-link-delete"
			data-pwsec-delete
			aria-label="<?php echo esc_attr( sprintf( /* translators: %s: passkey label. */ __( 'Delete %s', 'presswow-security' ), $accessible_name ) ); ?>"
		>
		<?php esc_html_e( 'Delete', 'presswow-security' ); ?>
		</button>
	</td>
	<?php endif; ?>
</tr>
