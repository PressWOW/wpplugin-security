/* eslint-disable import/no-unresolved, import/no-extraneous-dependencies -- WordPress provides these dependency-extracted packages in the editor runtime. */

import apiFetch from '@wordpress/api-fetch';
import { Button } from '@wordpress/components';
import { dispatch, select } from '@wordpress/data';
import { createRoot } from '@wordpress/element';
import { store as editorStore } from '@wordpress/editor';
import { __ } from '@wordpress/i18n';
import { link as linkIcon } from '@wordpress/icons';
import { store as noticesStore } from '@wordpress/notices';
import { copyToClipboard, resolvePreviewUrl } from './helpers';
import { createToolbarLifecycle } from './toolbar-lifecycle';

let activeCleanup = null;

export function initializeEditor( config ) {
	const showError = ( message ) =>
		dispatch( noticesStore ).createErrorNotice( message, {
			type: 'snackbar',
			id: 'pwsec-secret-preview-error',
		} );

	async function handleCopyClick() {
		const postId =
			select( editorStore ).getCurrentPostId() || config.postId;
		if ( ! postId ) {
			showError(
				__(
					'Save the post first to generate a preview link.',
					'presswow-security'
				)
			);
			return;
		}

		let url;
		try {
			url = await resolvePreviewUrl( postId, config, apiFetch );
		} catch ( error ) {
			showError(
				error?.data?.status === 404
					? __(
							'Save the post first to generate a preview link.',
							'presswow-security'
						)
					: __(
							'Could not generate preview link.',
							'presswow-security'
						)
			);
			return;
		}

		if (
			await copyToClipboard( url, {
				clipboard: navigator.clipboard,
				document,
			} )
		) {
			dispatch( noticesStore ).createSuccessNotice(
				__( 'Preview link copied to clipboard.', 'presswow-security' ),
				{
					type: 'snackbar',
					id: 'pwsec-secret-preview-copied',
					actions: [
						{ url, label: __( 'Open link', 'presswow-security' ) },
					],
				}
			);
			return;
		}
		showError(
			__( 'Could not copy link to clipboard.', 'presswow-security' )
		);
	}

	activeCleanup?.();
	const cleanup = createToolbarLifecycle( {
		document,
		window,
		mount: ( container ) => {
			const root = createRoot( container );
			root.render(
				<Button
					icon={ linkIcon }
					label={ __(
						'Copy secret preview link',
						'presswow-security'
					) }
					showTooltip
					size="compact"
					onClick={ handleCopyClick }
				/>
			);
			return root;
		},
	} );
	activeCleanup = () => {
		cleanup();
		activeCleanup = null;
	};
	return activeCleanup;
}

if ( typeof window !== 'undefined' && window.pwsecSecretPreview ) {
	initializeEditor( window.pwsecSecretPreview );
}
