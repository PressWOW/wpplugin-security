export default {
	'pwsec-secret-preview-link': {
		isEligible( post ) {
			return Boolean(
				post?.id &&
				post?.status &&
				post.status !== 'trash' &&
				post.status !== 'auto-draft'
			);
		},
		async callback( posts, { onActionPerformed } = {} ) {
			const post = posts?.[ 0 ];
			const wpGlobals = window.wp;
			if ( ! post?.id || ! wpGlobals?.apiFetch ) {
				return;
			}

			const response = await wpGlobals.apiFetch( {
				path: `/pwsec/v1/preview-link/${ encodeURIComponent(
					String( post.id )
				) }`,
			} );

			if ( ! response?.url ) {
				return;
			}

			if ( window.navigator?.clipboard?.writeText ) {
				await window.navigator.clipboard.writeText( response.url );
			} else {
				window.open( response.url, '_blank', 'noopener' );
			}

			const noticeStore = wpGlobals.data?.dispatch?.( 'core/notices' );
			if ( noticeStore?.createNotice ) {
				const message =
					wpGlobals.i18n?.__(
						'Secret preview link copied to clipboard.',
						'presswow-security'
					) ?? 'Secret preview link copied to clipboard.';
				noticeStore.createNotice( 'info', message, {
					type: 'snackbar',
				} );
			}

			if ( typeof onActionPerformed === 'function' ) {
				onActionPerformed( posts );
			}
		},
	},
};
