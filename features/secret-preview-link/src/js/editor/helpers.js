export async function resolvePreviewUrl( postId, config, request ) {
	try {
		const response = await request( {
			path: `${ config.restPath.replace( /\/$/, '' ) }/${ postId }`,
			headers: { 'X-WP-Nonce': config.restNonce },
		} );
		if ( response?.url ) {
			return response.url;
		}
		throw Object.assign(
			new Error( 'The preview-link response did not contain a URL.' ),
			{ code: 'pwsec_preview_link_invalid_response' }
		);
	} catch ( error ) {
		if (
			( typeof error?.code === 'string' && error.code ) ||
			! config.fallbackUrl ||
			Number( config.postId ) !== Number( postId )
		) {
			throw error;
		}
		return config.fallbackUrl;
	}
}

export async function copyToClipboard( text, runtime ) {
	if ( runtime.clipboard?.writeText ) {
		try {
			await runtime.clipboard.writeText( text );
			return true;
		} catch {
			// Fall back to execCommand on non-HTTPS origins.
		}
	}

	const textarea = runtime.document.createElement( 'textarea' );
	try {
		textarea.value = text;
		Object.assign( textarea.style, {
			position: 'fixed',
			left: '-9999px',
			top: '-9999px',
		} );
		runtime.document.body.appendChild( textarea );
		textarea.select();
		return runtime.document.execCommand( 'copy' );
	} catch {
		return false;
	} finally {
		textarea.remove();
	}
}
