import {
	copyToClipboard,
	resolvePreviewUrl,
} from '../../features/secret-preview-link/src/js/editor/helpers';

const config = {
	fallbackUrl: 'https://example.test/?p=123&access=abc123',
	postId: 123,
	restPath: '/pwsec/v1/preview-link',
	restNonce: 'nonce',
};

describe( 'secret preview links', () => {
	test( 'uses the REST URL before the localized fallback', async () => {
		const request = jest.fn().mockResolvedValue( {
			url: 'https://example.test/?p=123&fresh',
		} );

		await expect( resolvePreviewUrl( 123, config, request ) ).resolves.toBe(
			'https://example.test/?p=123&fresh'
		);
		expect( request ).toHaveBeenCalledWith( {
			path: '/pwsec/v1/preview-link/123',
			headers: { 'X-WP-Nonce': 'nonce' },
		} );
	} );

	test( 'falls back to the localized token URL for the same post', async () => {
		const request = jest.fn().mockRejectedValue( new Error( 'offline' ) );

		await expect( resolvePreviewUrl( 123, config, request ) ).resolves.toBe(
			'https://example.test/?p=123&access=abc123'
		);
	} );

	test( 'does not reuse a localized token URL for another post', async () => {
		const request = jest.fn().mockRejectedValue( new Error( 'offline' ) );

		await expect(
			resolvePreviewUrl( 456, config, request )
		).rejects.toThrow( 'offline' );
	} );

	test.each( [
		[ 403, 'pwsec_preview_link_forbidden' ],
		[ 404, 'pwsec_preview_link_not_found' ],
	] )(
		'propagates a structured WordPress %i error',
		async ( status, code ) => {
			const error = {
				code,
				message: 'REST request failed',
				data: { status },
			};
			const request = jest.fn().mockRejectedValue( error );

			await expect(
				resolvePreviewUrl( 123, config, request )
			).rejects.toBe( error );
		}
	);

	test( 'reports modern clipboard success', async () => {
		const writeText = jest.fn().mockResolvedValue();

		await expect(
			copyToClipboard( 'preview', {
				clipboard: { writeText },
				document,
			} )
		).resolves.toBe( true );
		expect( writeText ).toHaveBeenCalledWith( 'preview' );
	} );

	test( 'falls back after clipboard failure and reports copy failure', async () => {
		const execCommand = jest.fn().mockReturnValue( false );
		const runtimeDocument = document.implementation.createHTMLDocument();
		runtimeDocument.execCommand = execCommand;

		await expect(
			copyToClipboard( 'preview', {
				clipboard: {
					writeText: jest
						.fn()
						.mockRejectedValue( new Error( 'denied' ) ),
				},
				document: runtimeDocument,
			} )
		).resolves.toBe( false );
		expect( execCommand ).toHaveBeenCalledWith( 'copy' );
		expect( runtimeDocument.querySelector( 'textarea' ) ).toBeNull();
	} );
} );
