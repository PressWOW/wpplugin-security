import {
	copyToClipboard,
	resolvePreviewUrl,
} from '../../features/secret-preview-link/src/js/editor/helpers';
import { createToolbarLifecycle } from '../../features/secret-preview-link/src/js/editor/toolbar-lifecycle';

const flushMutations = () =>
	new Promise( ( resolve ) => setTimeout( resolve, 40 ) );

const config = {
	fallbackUrl: 'https://example.test/?p=123&access=abc123',
	postId: 123,
	restPath: '/pwsec/v1/preview-link',
	restNonce: 'nonce',
};

function createHeader() {
	const element = document.createElement( 'div' );
	element.className = 'editor-header__settings';
	return element;
}

describe( 'secret preview links', () => {
	test( 'prefers REST URL and falls back to localized URL only for the same post', async () => {
		const fresh = jest.fn().mockResolvedValue( {
			url: 'https://example.test/?p=123&fresh',
		} );
		await expect( resolvePreviewUrl( 123, config, fresh ) ).resolves.toBe(
			'https://example.test/?p=123&fresh'
		);
		expect( fresh ).toHaveBeenCalledWith( {
			path: '/pwsec/v1/preview-link/123',
			headers: { 'X-WP-Nonce': 'nonce' },
		} );

		const offline = jest.fn().mockRejectedValue( new Error( 'offline' ) );
		await expect( resolvePreviewUrl( 123, config, offline ) ).resolves.toBe(
			'https://example.test/?p=123&access=abc123'
		);
		await expect(
			resolvePreviewUrl( 456, config, offline )
		).rejects.toThrow( 'offline' );
	} );

	test.each( [
		[ 403, 'pwsec_preview_link_forbidden' ],
		[ 404, 'pwsec_preview_link_not_found' ],
	] )( 'propagates structured WordPress %i error', async ( status, code ) => {
		const error = {
			code,
			message: 'REST request failed',
			data: { status },
		};
		await expect(
			resolvePreviewUrl(
				123,
				config,
				jest.fn().mockRejectedValue( error )
			)
		).rejects.toBe( error );
	} );

	test( 'copies via Clipboard API and cleans up textarea on execCommand fallback', async () => {
		const writeText = jest.fn().mockResolvedValue();
		await expect(
			copyToClipboard( 'preview', {
				clipboard: { writeText },
				document,
			} )
		).resolves.toBe( true );
		expect( writeText ).toHaveBeenCalledWith( 'preview' );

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

describe( 'secret preview toolbar lifecycle', () => {
	afterEach( () => {
		document.body.textContent = '';
		jest.restoreAllMocks();
	} );

	test( 'remounts when Gutenberg replaces the header and unmounts on pagehide', async () => {
		const firstHeader = createHeader();
		document.body.appendChild( firstHeader );
		const roots = [];
		const mount = jest.fn( () => {
			const root = { unmount: jest.fn() };
			roots.push( root );
			return root;
		} );

		createToolbarLifecycle( { document, window, mount } );
		expect( mount ).toHaveBeenCalledTimes( 1 );

		const secondHeader = createHeader();
		firstHeader.replaceWith( secondHeader );
		await flushMutations();

		expect( roots[ 0 ].unmount ).toHaveBeenCalledTimes( 1 );
		expect( mount ).toHaveBeenCalledTimes( 2 );
		expect(
			secondHeader.querySelector( '#pwsec-secret-preview-button' )
		).not.toBeNull();

		secondHeader.appendChild( document.createElement( 'span' ) );
		await flushMutations();
		expect( mount ).toHaveBeenCalledTimes( 2 );

		window.dispatchEvent( new Event( 'pagehide' ) );
		expect( roots[ 1 ].unmount ).toHaveBeenCalledTimes( 1 );
		expect(
			document.querySelector( '#pwsec-secret-preview-button' )
		).toBeNull();
	} );

	test( 'coalesces rapid DOM mutations into one animation frame and cancels on cleanup', async () => {
		const firstHeader = createHeader();
		document.body.appendChild( firstHeader );

		const callbacks = [];
		const raf = jest
			.spyOn( window, 'requestAnimationFrame' )
			.mockImplementation( ( cb ) => {
				callbacks.push( cb );
				return callbacks.length;
			} );
		const cancel = jest.spyOn( window, 'cancelAnimationFrame' );
		const mount = jest.fn( () => ( { unmount: jest.fn() } ) );

		const cleanup = createToolbarLifecycle( { document, window, mount } );
		firstHeader.appendChild( document.createElement( 'span' ) );
		firstHeader.appendChild( document.createElement( 'div' ) );
		await flushMutations();

		expect( raf ).toHaveBeenCalledTimes( 1 );
		callbacks[ 0 ]();
		expect( mount ).toHaveBeenCalledTimes( 1 );

		firstHeader.replaceWith( createHeader() );
		await flushMutations();
		expect( raf ).toHaveBeenCalledTimes( 2 );

		cleanup();
		expect( cancel ).toHaveBeenCalledWith( 2 );
	} );
} );
