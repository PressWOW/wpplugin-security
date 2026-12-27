import { createToolbarLifecycle } from '../../features/secret-preview-link/src/js/editor/toolbar-lifecycle';

const flushMutations = () =>
	new Promise( ( resolve ) => setTimeout( resolve, 40 ) );

function header() {
	const element = document.createElement( 'div' );
	element.className = 'editor-header__settings';
	return element;
}

describe( 'secret preview toolbar lifecycle', () => {
	afterEach( () => {
		document.body.textContent = '';
		jest.restoreAllMocks();
	} );

	test( 'remounts after Gutenberg replaces the header and cleans up on unload', async () => {
		const firstHeader = header();
		document.body.appendChild( firstHeader );
		const roots = [];
		const mount = jest.fn( () => {
			const root = { unmount: jest.fn() };
			roots.push( root );
			return root;
		} );

		createToolbarLifecycle( { document, window, mount } );
		expect( mount ).toHaveBeenCalledTimes( 1 );
		expect(
			firstHeader.querySelectorAll( '#pwsec-secret-preview-button' )
		).toHaveLength( 1 );

		const secondHeader = header();
		firstHeader.replaceWith( secondHeader );
		await flushMutations();

		expect( roots[ 0 ].unmount ).toHaveBeenCalledTimes( 1 );
		expect( mount ).toHaveBeenCalledTimes( 2 );
		expect(
			document.querySelectorAll( '#pwsec-secret-preview-button' )
		).toHaveLength( 1 );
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

	test( 'coalesces rapid DOM mutations into one animation frame and cancels pending frame on cleanup', async () => {
		const firstHeader = header();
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
		expect( mount ).toHaveBeenCalledTimes( 1 );

		firstHeader.appendChild( document.createElement( 'span' ) );
		firstHeader.appendChild( document.createElement( 'div' ) );
		await flushMutations();

		expect( raf ).toHaveBeenCalledTimes( 1 );
		callbacks[ 0 ]();
		expect( mount ).toHaveBeenCalledTimes( 1 );

		firstHeader.replaceWith( header() );
		await flushMutations();
		expect( raf ).toHaveBeenCalledTimes( 2 );

		cleanup();
		expect( cancel ).toHaveBeenCalledWith( 2 );
	} );
} );
