'use strict';

const { createPublicKey, createPrivateKey } = require('node:crypto');

/**
 *
 * @param {{kty:'EC', crv:string, d?:string, x:string, y:string} | {kty:'RSA', e:string, n:string, d?:string, p?:string, q?:string, dp?:string, dq?:string, qi?:string}} jwk
 * @param {{private:boolean}=} opts
 * @returns {string}
 */
function jwkToBuffer(jwk, opts) {
	if ('object' !== typeof jwk || null === jwk) {
		throw new TypeError('Expected "jwk" to be an Object');
	}

	const kty = jwk.kty;
	if ('string' !== typeof kty) {
		throw new TypeError('Expected "jwk.kty" to be a String');
	}

	opts = opts || {};
	opts.private = opts.private === true;

	switch (kty) {
		case 'EC': {
			if ('string' !== typeof jwk.crv) {
				throw new TypeError('Expected "jwk.crv" to be a String');
			}

			if ('string' !== typeof jwk.x) {
				throw new TypeError('Expected "jwk.x" to be a String');
			}

			if ('string' !== typeof jwk.y) {
				throw new TypeError('Expected "jwk.y" to be a String');
			}

			if (opts.private && 'string' !== typeof jwk.d) {
				throw new TypeError('Expected "jwk.d" to be a String');
			}

			break;
		}

		case 'RSA': {
			if ('string' !== typeof jwk.e) {
				throw new TypeError('Expected "jwk.e" to be a String');
			}

			if ('string' !== typeof jwk.n) {
				throw new TypeError('Expected "jwk.n" to be a String');
			}

			if (opts.private) {
				if ('string' !== typeof jwk.d) {
					throw new TypeError('Expected "jwk.d" to be a String');
				}

				if ('string' !== typeof jwk.p) {
					throw new TypeError('Expected "jwk.p" to be a String');
				}

				if ('string' !== typeof jwk.q) {
					throw new TypeError('Expected "jwk.q" to be a String');
				}

				if ('string' !== typeof jwk.dp) {
					throw new TypeError('Expected "jwk.dp" to be a String');
				}

				if ('string' !== typeof jwk.dq) {
					throw new TypeError('Expected "jwk.dq" to be a String');
				}

				if ('string' !== typeof jwk.qi) {
					throw new TypeError('Expected "jwk.qi" to be a String');
				}
			}

			break;
		}

		default: {
			throw new Error('Unsupported key type "' + kty + '"');
		}
	}

	if (opts.private) {
		return createPrivateKey({
			key: jwk,
			format: 'jwk',
		}).export({
			type: 'pkcs8',
			format: 'pem',
		});
	}

	return createPublicKey({
		key: jwk,
		format: 'jwk',
	}).export({
		type: 'spki',
		format: 'pem',
	});
}

module.exports = jwkToBuffer;
