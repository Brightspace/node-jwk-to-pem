'use strict';

var { throws } = require('node:assert');
var { describe, it } = require('node:test');

var jwkToPem = require('..');

describe('should throw for', function() {
	it('non object', function() {
		function fn() {
			return jwkToPem('hi');
		}

		throws(fn, TypeError);
	});

	it('null', function() {
		function fn() {
			return jwkToPem(null);
		}

		throws(fn, TypeError);
	});

	it('non string key type', function() {
		function fn() {
			return jwkToPem({ kty: {} });
		}

		throws(fn, TypeError);
	});

	it('unknown key type', function() {
		function fn() {
			return jwkToPem({ kty: 'foozleberries' });
		}

		throws(fn, /"foozleberries"/);
	});
});
