'use strict';

// Hash de secretos de cliente con bcrypt (bcryptjs, JS puro: no requiere compilar nada).
const bcrypt = require('bcryptjs');

const BCRYPT_FORMAT = /^\$2[aby]\$\d{2}\$[./A-Za-z0-9]{53}$/;

const hash = (plain, rounds) => bcrypt.hash(plain, rounds);
const compare = (plain, stored) => bcrypt.compare(plain, stored);
const isBcryptHash = (value) => typeof value === 'string' && BCRYPT_FORMAT.test(value);

module.exports = { hash, compare, isBcryptHash };
