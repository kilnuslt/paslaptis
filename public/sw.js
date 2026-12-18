/*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) */ function an(e) {
  return (
    e instanceof Uint8Array ||
    (ArrayBuffer.isView(e) &&
      e.constructor.name === 'Uint8Array' &&
      'BYTES_PER_ELEMENT' in e &&
      e.BYTES_PER_ELEMENT === 1)
  );
}
var ln = (e) => (e ? `"${e}" ` : '');
function fo(e, n = '') {
  if (typeof e !== 'boolean') throw TypeError(ln(n) + 'expected boolean, got type=' + typeof e);
  return e;
}
function un(e, n = '') {
  if (typeof e !== 'number') throw TypeError(ln(n) + 'expected number, got ' + typeof e);
  if (!Number.isSafeInteger(e) || e < 0)
    throw RangeError(ln(n) + 'expected integer >= 0, got ' + e);
  return e;
}
function Ue(e, n, r = '') {
  if (an(e) && (n === void 0 || e.length === n)) return e;
  if (n !== void 0) un(n, 'length');
  let t = an(e),
    o = n !== void 0 ? ` of length ${n}` : '',
    i = t ? `length=${e.length}` : `type=${typeof e}`,
    f = ln(r) + 'expected Uint8Array' + o + ', got ' + i;
  if (!t) throw TypeError(f);
  throw RangeError(f);
}
function dn(e) {
  return new Uint32Array(e.buffer, e.byteOffset, Math.floor(e.byteLength / 4));
}
function de(...e) {
  for (let n = 0; n < e.length; n++) e[n].fill(0);
}
var ot = (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function xs(e) {
  return (
    ((e << 24) & 4278190080) | ((e << 8) & 16711680) | ((e >>> 8) & 65280) | ((e >>> 24) & 255)
  );
}
function Es(e) {
  for (let n = 0; n < e.length; n++) e[n] = xs(e[n]);
  return e;
}
var hn = ot ? (e) => e : Es;
function pt(e, n) {
  if (!e.byteLength || !n.byteLength) return !1;
  return (
    e.buffer === n.buffer &&
    e.byteOffset < n.byteOffset + n.byteLength &&
    n.byteOffset < e.byteOffset + e.byteLength
  );
}
function co(e, n) {
  if (((e = Ue(e)), (n = Ue(n)), e.length !== n.length)) return !1;
  let r = 0;
  for (let t = 0; t < e.length; t++) r |= e[t] ^ n[t];
  return r === 0;
}
function tr(e, n, r = 0) {
  for (let t = r; t < e.length; t++)
    if (an(e[t])) throw TypeError(n ? 'AAD expected as a single argument' : 'AAD not supported');
}
function As(e) {
  if (!e) return !0;
  let n = Error('cannot encrypt() twice with same key + nonce');
  throw (Object.defineProperty(n, 'code', { value: 'ERR_CIPHER_ENCRYPT_TWICE' }), n);
}
var ao = (e, n) => {
  function r(t, ...o) {
    if ((Ue(t, void 0, 'key'), e.nonceLength !== void 0)) {
      let d = o[0];
      (Ue(d, e.varSizeNonce ? void 0 : e.nonceLength, 'nonce'), (o[0] = ho(d)));
    }
    let i = e.tagLength,
      f = e.nonceLength !== void 0 ? 1 : 0;
    if (!e.withAAD) tr(o, !1, f);
    if (e.withAAD && o[f] !== void 0) Ue(o[f], void 0, 'AAD');
    let s = n(t, ...o),
      c = (d, b) => {
        if (b !== void 0) {
          if (d !== 2) throw TypeError('cipher output not supported');
          Ue(b, void 0, 'output');
        }
      },
      l = !1;
    return {
      encrypt(d, b) {
        return ((l = As(l)), Ue(d, void 0, 'data'), c(s.encrypt.length, b), s.encrypt(d, b));
      },
      decrypt(d, b) {
        if ((Ue(d, void 0, 'data'), i && d.length < i))
          throw Error('"ciphertext" expected length >= tagLength=' + i);
        return (c(s.decrypt.length, b), s.decrypt(d, b));
      },
    };
  }
  return (Object.assign(r, e), r);
};
function lo(e, n, r = !0) {
  if ((un(e, 'expectedLength'), fo(r, 'onlyAligned'), n === void 0)) return new Uint8Array(e);
  if ((Ue(n, e, 'output'), r && !uo(n))) throw Error('invalid output, must be aligned');
  return n;
}
function uo(e) {
  return e.byteOffset % 4 === 0;
}
function ho(e) {
  Ue(e);
  let n = new Uint8Array(e.length);
  return (n.set(e), n);
}
function Ft(e = 32) {
  un(e, 'bytesLength');
  let n = typeof globalThis === 'object' ? globalThis.crypto : null;
  if (typeof n?.getRandomValues !== 'function')
    throw Error('crypto.getRandomValues must be defined');
  if (e > 65536) throw RangeError(`"bytesLength" expected <= 65536, got ${e}`);
  return n.getRandomValues(new Uint8Array(e));
}
function yt(e) {
  return (
    e instanceof Uint8Array ||
    (ArrayBuffer.isView(e) &&
      e.constructor.name === 'Uint8Array' &&
      'BYTES_PER_ELEMENT' in e &&
      e.BYTES_PER_ELEMENT === 1)
  );
}
var Et = (e) => (e ? `"${e}" ` : ''),
  nr = (e, n) => Object.prototype.hasOwnProperty.call(e, n);
function te(e, n = '') {
  if (typeof e !== 'number') throw TypeError(Et(n) + 'expected number, got ' + typeof e);
  if (!Number.isSafeInteger(e) || e < 0)
    throw RangeError(Et(n) + 'expected integer >= 0, got ' + e);
  return e;
}
function it(e, n = 'outputLen') {
  if ((te(e, n), e >= 536870912)) throw RangeError(Et(n) + 'expected fewer than 2^29 bytes');
  return e;
}
function pn(e, n = '') {
  if (typeof e !== 'boolean') throw TypeError(Et(n) + 'expected boolean, got type=' + typeof e);
  return e;
}
function ne(e, n, r = '') {
  if (yt(e) && (n === void 0 || e.length === n)) return e;
  if (n !== void 0) te(n, 'length');
  let t = yt(e),
    o = n !== void 0 ? ` of length ${n}` : '',
    i = t ? `length=${e.length}` : `type=${typeof e}`,
    f = Et(r) + 'expected Uint8Array' + o + ', got ' + i;
  if (!t) throw TypeError(f);
  throw RangeError(f);
}
function rr(e) {
  return Uint8Array.from(ne(e));
}
function Ze(e) {
  if (typeof e !== 'function' || typeof e.create !== 'function')
    throw TypeError('expected hash wrapped by utils.createHasher');
  if (Object.prototype.hasOwnProperty.call(e, 'tupleMode') && e.tupleMode)
    throw TypeError('expected a byte-stream hash');
  if ((te(e.outputLen), te(e.blockLen), e.outputLen < 1 || e.blockLen < 1))
    throw Error('hash blockLen / outputLen must be >= 1');
}
var Ss = (e, n) => {
    if (
      e === null ||
      typeof e !== 'object' ||
      Array.isArray(e) ||
      Object.prototype.toString.call(e) !== '[object Object]'
    )
      throw TypeError(Et(n === 'object' ? '' : n) + 'expected object, got type=' + typeof e);
  },
  po = (e, n) => {
    if ((Ss(e, n), ArrayBuffer.isView(e)))
      throw TypeError(`"${n}" expected object, got ArrayBuffer view`);
    if (nr(e, '__proto__')) throw TypeError(`"${n}.__proto__" is not allowed`);
  };
function _e(e, n = !0) {
  if (n !== !0 && n !== !1)
    throw TypeError('"checkFinished" expected boolean, got type=' + typeof n);
  if (e.destroyed) throw Error('hash was destroyed');
  if (n && e.finished) throw Error('digest() was already called');
}
function We(e, n) {
  ne(e, void 0, 'output');
  let r = n.outputLen;
  if (!(e.length >= r)) throw RangeError('"output" expected length >= ' + r);
}
function Dt(e) {
  return new Uint8Array(e.buffer, e.byteOffset, e.byteLength);
}
function At(e) {
  return new Uint32Array(e.buffer, e.byteOffset, Math.floor(e.byteLength / 4));
}
function St(e) {
  return new Int32Array(e.buffer, e.byteOffset, Math.floor(e.byteLength / 4));
}
function ce(...e) {
  for (let n = 0; n < e.length; n++) e[n].fill(0);
}
function or(e) {
  return new DataView(e.buffer, e.byteOffset, e.byteLength);
}
var _t = (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function bo(e) {
  return (
    ((e << 24) & 4278190080) | ((e << 8) & 16711680) | ((e >>> 8) & 65280) | ((e >>> 24) & 255)
  );
}
var ze = _t ? (e) => e : (e) => bo(e) >>> 0;
function _s(e) {
  for (let n = 0; n < e.length; n++) e[n] = bo(e[n]);
  return e;
}
var Le = _t ? (e) => e : _s,
  wo = (() =>
    typeof Uint8Array.from([]).toHex === 'function' && typeof Uint8Array.fromHex === 'function')(),
  Bs = Array.from({ length: 256 }, (e, n) => n.toString(16).padStart(2, '0'));
function Kt(e) {
  if ((ne(e), wo)) return e.toHex();
  let n = [],
    r = '';
  for (let t of e) if ((n.push(Bs[t]), n.length === 4096)) ((r += n.join('')), (n.length = 0));
  return r + n.join('');
}
function yo(e) {
  return e >= 48 && e <= 57
    ? e - 48
    : e >= 65 && e <= 70
      ? e - 55
      : e >= 97 && e <= 102
        ? e - 87
        : void 0;
}
function ir(e) {
  if (typeof e !== 'string') throw TypeError('hex string expected, got ' + typeof e);
  if (wo)
    try {
      return Uint8Array.fromHex(e);
    } catch (o) {
      if (o instanceof SyntaxError) throw RangeError(o.message);
      throw o;
    }
  let n = e.length,
    r = n / 2;
  if (n % 2) throw RangeError('hex string expected, got unpadded hex of length ' + n);
  let t = new Uint8Array(r);
  for (let o = 0, i = 0; o < r; o++, i += 2) {
    let f = yo(e.charCodeAt(i)),
      s = yo(e.charCodeAt(i + 1));
    if (f === void 0 || s === void 0) {
      let c = e[i] + e[i + 1];
      throw RangeError('hex string expected, got non-hex character "' + c + '" at index ' + i);
    }
    t[o] = f * 16 + s;
  }
  return t;
}
function go(e) {
  let n = globalThis;
  if (typeof n.scheduler?.yield === 'function') {
    let r = n.scheduler.yield();
    if (e) r.catch(e);
    return r;
  }
  return new Promise((r) => n.setTimeout(r, 0));
}
function Is(e) {
  if (typeof e !== 'string') throw TypeError('string expected');
  let n = new TextEncoder().encode(e);
  try {
    return new Uint8Array(n);
  } finally {
    ce(n);
  }
}
function yn(e, n = '') {
  if (typeof e === 'string') return Is(e);
  return ne(e, void 0, n);
}
function sr(...e) {
  let n = 0;
  for (let t = 0; t < e.length; t++) {
    let o = e[t];
    (ne(o), (n += o.length));
  }
  let r = new Uint8Array(n);
  for (let t = 0, o = 0; t < e.length; t++) {
    let i = e[t];
    (r.set(i, o), (o += i.length));
  }
  return r;
}
function Bt(e, n, r = 'opts', t = []) {
  if ((po(e, 'defaults'), n !== void 0)) po(n, r);
  let o = Object.assign(Object.create(null), e, n);
  if (n === void 0) return o;
  let i = Object.getPrototypeOf(n);
  if (
    (i === Object.prototype || i === null) &&
    Object.getOwnPropertyNames(n).length === Object.keys(n).length
  )
    return o;
  for (let f of t.concat(Object.keys(e)))
    if (nr(n, f)) {
      if (!Object.prototype.propertyIsEnumerable.call(n, f)) o[f] = n[f];
    } else if (f in n)
      for (let s = i; s !== null; s = Object.getPrototypeOf(s)) {
        if (!nr(s, f)) continue;
        if (s === Object.prototype) break;
        throw TypeError(`"${f}" option must be an own property`);
      }
  return o;
}
function fr(e, n) {
  try {
    return (it(e.outputLen), e.update(n).digest());
  } catch (r) {
    throw (e.destroy(), r);
  }
}
function bn(e) {
  let n;
  try {
    return ((n = new Uint8Array(it(e.outputLen))), e.digestInto(n), n);
  } catch (r) {
    if (n) ce(n);
    throw (e.destroy(), r);
  }
}
function jt(e, n, r, t = !1) {
  let o = Uint8Array.prototype,
    i = Object.getPrototypeOf,
    f = ArrayBuffer.isView,
    s = Object.prototype.hasOwnProperty,
    c = Object.getOwnPropertyDescriptor(i(o), Symbol.toStringTag).get;
  return Object.freeze(
    Object.assign(
      (u, d) =>
        (t && d !== void 0) ||
        !f(u) ||
        i(u) !== o ||
        c.call(u) !== 'Uint8Array' ||
        s.call(u, 'length') ||
        s.call(u, 'buffer') ||
        s.call(u, 'byteOffset') ||
        s.call(u, 'byteLength') ||
        u.length > n
          ? e(u, d)
          : r(u, u.length),
      e,
    ),
  );
}
function mo(e, n, r) {
  let t = n(void 0);
  if (
    ((e.outputLen = t.outputLen),
    (e.blockLen = t.blockLen),
    (e.canXOF = t.canXOF),
    (e.create = (o) => n(o)),
    r)
  )
    Object.assign(e, r);
  return Object.freeze(e);
}
function It(e, n) {
  return mo(
    (t, o) => {
      let i = e(o);
      try {
        return i.update(t).digest();
      } catch (f) {
        throw (i.destroy(), f);
      }
    },
    e,
    n,
  );
}
function xo(e, n) {
  return mo((t, o) => fr(e(o), t), e, n);
}
function wn(e = 32) {
  te(e, 'bytesLength');
  let n = typeof globalThis === 'object' ? globalThis.crypto : null;
  if (typeof n?.getRandomValues !== 'function')
    throw Error('crypto.getRandomValues must be defined');
  if (e > 65536) throw RangeError(`"bytesLength" expected <= 65536, got ${e}`);
  return n.getRandomValues(new Uint8Array(e));
}
var Ht = (e) => ({ oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, e]) });
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ function mn(
  e,
  n,
  r = () => {},
) {
  if (!Array.isArray(e)) throw TypeError(`"${n}" expected array, got type=${typeof e}`);
  for (let t = 0; t < e.length; t++) r(e[t], `${n}[${t}]`);
  return e;
}
var Ee = (e, n, r) => ne(e, n, r),
  ct = te;
function So(e, n = '') {
  if (typeof e !== 'string') {
    let r = n && `"${n}" `;
    throw TypeError(r + 'expected string, got type=' + typeof e);
  }
  return e;
}
function st(e, n = 'object') {
  if (
    e === null ||
    typeof e !== 'object' ||
    Array.isArray(e) ||
    ArrayBuffer.isView(e) ||
    Object.prototype.toString.call(e) !== '[object Object]'
  )
    throw TypeError(
      n === 'object'
        ? 'expected valid options object'
        : `"${n}" expected object, got type=${typeof e}`,
    );
  return e;
}
var Eo = (e, n) => Object.prototype.hasOwnProperty.call(e, n);
function we(e, n) {
  let r = e;
  if (Eo(r, n)) return e[n];
  if (!(n in r)) return;
  for (let t = Object.getPrototypeOf(r); t !== null; t = Object.getPrototypeOf(t)) {
    if (!Eo(t, n)) continue;
    if (t === Object.prototype) return;
    throw TypeError(`param "${String(n)}" is invalid: expected own property`);
  }
  return;
}
function Fe(e, n) {
  if (typeof e !== 'function')
    throw TypeError(`"${n}" is invalid: expected function, got ${typeof e}`);
  return e;
}
var cr = Kt,
  Ke = (...e) => sr(...e),
  xn = (e) => ir(e),
  Tt = yt,
  En = (e) => wn(e),
  gn = BigInt(0),
  Ao = BigInt(1),
  Ts = (e) => (e ? `"${e}" ` : '');
function Re(e, n = '') {
  if (typeof e !== 'boolean') throw TypeError(Ts(n) + 'expected boolean, got type=' + typeof e);
  return e;
}
function An(e) {
  if (typeof e === 'bigint') {
    if (!ft(e)) throw RangeError('positive bigint expected, got ' + e);
  } else ct(e);
  return e;
}
function Vt(e, n = '') {
  if (typeof e !== 'number') {
    let r = n && `"${n}" `;
    throw TypeError(r + 'expected number, got type=' + typeof e);
  }
  if (!Number.isSafeInteger(e)) {
    let r = n && `"${n}" `;
    throw RangeError(r + 'expected safe integer, got ' + e);
  }
}
function Yt(e) {
  let n = An(e).toString(16);
  return n.length & 1 ? '0' + n : n;
}
function _o(e) {
  if (typeof e !== 'string') throw TypeError('hex string expected, got ' + typeof e);
  return e === '' ? gn : BigInt('0x' + e);
}
function je(e) {
  return _o(Kt(e));
}
function Sn(e) {
  return _o(Kt(Os(ne(e)).reverse()));
}
function $t(e, n) {
  if ((te(n), n === 0)) throw Error('zero output length is invalid');
  e = An(e);
  let r = n * 2,
    t = e.toString(16);
  if (t.length > r) throw RangeError('number is too large');
  return ir(t.padStart(r, '0'));
}
function ar(e, n) {
  return $t(e, n).reverse();
}
function Os(e) {
  return Uint8Array.from(Ee(e));
}
function Bo(e) {
  if (typeof e !== 'string') throw TypeError('ascii string expected, got ' + typeof e);
  return Uint8Array.from(e, (n, r) => {
    let t = n.charCodeAt(0);
    if (n.length !== 1 || t > 127)
      throw RangeError(
        `string contains non-ASCII character "${e[r]}" with code ${t} at position ${r}`,
      );
    return t;
  });
}
function ft(e) {
  return typeof e === 'bigint' && gn <= e;
}
function lr(e, n, r) {
  return ft(e) && ft(n) && ft(r) && n <= e && e < r;
}
function ur(e, n, r, t) {
  if (!lr(n, r, t))
    throw RangeError('expected valid ' + e + ': ' + r + ' <= n < ' + t + ', got ' + n);
}
function Ot(e) {
  if (e < gn) throw Error('expected non-negative bigint, got ' + e);
  return e === gn ? 0 : e.toString(2).length;
}
var zt = (e) => (ct(e, 'n'), (Ao << BigInt(e)) - Ao);
function Io(e, n, r) {
  if ((te(e, 'hashLen'), te(n, 'qByteLen'), typeof r !== 'function'))
    throw TypeError('hmacFn must be a function');
  let t = (O) => new Uint8Array(O),
    o = Uint8Array.of(),
    i = Uint8Array.of(0),
    f = Uint8Array.of(1),
    s = 1000,
    c = t(e),
    l = t(e),
    u = 0,
    d = () => {
      (c.fill(1), l.fill(0), (u = 0));
    },
    b = (...O) => r(l, Ke(c, ...O)),
    w = (O = o) => {
      if (((l = b(i, O)), (c = b()), O.length === 0)) return;
      ((l = b(f, O)), (c = b()));
    },
    _ = () => {
      if (u++ >= s) throw Error('drbg: tried max amount of iterations');
      let O = 0,
        B = [];
      while (O < n) {
        c = b();
        let U = c.slice();
        (B.push(U), (O += c.length));
      }
      return Ke(...B);
    };
  return (O, B) => {
    (d(), w(O));
    let U = void 0;
    while ((U = B(_())) === void 0) w();
    return (d(), U);
  };
}
function He(e, n = {}, r = {}, t = 'object') {
  (st(e, t), st(n, 'fields'), st(r, 'optFields'));
  function o(f, s, c) {
    let l = t === 'object' ? `param "${String(f)}"` : `"${t}.${String(f)}"`,
      u;
    if (!c && s === 'function') u = e[f];
    else
      try {
        u = we(e, f);
      } catch {
        throw TypeError(`${l} is invalid: expected own property`);
      }
    if (c && u === void 0) return;
    let d = typeof u;
    if (d !== s || u === null) throw TypeError(`${l} is invalid: expected ${s}, got ${d}`);
  }
  let i = (f, s) => Object.entries(f).forEach(([c, l]) => o(c, l, s));
  (i(n, !1), i(r, !0));
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var Be = BigInt(0),
  he = BigInt(1),
  at = BigInt(2),
  Ro = BigInt(3),
  hr = BigInt(4),
  ko = BigInt(5),
  Ls = BigInt(7),
  Uo = BigInt(8),
  Rs = BigInt(9),
  ks = BigInt(15),
  Mo = BigInt(16),
  Us = BigInt('0x10000000000000000');
function Ne(e, n) {
  if (n <= Be) throw Error('mod: expected positive modulus, got ' + n);
  let r = e % n;
  return r >= Be ? r : n + r;
}
function No(e, n, r) {
  if (r <= he) throw Error('pow: expected modulus > 1, got ' + r);
  if (typeof n !== 'bigint') throw TypeError('invalid exponent: expected bigint, got ' + typeof n);
  if (n < Be) throw Error('invalid exponent, negatives unsupported');
  if (n === Be) return he;
  if (n === he) return e;
  let t = e % r;
  if (t < Be) t += r;
  if (n < Us) {
    let s = he;
    while (n > Be) {
      if (n & he) s = (s * t) % r;
      ((t = (t * t) % r), (n >>= he));
    }
    return s;
  }
  let o = [];
  while (n > Be) (o.push(Number(n & ks)), (n >>= hr));
  let i = Array(16);
  ((i[0] = he), (i[1] = t));
  for (let s = 2; s < 16; s++) i[s] = (i[s - 1] * t) % r;
  let f = i[o[o.length - 1]];
  for (let s = o.length - 2; s >= 0; s--) {
    ((f = (f * f) % r), (f = (f * f) % r), (f = (f * f) % r), (f = (f * f) % r));
    let c = o[s];
    if (c !== 0) f = (f * i[c]) % r;
  }
  return f;
}
function To(e, n) {
  if (e === Be) throw Error('invert: expected non-zero number');
  if (n <= he) throw Error('invert: expected modulus > 1, got ' + n);
  let r = Ne(e, n),
    t = n,
    o = Be,
    i = he;
  while (r !== Be) {
    let s = t / r,
      c = t - r * s,
      l = o - i * s;
    ((t = r), (r = c), (o = i), (i = l));
  }
  if (t !== he) throw Error('invert: does not exist');
  return Ne(o, n);
}
function Po(e, n) {
  if (n <= he) throw Error('invertCt: expected prime modulus > 1, got ' + n);
  let r = Ne(e, n);
  if (r === Be) throw Error('invertCt: expected non-zero number');
  let t = No(r, n - at, n);
  if (Ne(r * t, n) !== he) throw Error('invertCt: does not exist');
  return t;
}
function pr(e, n, r) {
  let t = e;
  if (!t.eql(t.sqr(n), r)) throw Error('Cannot find square root');
}
function yr(e, n) {
  if ((e & he) === Be) throw Error(n + ': expected odd modulus, got ' + e);
}
function vo(e, n) {
  let r = e,
    t = (r.ORDER + he) / hr,
    o = r.pow(n, t);
  return (pr(r, o, n), o);
}
function Ms(e, n) {
  let r = e,
    t = (r.ORDER - ko) / Uo,
    o = r.mul(n, at),
    i = r.pow(o, t),
    f = r.mul(n, i),
    s = r.mul(r.mul(f, at), i),
    c = r.mul(f, r.sub(s, r.ONE));
  return (pr(r, c, n), c);
}
function Ns(e) {
  let n = _n(e),
    r = Co(e),
    t = r(n, n.neg(n.ONE)),
    o = r(n, t),
    i = r(n, n.neg(t)),
    f = (e + Ls) / Mo;
  return (s, c) => {
    let l = s,
      u = l.pow(c, f),
      d = l.mul(u, t),
      b = l.mul(u, o),
      w = l.mul(u, i),
      _ = l.eql(l.sqr(d), c),
      T = l.eql(l.sqr(b), c);
    ((u = l.cmov(u, d, _)), (d = l.cmov(w, b, T)));
    let O = l.eql(l.sqr(d), c),
      B = l.cmov(u, d, O);
    return (pr(l, B, c), B);
  };
}
function Co(e) {
  if (e < Ro) throw Error('sqrt is not defined for small field');
  yr(e, 'tonelliShanks');
  let n = e - he,
    r = 0;
  while (n % at === Be) ((n /= at), r++);
  let t = at,
    o = _n(e);
  while (Oo(o, t) === 1)
    if (t++ > 1000) throw Error('Cannot find square root: probably non-prime P');
  if (r === 1) return vo;
  let i = o.pow(t, n),
    f = (n + he) / at;
  return function (c, l) {
    let u = c;
    if (u.is0(l)) return l;
    if (Oo(u, l) !== 1) throw Error('Cannot find square root');
    let d = r,
      b = u.mul(u.ONE, i),
      w = u.pow(l, n),
      _ = u.pow(l, f);
    while (!u.eql(w, u.ONE)) {
      if (u.is0(w)) throw Error('Cannot find square root: probably non-prime P');
      let T = 1,
        O = u.sqr(w);
      while (!u.eql(O, u.ONE))
        if ((T++, (O = u.sqr(O)), T === d)) throw Error('Cannot find square root');
      let B = he << BigInt(d - T - 1),
        U = u.pow(b, B);
      ((d = T), (b = u.sqr(U)), (w = u.mul(w, b)), (_ = u.mul(_, U)));
    }
    return _;
  };
}
function Ps(e) {
  if ((yr(e, 'Fp.sqrt'), e % hr === Ro)) return vo;
  if (e % Uo === ko) return Ms;
  if (e % Mo === Rs) return Ns(e);
  return Co(e);
}
var vs = [
  'create',
  'isValid',
  'is0',
  'neg',
  'inv',
  'sqrt',
  'sqr',
  'eql',
  'add',
  'sub',
  'mul',
  'pow',
  'div',
  'addN',
  'subN',
  'mulN',
  'sqrN',
];
function Lt(e) {
  if ((st(e, 'field'), typeof e.ORDER !== 'bigint'))
    throw TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof e.ORDER);
  (Vt(e.BYTES, 'BYTES'), Vt(e.BITS, 'BITS'));
  for (let n of vs) Fe(e[n], 'field.' + n);
  if (e.BYTES < 1 || e.BITS < 1) throw Error('invalid field: expected BYTES/BITS > 0');
  if (e.ORDER <= he) throw Error('invalid field: expected ORDER > 1, got ' + e.ORDER);
  return e;
}
function br(e, n, r = !1) {
  (Lt(e), mn(n, 'nums'), Re(r, 'passZero'));
  let t = e,
    o = Array(n.length).fill(r ? t.ZERO : void 0),
    i = n.reduce((s, c, l) => {
      if (t.is0(c)) return s;
      return ((o[l] = s), t.mul(s, c));
    }, t.ONE),
    f = t.inv(i);
  return (
    n.reduceRight((s, c, l) => {
      if (t.is0(c)) return s;
      return ((o[l] = t.mul(s, o[l])), t.mul(s, c));
    }, f),
    o
  );
}
function Oo(e, n) {
  Lt(e);
  let r = e;
  yr(r.ORDER, 'FpLegendre');
  let t = (r.ORDER - he) / at,
    o = r.pow(n, t),
    i = r.eql(o, r.ONE),
    f = r.eql(o, r.ZERO),
    s = r.eql(o, r.neg(r.ONE));
  if (!i && !f && !s) throw Error('invalid Legendre symbol result');
  return i ? 1 : f ? 0 : -1;
}
function Cs(e, n) {
  if (n !== void 0) ct(n);
  if (e <= Be) throw Error('invalid n length: expected positive n, got ' + e);
  if (n !== void 0 && n < 1)
    throw Error('invalid n length: expected positive bit length, got ' + n);
  let r = Ot(e);
  if (n !== void 0 && n < r)
    throw Error(`invalid n length: expected nBitLength (${n}) >= bitLen(n) (${r})`);
  let t = n !== void 0 ? n : r,
    o = Math.ceil(t / 8);
  return { nBitLength: t, nByteLength: o };
}
var Lo = new WeakMap();
class dr {
  ORDER;
  BITS;
  BYTES;
  isLE;
  ZERO = Be;
  ONE = he;
  _lengths;
  _mod;
  constructor(e, n = {}) {
    if (e <= he) throw Error('invalid field: expected ORDER > 1, got ' + e);
    let r = void 0;
    ((this.isLE = !1),
      He(
        n,
        {},
        {
          BITS: 'number',
          sqrt: 'function',
          isLE: 'boolean',
          allowedLengths: 'object',
          modFromBytes: 'boolean',
        },
      ));
    let t = we(n, 'BITS'),
      o = we(n, 'sqrt'),
      i = we(n, 'isLE'),
      f = we(n, 'allowedLengths'),
      s = we(n, 'modFromBytes');
    if (typeof t === 'number') r = t;
    if (typeof o === 'function') Object.defineProperty(this, 'sqrt', { value: o, enumerable: !0 });
    if (typeof i === 'boolean') this.isLE = i;
    if (f) this._lengths = Object.freeze(f.slice());
    if (typeof s === 'boolean') this._mod = s;
    let { nBitLength: c, nByteLength: l } = Cs(e, r);
    if (l > 2048) throw Error('invalid field: expected ORDER of <= 2048 bytes');
    ((this.ORDER = e), (this.BITS = c), (this.BYTES = l), Object.freeze(this));
  }
  create(e) {
    return Ne(e, this.ORDER);
  }
  isValid(e) {
    if (typeof e !== 'bigint')
      throw TypeError('invalid field element: expected bigint, got ' + typeof e);
    return Be <= e && e < this.ORDER;
  }
  is0(e) {
    return e === Be;
  }
  isValidNot0(e) {
    return !this.is0(e) && this.isValid(e);
  }
  isOdd(e) {
    return (e & he) === he;
  }
  neg(e) {
    return Ne(-e, this.ORDER);
  }
  eql(e, n) {
    return e === n;
  }
  sqr(e) {
    return Ne(e * e, this.ORDER);
  }
  add(e, n) {
    return Ne(e + n, this.ORDER);
  }
  sub(e, n) {
    return Ne(e - n, this.ORDER);
  }
  mul(e, n) {
    return Ne(e * n, this.ORDER);
  }
  pow(e, n) {
    return No(e, n, this.ORDER);
  }
  div(e, n) {
    return Ne(e * To(n, this.ORDER), this.ORDER);
  }
  sqrN(e) {
    return e * e;
  }
  addN(e, n) {
    return e + n;
  }
  subN(e, n) {
    return e - n;
  }
  mulN(e, n) {
    return e * n;
  }
  inv(e) {
    return To(e, this.ORDER);
  }
  sqrt(e) {
    let n = Lo.get(this);
    if (!n) Lo.set(this, (n = Ps(this.ORDER)));
    return n(this, e);
  }
  toBytes(e) {
    return this.isLE ? ar(e, this.BYTES) : $t(e, this.BYTES);
  }
  fromBytes(e, n = !1) {
    (Ee(e), Re(n, 'skipValidation'));
    let { _lengths: r, BYTES: t, isLE: o, ORDER: i, _mod: f } = this;
    if (r) {
      if (e.length < 1 || !r.includes(e.length) || e.length > t)
        throw Error('Field.fromBytes: expected ' + r + ' bytes, got ' + e.length);
      let c = new Uint8Array(t);
      (c.set(e, o ? 0 : c.length - e.length), (e = c));
    }
    if (e.length !== t) throw Error('Field.fromBytes: expected ' + t + ' bytes, got ' + e.length);
    let s = o ? Sn(e) : je(e);
    if (f) s = Ne(s, i);
    if (!n) {
      if (!this.isValid(s)) throw Error('invalid field element: outside of range 0..ORDER');
    }
    return s;
  }
  invertBatch(e) {
    return br(this, e, !0);
  }
  cmov(e, n, r) {
    return (Re(r, 'condition'), r ? n : e);
  }
}
function _n(e, n = {}) {
  return (Object.freeze(dr.prototype), new dr(e, n));
}
function Fo(e) {
  if (typeof e !== 'bigint') throw Error('field order must be bigint');
  if (e <= he) throw Error('field order must be greater than 1');
  let n = Ot(e - he);
  return Math.ceil(n / 8);
}
function Bn(e) {
  let n = Fo(e);
  return n + Math.ceil(n / 2);
}
function wr(e, n, r = !1) {
  (Ee(e), Re(r, 'isLE'));
  let t = e.length,
    o = Fo(n),
    i = Math.max(Bn(n), 16);
  if (t < i || t > 1024) throw Error('expected ' + i + '-1024 bytes of input, got ' + t);
  let f = r ? Sn(e) : je(e),
    s = Ne(f, n - he) + he;
  return r ? ar(s, o) : $t(s, o);
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var xr = BigInt(0),
  qt = BigInt(1),
  Fs = BigInt(4),
  gr = 16,
  Do = 128,
  Ds = 5,
  Ko = (() => 2147483648)();
function Rt(e) {
  let n = e;
  if (typeof n !== 'function')
    throw TypeError('"Point" expected constructor, got type=' + typeof e);
  (Fe(n.fromAffine, 'Point.fromAffine'),
    Fe(n.fromBytes, 'Point.fromBytes'),
    Fe(n.fromHex, 'Point.fromHex'),
    st(n.BASE, 'Point.BASE'),
    st(n.ZERO, 'Point.ZERO'),
    Lt(n.Fp),
    Lt(n.Fn));
}
function Ho(e, n) {
  (Rt(e), Vo(n, e));
  let r = br(
    e.Fp,
    n.map((t) => t.Z),
  );
  return n.map((t, o) => e.fromAffine(t.toAffine(r[o])));
}
function Ks(e, n, r = 1) {
  if ((ct(e, 'windowSize'), e < r || e > n))
    throw RangeError('invalid window size, expected [' + r + '..' + n + '], got W=' + e);
}
function js(e, n) {
  let r = e * (4 * n + 128);
  if (r > Ko)
    throw RangeError(
      'invalid window size: table would need ~' +
        Math.ceil(r / 1048576) +
        ' MiB, max ' +
        Ko / 1048576 +
        ' MiB',
    );
}
function Er(e, n) {
  if (e === void 0) return;
  Fe(e, 'randomBytes');
  try {
    let r = e(n);
    if (!Tt(r) || r.length !== n) return;
  } catch {
    return;
  }
  return e;
}
function Vo(e, n) {
  (mn(e, 'points'),
    e.forEach((r, t) => {
      if (!(r instanceof n)) throw Error('invalid point at index ' + t);
    }));
}
function Hs(e, n, r) {
  if (!Array.isArray(e)) throw Error('array of scalars expected');
  e.forEach((t, o) => {
    if (!(r === void 0 ? n.isValid(t) : ft(t) && t < r))
      throw Error('invalid scalar at index ' + o);
  });
}
var Yo = new WeakMap();
function mr(e) {
  return Yo.get(e) || 1;
}
function Vs(e, n) {
  let r = e.double(),
    t = [e];
  for (let o = 1; o < n; o++) t.push(t[o - 1].add(r));
  return t;
}
function Ys(e, n) {
  let r = 2 ** n,
    t = r / 2,
    o = BigInt(r - 1),
    i = [];
  while (e > xr) {
    let f = 0;
    if (e & qt) {
      if (((f = Number(e & o)), f >= t)) f -= r;
      e -= BigInt(f);
    }
    (i.push(f), (e >>= qt));
  }
  return i;
}
function $s(e, n, r) {
  let t = 2 ** n,
    o = t / 2,
    i = BigInt(t - 1),
    f = BigInt(n),
    s = [];
  for (let c = 0; c < r; c++) {
    let l = Number(e & i);
    if (((e >>= f), l > o)) ((l -= t), (e += qt));
    s.push(l);
  }
  if (e !== xr) throw Error('invalid wnaf');
  return s;
}
function zs(e, n, r) {
  let t = 0;
  for (let i of r) t = Math.max(t, i.length);
  let o = e;
  for (let i = t - 1; i >= 0; i--) {
    if (i !== t - 1) o = o.double();
    for (let f = 0; f < r.length; f++) {
      let s = r[f][i];
      if (s) {
        let c = n[f][(Math.abs(s) - 1) >> 1];
        o = o.add(s < 0 ? c.negate() : c);
      }
    }
  }
  return o;
}
class Ar {
  Point;
  BASE;
  ZERO;
  randomBytes;
  wnafPrecomputes = new WeakMap();
  baseCanBeBlinded;
  bits;
  constructor(e, n) {
    (Rt(e),
      (this.randomBytes = Er(n, gr)),
      (this.Point = e),
      (this.BASE = e.BASE),
      (this.ZERO = e.ZERO),
      (this.bits = e.Fn.BITS));
  }
  buildWnafTable(e, n, r) {
    let t = Math.ceil(r / n) + 1,
      o = 2 ** (n - 1),
      i = [],
      f = e;
    for (let s = 0; s < t; s++) {
      let c = f;
      for (let l = 0; l < o; l++) (i.push(c), (c = c.add(f)));
      f = i[i.length - 1].double();
    }
    return { W: n, bits: r, windows: t, comp: i };
  }
  wnafCachedCT(e, n) {
    let { W: r, windows: t, comp: o } = e,
      i = 2 ** (r - 1),
      f = $s(n, r, t),
      s = this.ZERO,
      c = this.BASE;
    for (let l = 0; l < t; l++) {
      let u = f[l],
        d = l * i,
        b = Math.abs(u) - 1,
        w = o[d];
      for (let T = 1; T < i; T++) w = T === b ? o[d + T] : w;
      let _ = w.negate();
      if (u === 0) c = c.add(o[d]);
      else s = s.add(u < 0 ? _ : w);
    }
    return { p: s, f: c };
  }
  getWnafPrecomputes(e, n, r, t) {
    let o = this.wnafPrecomputes.get(n),
      i = o?.find((f) => f.W === e && f.bits === r);
    if (!i) {
      if (((i = this.buildWnafTable(n, e, r)), typeof t === 'function'))
        i = { ...i, comp: t(i.comp) };
      if (!o) ((o = []), this.wnafPrecomputes.set(n, o));
      o.push(i);
    }
    return i;
  }
  assertPoint(e) {
    if (!(e instanceof this.Point))
      throw TypeError('"point" expected Point instance, got type=' + typeof e);
  }
  validateMulInput(e, n) {
    if ((this.assertPoint(e), !lr(n, qt, this.Point.Fn.ORDER))) throw Error('invalid scalar');
  }
  runCT(e, n, r, t) {
    let o = mr(e);
    if (o === 1) return this.fixedWindowCT(e, n, r);
    return this.wnafCachedCT(this.getWnafPrecomputes(o, e, r, t), n);
  }
  mulCT(e, n, r) {
    return (this.validateMulInput(e, n), this.runCT(e, n, this.bits, r));
  }
  mulCTBlinded(e, n, r) {
    if ((this.validateMulInput(e, n), this.randomBytes === void 0))
      throw Error('randomBytes is required for scalar blinding');
    let t = this.Point.Fn.BITS + Do,
      o = this.randomBytes(gr);
    if (!Tt(o) || o.length !== gr) throw Error('randomBytes returned invalid byte array');
    o[0] = (o[0] & 63) | 128;
    let i = n + je(o) * this.Point.Fn.ORDER;
    return this.runCT(e, i, t, r);
  }
  fixedWindowCT(e, n, r) {
    let t = Ds,
      o = 1 << t,
      i = zt(t),
      f = Array(o);
    f[0] = this.ZERO;
    for (let l = 1; l < o; l++) f[l] = f[l - 1].add(e);
    let s = Math.ceil(r / t),
      c = this.ZERO;
    for (let l = s - 1; l >= 0; l--) {
      if (l !== s - 1) for (let b = 0; b < t; b++) c = c.double();
      let u = Number((n >> BigInt(l * t)) & i),
        d = f[0];
      for (let b = 1; b < o; b++) d = b === u ? f[b] : d;
      c = c.add(d);
    }
    return { p: c, f: c };
  }
  shouldBlind(e, n) {
    if (this.randomBytes === void 0) return !1;
    if (n === qt) return !0;
    if (e !== this.BASE) return !1;
    if (this.baseCanBeBlinded === void 0)
      this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
    return this.baseCanBeBlinded;
  }
  mulSecret(e, n, r, t) {
    return this.shouldBlind(e, r) ? this.mulCTBlinded(e, n, t) : this.mulCT(e, n, t);
  }
  mulUnsafe(e, n, r) {
    if ((this.assertPoint(e), !ft(n))) throw Error('invalid scalar');
    let t = mr(e);
    if (t === 1 || n >= this.Point.Fn.ORDER) return In(this.Point, [e], [n], !0);
    let o = this.getWnafPrecomputes(t, e, this.bits, r);
    return this.wnafCachedCT(o, n).p;
  }
  setWindowSize(e, n) {
    (this.assertPoint(e), Ks(n, this.bits));
    let r = Math.ceil((this.bits + Do) / n) + 1;
    (js(r * 2 ** (n - 1), this.Point.Fp.BYTES), Yo.set(e, n), this.wnafPrecomputes.delete(e));
  }
  hasWindowSize(e) {
    return mr(e) !== 1;
  }
}
function In(e, n, r, t = !1) {
  if (
    (Rt(e),
    Vo(n, e),
    Re(t, 'allowOversized'),
    Hs(r, e.Fn, t ? e.Fn.ORDER ** Fs : void 0),
    n.length !== r.length)
  )
    throw Error('arrays of points and scalars must have equal length');
  let o = n.map((f) => Vs(f, 4)),
    i = r.map((f) => Ys(f, 4));
  return zs(e.ZERO, o, i);
}
function jo(e, n, r) {
  if (n) {
    if (n.ORDER !== e) throw Error('Field.ORDER must match order: Fp == p, Fn == n');
    return (Lt(n), n);
  } else return _n(e, { isLE: r });
}
function $o(e, n, r = {}, t) {
  if (e !== 'weierstrass' && e !== 'edwards')
    throw Error('expected curve type "weierstrass" or "edwards"');
  if (t === void 0) t = e === 'edwards';
  if (!n || typeof n !== 'object') throw Error(`expected valid ${e} CURVE object`);
  He(r);
  let o = e === 'weierstrass' ? 'b' : 'd',
    i = {};
  for (let c of ['p', 'n', 'h', 'Gx', 'Gy', 'a', o]) {
    let l = we(n, c);
    if (l !== void 0) i[c] = l;
  }
  for (let c of ['p', 'n', 'h']) {
    let l = i[c];
    if (!(ft(l) && l !== xr)) throw Error(`CURVE.${c} must be positive bigint`);
  }
  let f = jo(i.p, we(r, 'Fp'), t),
    s = jo(i.n, we(r, 'Fn'), t);
  for (let c of ['Gx', 'Gy', 'a', o])
    if (!f.isValid(i[c])) throw Error(`CURVE.${c} must be valid field element of CURVE.Fp`);
  return ((n = Object.freeze({ ...n, ...i })), { CURVE: n, Fp: f, Fn: s });
}
function zo(e, n) {
  return function (t) {
    let o = e(t);
    return { secretKey: o, publicKey: n(o) };
  };
}
class Sr {
  oHash;
  iHash;
  blockLen;
  outputLen;
  canXOF = !1;
  finished = !1;
  destroyed = !1;
  constructor(e, n) {
    if (
      (Ze(e),
      ne(n, void 0, 'key'),
      (this.iHash = e.create()),
      typeof this.iHash.update !== 'function')
    )
      throw Error('expected Hash instance');
    ((this.blockLen = this.iHash.blockLen), (this.outputLen = this.iHash.outputLen));
    let r = this.blockLen,
      t = new Uint8Array(r),
      o,
      i;
    try {
      if (n.length > r) {
        let f = e.create();
        try {
          ((o = new Uint8Array(it(f.outputLen))), f.update(n).digestInto(o));
        } finally {
          f.destroy();
        }
      }
      t.set(o ?? n);
      for (let f = 0; f < t.length; f++) t[f] ^= 54;
      (this.iHash.update(t), (this.oHash = i = e.create()));
      for (let f = 0; f < t.length; f++) t[f] ^= 106;
      i.update(t);
    } catch (f) {
      throw (this.iHash.destroy(), i?.destroy(), f);
    } finally {
      if ((ce(t), o)) ce(o);
    }
  }
  update(e) {
    return (_e(this), this.iHash.update(e), this);
  }
  digestInto(e) {
    (_e(this), We(e, this), (this.finished = !0));
    let n = e.subarray(0, this.outputLen);
    (this.iHash.digestInto(n), this.oHash.update(n), this.oHash.digestInto(n), this.destroy());
  }
  digest() {
    return (_e(this), bn(this));
  }
  _cloneInto(e) {
    let n = e;
    e ||= Object.create(Object.getPrototypeOf(this), {});
    let {
      oHash: r,
      iHash: t,
      finished: o,
      destroyed: i,
      blockLen: f,
      outputLen: s,
      canXOF: c,
    } = this;
    return (
      (e = e),
      (e.finished = o),
      (e.destroyed = i),
      (e.blockLen = f),
      (e.outputLen = s),
      (e.canXOF = c),
      (e.oHash = r._cloneInto(n?.oHash)),
      (e.iHash = t._cloneInto(n?.iHash)),
      e
    );
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    ((this.destroyed = !0), this.oHash.destroy(), this.iHash.destroy());
  }
}
var Gt = (() => {
  let e = (n, r, t) => fr(new Sr(n, r), t);
  return ((e.create = (n, r) => new Sr(n, r)), e);
})();
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var qs = BigInt(0);
class qo extends Error {
  constructor(e = '') {
    super(e);
  }
}
var Qe = {
    Err: qo,
    _tlv: {
      encode: (e, n) => {
        let { Err: r } = Qe;
        if ((Vt(e, 'tag'), e < 0 || e > 255)) throw new r('tlv.encode: wrong tag');
        if ((So(n, 'data'), n.length & 1)) throw new r('tlv.encode: unpadded data');
        let t = n.length / 2,
          o = Yt(t);
        if ((o.length / 2) & 128) throw new r('tlv.encode: long form length too big');
        let i = t > 127 ? Yt((o.length / 2) | 128) : '';
        return Yt(e) + i + o + n;
      },
      decode(e, n) {
        let { Err: r } = Qe;
        n = Ee(n, void 0, 'DER data');
        let t = 0;
        if (e < 0 || e > 255) throw new r('tlv.decode: wrong tag');
        if (n.length < 2 || n[t++] !== e) throw new r('tlv.decode: wrong tlv');
        let o = n[t++],
          i = !!(o & 128),
          f = 0;
        if (!i) f = o;
        else {
          let c = o & 127;
          if (!c) throw new r('tlv.decode(long): indefinite length not supported');
          if (c > 4) throw new r('tlv.decode(long): byte length is too big');
          let l = n.subarray(t, t + c);
          if (l.length !== c) throw new r('tlv.decode: length bytes not complete');
          if (l[0] === 0) throw new r('tlv.decode(long): zero leftmost byte');
          for (let u of l) f = (f << 8) | u;
          if (((t += c), f < 128)) throw new r('tlv.decode(long): not minimal encoding');
        }
        let s = n.subarray(t, t + f);
        if (s.length !== f) throw new r('tlv.decode: wrong value length');
        return { v: s, l: n.subarray(t + f) };
      },
    },
    _int: {
      encode(e) {
        let { Err: n } = Qe;
        if ((An(e), e < qs)) throw new n('integer: negative integers are not allowed');
        let r = Yt(e);
        if (Number.parseInt(r[0], 16) & 8) r = '00' + r;
        if (r.length & 1) throw new n('unexpected DER parsing assertion: unpadded hex');
        return r;
      },
      decode(e) {
        let { Err: n } = Qe;
        if (e.length < 1) throw new n('invalid signature integer: empty');
        if (e[0] & 128) throw new n('invalid signature integer: negative');
        if (e.length > 1 && e[0] === 0 && !(e[1] & 128))
          throw new n('invalid signature integer: unnecessary leading zero');
        return je(e);
      },
    },
    toSig(e, n) {
      let { Err: r, _int: t, _tlv: o } = Qe;
      if (n !== void 0) {
        if ((ct(n, 'maxScalarBytes'), n < 1))
          throw new r('invalid signature: maxScalarBytes must be positive');
      }
      let i = Ee(e, void 0, 'signature'),
        { v: f, l: s } = o.decode(48, i);
      if (s.length) throw new r('invalid signature: left bytes after parsing');
      let { v: c, l } = o.decode(2, f),
        { v: u, l: d } = o.decode(2, l);
      if (d.length) throw new r('invalid signature: left bytes after parsing');
      if (n !== void 0 && (c.length > n || u.length > n))
        throw new r('invalid signature: integer too large');
      return { r: t.decode(c), s: t.decode(u) };
    },
    hexFromSig(e) {
      let { _tlv: n, _int: r } = Qe;
      He(e, { r: 'bigint', s: 'bigint' }, {}, 'sig');
      let t = n.encode(2, r.encode(e.r)),
        o = n.encode(2, r.encode(e.s)),
        i = t + o;
      return n.encode(48, i);
    },
  },
  Tn = (() => (Object.freeze(Qe._tlv), Object.freeze(Qe._int), Object.freeze(Qe)))();
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var Go = (e, n) =>
  (e + (e >= 0 ? n : -n) / Xo) / n;
function Gs(e, n, r) {
  ur('scalar', e, Je, r);
  let [[t, o], [i, f]] = n,
    s = Go(f * e, r),
    c = Go(-o * e, r),
    l = e - s * t - c * i,
    u = -s * o - c * f,
    d = l < Je,
    b = u < Je;
  if (d) l = -l;
  if (b) u = -u;
  let w = zt(Math.ceil(Ot(r) / 2)) + bt;
  if (l < Je || l >= w || u < Je || u >= w) throw Error('splitScalar (endomorphism): failed for k');
  return { k1neg: d, k1: l, k2neg: b, k2: u };
}
function Br(e) {
  if (typeof e !== 'string')
    throw TypeError('Signature format must be a string, got type=' + typeof e);
  if (!['compact', 'recovered', 'der'].includes(e))
    throw RangeError('Signature format must be "compact", "recovered", or "der"');
  return e;
}
function _r(e, n) {
  He(e);
  let r = {};
  for (let t of Object.keys(n)) {
    let o = we(e, t);
    r[t] = o === void 0 ? n[t] : o;
  }
  if ((Re(r.lowS, 'lowS'), Re(r.prehash, 'prehash'), r.format !== void 0)) Br(r.format);
  return r;
}
var Je = BigInt(0),
  bt = BigInt(1),
  Xo = BigInt(2),
  On = BigInt(3),
  Xs = BigInt(4);
function Zo(e, n = {}) {
  let r = $o('weierstrass', e, n),
    { Fp: t, Fn: o, CURVE: i } = r,
    { h: f, n: s } = i;
  He(
    n,
    {},
    {
      allowInfinityPoint: 'boolean',
      clearCofactor: 'function',
      isTorsionFree: 'function',
      fromBytes: 'function',
      toBytes: 'function',
      endo: 'object',
      randomBytes: 'function',
    },
  );
  let c = we(n, 'endo'),
    l = we(n, 'allowInfinityPoint'),
    u = we(n, 'clearCofactor'),
    d = we(n, 'isTorsionFree'),
    b = we(n, 'fromBytes'),
    w = we(n, 'toBytes'),
    _ = we(n, 'randomBytes') ?? En,
    T;
  if (c) {
    let a = we(c, 'beta'),
      y = we(c, 'basises');
    if (!t.is0(i.a) || typeof a !== 'bigint' || !Array.isArray(y))
      throw Error('invalid endo: expected "beta": bigint and "basises": array');
    T = { beta: a, basises: y.map((L) => [...L]) };
  }
  let O = Qo(t, o);
  function B() {
    if (!t.isOdd) throw Error('compression is not supported: Field does not have .isOdd()');
  }
  function U(a, y, L) {
    if (y.is0()) {
      if (!l) throw RangeError('bad point: ZERO');
      return Uint8Array.of(0);
    }
    let { x: F, y: Y } = y.toAffine(),
      z = t.toBytes(F);
    if ((Re(L, 'isCompressed'), L)) {
      B();
      let G = !t.isOdd(Y);
      return Ke(Wo(G), z);
    } else return Ke(Uint8Array.of(4), z, t.toBytes(Y));
  }
  function I(a) {
    Ee(a, void 0, 'Point');
    let { publicKey: y, publicKeyUncompressed: L } = O,
      F = a.length,
      Y = a[0],
      z = a.subarray(1);
    if (l && F === 1 && Y === 0) return { x: t.ZERO, y: t.ZERO };
    if (F === y && (Y === 2 || Y === 3)) {
      let G = t.fromBytes(z);
      if (!t.isValid(G)) throw RangeError('bad point: is not on curve, wrong x');
      let W = A(G),
        X;
      try {
        X = t.sqrt(W);
      } catch (fe) {
        let ae = fe instanceof Error ? ': ' + fe.message : '';
        throw RangeError('bad point: is not on curve, sqrt error' + ae);
      }
      if (t.is0(X)) throw RangeError('bad point: y=0');
      B();
      let ee = t.isOdd(X);
      if (((Y & 1) === 1) !== ee) X = t.neg(X);
      return { x: G, y: X };
    } else if (F === L && Y === 4) {
      let G = t.BYTES,
        W = t.fromBytes(z.subarray(0, G)),
        X = t.fromBytes(z.subarray(G, G * 2));
      if (!x(W, X)) throw RangeError('bad point: is not on curve');
      if (t.is0(X)) throw RangeError('bad point: y=0');
      return { x: W, y: X };
    } else
      throw RangeError(`bad point: got length ${F}, expected compressed=${y} or uncompressed=${L}`);
  }
  let P = w === void 0 ? U : w,
    v = b === void 0 ? I : b,
    R = t.mul(i.b, On),
    M = t.is0(i.a) ? (a) => t.ZERO : (a) => t.mul(i.a, a),
    S = t.eql(i.a, t.neg(t.mul(t.ONE, On))),
    g = i.b;
  function A(a) {
    let y = t.sqr(a),
      L = t.mul(y, a);
    return t.add(t.add(L, t.mul(a, i.a)), i.b);
  }
  function x(a, y) {
    let L = t.sqr(y),
      F = A(a);
    return t.eql(L, F);
  }
  if (!x(i.Gx, i.Gy)) throw Error('bad curve params: generator point');
  let E = t.mul(t.pow(i.a, On), Xs),
    D = t.mul(t.sqr(i.b), BigInt(27));
  if (t.is0(t.add(E, D))) throw Error('bad curve params: a or b');
  function k(a, y, L = !1) {
    if (!t.isValid(y) || (L && t.is0(y))) throw RangeError(`bad point coordinate ${a}`);
    return typeof y === 'object' && y !== null ? t.create(y) : y;
  }
  function h(a) {
    if (!(a instanceof N)) throw Error('Weierstrass Point expected');
  }
  function m(a) {
    if (!T || !T.basises) throw Error('no endo');
    return Gs(a, T.basises, o.ORDER);
  }
  function j(a, y, L, F) {
    if (!o.isValid(F)) throw RangeError('invalid scalar: out of range');
    if (T) {
      let { k1neg: Y, k1: z, k2neg: G, k2: W } = m(F),
        X = new N(t.mul(L.X, T.beta), L.Y, L.Z);
      (a.push(Y ? L.negate() : L, G ? X.negate() : X), y.push(z, W));
    } else (a.push(L), y.push(F));
  }
  let H = new WeakSet();
  class N {
    static BASE = new N(i.Gx, i.Gy, t.ONE);
    static ZERO = new N(t.ZERO, t.ONE, t.ZERO);
    static Fp = t;
    static Fn = o;
    X;
    Y;
    Z;
    constructor(a, y, L) {
      ((this.X = k('x', a)), (this.Y = k('y', y, !0)), (this.Z = k('z', L)), Object.freeze(this));
    }
    static CURVE() {
      return i;
    }
    static fromAffine(a) {
      let { x: y, y: L } = a || {};
      if (!a || !t.isValid(y) || !t.isValid(L)) throw Error('invalid affine point');
      if (a instanceof N) throw Error('projective point not allowed');
      if (t.is0(y) && t.is0(L)) return N.ZERO;
      return new N(y, L, t.ONE);
    }
    static fromBytes(a) {
      let y = N.fromAffine(v(Ee(a, void 0, 'point')));
      return (y.assertValidity(), y);
    }
    static fromHex(a) {
      return N.fromBytes(xn(a));
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(a = 6, y = !0) {
      if ((Re(y, 'isLazy'), p.setWindowSize(this, a), !y)) this.multiply(On);
      return this;
    }
    assertValidity() {
      let a = this;
      if (a.is0()) {
        if (l && t.is0(a.X) && t.is0(a.Z)) return;
        throw RangeError('bad point: ZERO');
      }
      if (H.has(a)) return;
      let { X: y, Y: L, Z: F } = a,
        Y = t.sqr(F),
        z = t.mul(t.sqr(L), F),
        G = t.mul(t.sqr(y), y),
        W = t.add(t.add(G, M(t.mul(y, Y))), t.mul(i.b, t.mul(Y, F)));
      if (!t.eql(z, W)) throw RangeError('bad point: equation left != right');
      if (!a.isTorsionFree()) throw RangeError('bad point: not in prime-order subgroup');
      H.add(a);
    }
    hasEvenY() {
      let { y: a } = this.toAffine();
      if (!t.isOdd) throw Error("Field doesn't support isOdd");
      return !t.isOdd(a);
    }
    equals(a) {
      h(a);
      let { X: y, Y: L, Z: F } = this,
        { X: Y, Y: z, Z: G } = a,
        W = t.eql(t.mul(y, G), t.mul(Y, F)),
        X = t.eql(t.mul(L, G), t.mul(z, F));
      return W && X;
    }
    negate() {
      return new N(this.X, t.neg(this.Y), this.Z);
    }
    double() {
      let { X: a, Y: y, Z: L } = this;
      if (S) {
        let J = t.sqr(a),
          fe = t.sqr(y),
          ae = t.sqr(L),
          le = t.mul(a, y);
        le = t.addN(le, le);
        let Z = t.mul(a, L);
        Z = t.addN(Z, Z);
        let oe = t.mul(g, ae);
        oe = t.subN(oe, Z);
        let se = t.addN(oe, oe);
        return (
          (oe = t.addN(se, oe)),
          (se = t.subN(fe, oe)),
          (oe = t.addN(fe, oe)),
          (oe = t.mul(se, oe)),
          (se = t.mul(se, le)),
          (le = t.addN(ae, ae)),
          (ae = t.addN(ae, le)),
          (Z = t.mul(g, Z)),
          (Z = t.subN(Z, ae)),
          (Z = t.subN(Z, J)),
          (le = t.addN(Z, Z)),
          (Z = t.addN(Z, le)),
          (le = t.addN(J, J)),
          (J = t.addN(le, J)),
          (J = t.subN(J, ae)),
          (J = t.mul(J, Z)),
          (oe = t.add(oe, J)),
          (J = t.mul(y, L)),
          (J = t.addN(J, J)),
          (Z = t.mul(J, Z)),
          (se = t.sub(se, Z)),
          (Z = t.mul(J, fe)),
          (Z = t.add(Z, Z)),
          (Z = t.add(Z, Z)),
          new N(se, oe, Z)
        );
      }
      let { ZERO: F, ZERO: Y, ZERO: z } = t,
        G = t.mul(a, a),
        W = t.mul(y, y),
        X = t.mul(L, L),
        ee = t.mul(a, y);
      return (
        (ee = t.add(ee, ee)),
        (z = t.mul(a, L)),
        (z = t.add(z, z)),
        (F = M(z)),
        (Y = t.mul(R, X)),
        (Y = t.add(F, Y)),
        (F = t.sub(W, Y)),
        (Y = t.add(W, Y)),
        (Y = t.mul(F, Y)),
        (F = t.mul(ee, F)),
        (z = t.mul(R, z)),
        (X = M(X)),
        (ee = t.sub(G, X)),
        (ee = M(ee)),
        (ee = t.add(ee, z)),
        (z = t.add(G, G)),
        (G = t.add(z, G)),
        (G = t.add(G, X)),
        (G = t.mul(G, ee)),
        (Y = t.add(Y, G)),
        (X = t.mul(y, L)),
        (X = t.add(X, X)),
        (G = t.mul(X, ee)),
        (F = t.sub(F, G)),
        (z = t.mul(X, W)),
        (z = t.add(z, z)),
        (z = t.add(z, z)),
        new N(F, Y, z)
      );
    }
    add(a) {
      h(a);
      let { X: y, Y: L, Z: F } = this,
        { X: Y, Y: z, Z: G } = a;
      if (S) {
        let se = t.mul(y, Y),
          ue = t.mul(L, z),
          Se = t.mul(F, G),
          De = t.addN(y, L),
          xe = t.addN(Y, z);
        ((De = t.mul(De, xe)), (xe = t.addN(se, ue)), (De = t.subN(De, xe)), (xe = t.addN(L, F)));
        let pe = t.addN(z, G);
        ((xe = t.mul(xe, pe)), (pe = t.addN(ue, Se)), (xe = t.subN(xe, pe)), (pe = t.addN(y, F)));
        let ye = t.addN(Y, G);
        ((pe = t.mul(pe, ye)), (ye = t.addN(se, Se)), (ye = t.subN(pe, ye)));
        let Oe = t.mul(g, Se);
        return (
          (pe = t.subN(ye, Oe)),
          (Oe = t.addN(pe, pe)),
          (pe = t.addN(pe, Oe)),
          (Oe = t.subN(ue, pe)),
          (pe = t.addN(ue, pe)),
          (ye = t.mul(g, ye)),
          (ue = t.addN(Se, Se)),
          (Se = t.addN(ue, Se)),
          (ye = t.subN(ye, Se)),
          (ye = t.subN(ye, se)),
          (ue = t.addN(ye, ye)),
          (ye = t.addN(ue, ye)),
          (ue = t.addN(se, se)),
          (se = t.addN(ue, se)),
          (se = t.subN(se, Se)),
          (ue = t.mul(xe, ye)),
          (Se = t.mul(se, ye)),
          (ye = t.mul(pe, Oe)),
          (ye = t.add(ye, Se)),
          (pe = t.mul(De, pe)),
          (pe = t.sub(pe, ue)),
          (Oe = t.mul(xe, Oe)),
          (ue = t.mul(De, se)),
          (Oe = t.add(Oe, ue)),
          new N(pe, ye, Oe)
        );
      }
      let { ZERO: W, ZERO: X, ZERO: ee } = t,
        J = t.mul(y, Y),
        fe = t.mul(L, z),
        ae = t.mul(F, G),
        le = t.add(y, L),
        Z = t.add(Y, z);
      ((le = t.mul(le, Z)), (Z = t.add(J, fe)), (le = t.sub(le, Z)), (Z = t.add(y, F)));
      let oe = t.add(Y, G);
      return (
        (Z = t.mul(Z, oe)),
        (oe = t.add(J, ae)),
        (Z = t.sub(Z, oe)),
        (oe = t.add(L, F)),
        (W = t.add(z, G)),
        (oe = t.mul(oe, W)),
        (W = t.add(fe, ae)),
        (oe = t.sub(oe, W)),
        (ee = M(Z)),
        (W = t.mul(R, ae)),
        (ee = t.add(W, ee)),
        (W = t.sub(fe, ee)),
        (ee = t.add(fe, ee)),
        (X = t.mul(W, ee)),
        (fe = t.add(J, J)),
        (fe = t.add(fe, J)),
        (ae = M(ae)),
        (Z = t.mul(R, Z)),
        (fe = t.add(fe, ae)),
        (ae = t.sub(J, ae)),
        (ae = M(ae)),
        (Z = t.add(Z, ae)),
        (J = t.mul(fe, Z)),
        (X = t.add(X, J)),
        (J = t.mul(oe, Z)),
        (W = t.mul(le, W)),
        (W = t.sub(W, J)),
        (J = t.mul(le, fe)),
        (ee = t.mul(oe, ee)),
        (ee = t.add(ee, J)),
        new N(W, X, ee)
      );
    }
    subtract(a) {
      return (h(a), this.add(a.negate()));
    }
    is0() {
      return this.equals(N.ZERO);
    }
    multiply(a) {
      if (!o.isValidNot0(a)) throw RangeError('invalid scalar: out of range');
      let { p: y, f: L } = p.mulSecret(this, a, f, V);
      return V([y, L])[0];
    }
    multiplyUnsafe(a) {
      let y = this,
        L = a;
      if (!o.isValid(L)) throw RangeError('invalid scalar: out of range');
      if (L === Je || y.is0()) return N.ZERO;
      if (L === bt) return y;
      if (p.hasWindowSize(this)) return p.mulUnsafe(y, L, V);
      let F = [],
        Y = [];
      return (j(F, Y, y, L), In(N, F, Y));
    }
    mulAddUnsafe(a, y, L) {
      h(y);
      let F = [],
        Y = [];
      return (j(F, Y, this, a), j(F, Y, y, L), In(N, F, Y));
    }
    toAffine(a) {
      let y = this,
        L = a;
      if (L != null && !t.isValid(L)) throw RangeError('"invertedZ" expected valid field element');
      let { X: F, Y, Z: z } = y;
      if (t.eql(z, t.ONE)) return { x: F, y: Y };
      let G = y.is0();
      if (L == null) L = G ? t.ONE : t.inv(z);
      let W = t.mul(F, L),
        X = t.mul(Y, L),
        ee = t.mul(z, L);
      if (G) return { x: t.ZERO, y: t.ZERO };
      if (!t.eql(ee, t.ONE)) throw Error('invZ was invalid');
      return { x: W, y: X };
    }
    isTorsionFree() {
      if (f === bt) return !0;
      if (d) return d(N, this);
      return p.mulUnsafe(this, s).is0();
    }
    clearCofactor() {
      if (f === bt) return this;
      if (u) return u(N, this);
      return f < o.ORDER ? this.multiplyUnsafe(f) : p.mulUnsafe(this, f, V);
    }
    isSmallOrder() {
      if (f === bt) return this.is0();
      return this.clearCofactor().is0();
    }
    toBytes(a = !0) {
      return (Re(a, 'isCompressed'), this.assertValidity(), P(N, this, a));
    }
    toHex(a = !0) {
      return cr(this.toBytes(a));
    }
    toString() {
      return `<Point ${this.is0() ? 'ZERO' : this.toHex()}>`;
    }
  }
  let V = (a) => Ho(N, a),
    p = new Ar(N, _);
  if (p.bits >= 6) N.BASE.precompute(6);
  return (Object.freeze(N.prototype), Object.freeze(N), N);
}
function Wo(e) {
  return Uint8Array.of(e ? 2 : 3);
}
function Qo(e, n) {
  return {
    secretKey: n.BYTES,
    publicKey: 1 + e.BYTES,
    publicKeyUncompressed: 1 + 2 * e.BYTES,
    publicKeyHasPrefix: !0,
    signature: 2 * n.BYTES,
  };
}
function Zs(e, n = {}) {
  (Rt(e), He(n, {}, { randomBytes: 'function' }));
  let { Fn: r } = e,
    t = we(n, 'randomBytes') ?? En,
    o = Object.assign(Qo(e.Fp, r), { seed: Math.max(Bn(r.ORDER), 16) });
  function i(w) {
    try {
      let _ = r.fromBytes(w);
      return r.isValidNot0(_);
    } catch (_) {
      return !1;
    }
  }
  function f(w, _) {
    let { publicKey: T, publicKeyUncompressed: O } = o;
    if (_ !== void 0) Re(_, 'isCompressed');
    try {
      let B = w.length;
      if (_ === !0 && B !== T) return !1;
      if (_ === !1 && B !== O) return !1;
      return !e.fromBytes(w).is0();
    } catch (B) {
      return !1;
    }
  }
  function s(w) {
    return ((w = w === void 0 ? t(o.seed) : w), wr(Ee(w, o.seed, 'seed'), r.ORDER));
  }
  function c(w, _ = !0) {
    return e.BASE.multiply(r.fromBytes(w)).toBytes(_);
  }
  function l(w) {
    let { secretKey: _, publicKey: T, publicKeyUncompressed: O } = o,
      B = r._lengths;
    if (!Tt(w)) return;
    let U = Ee(w, void 0, 'key').length,
      I = U === T || U === O,
      P = U === _ || !!B?.includes(U);
    if (I && P) return;
    return I;
  }
  function u(w, _, T = !0) {
    if (l(w) === !0) throw Error('first arg must be private key');
    if (l(_) === !1) throw Error('second arg must be public key');
    let O = r.fromBytes(w),
      B = e.fromBytes(_);
    if (B.is0()) throw Error('invalid public key: point at infinity');
    return B.multiply(O).toBytes(T);
  }
  let d = { isValidSecretKey: i, isValidPublicKey: f, randomSecretKey: s },
    b = zo(s, c);
  return (
    Object.freeze(d),
    Object.freeze(o),
    Object.freeze({
      getPublicKey: c,
      getSharedSecret: u,
      keygen: b,
      Point: e,
      utils: d,
      lengths: o,
    })
  );
}
function Jo(e, n, r = {}) {
  Rt(e);
  let t = n;
  (Ze(t),
    He(
      r,
      {},
      {
        hmac: 'function',
        lowS: 'boolean',
        randomBytes: 'function',
        bits2int: 'function',
        bits2int_modN: 'function',
      },
    ));
  let o = Object.create(null);
  for (let a of ['hmac', 'lowS', 'randomBytes', 'bits2int', 'bits2int_modN']) {
    let y = we(r, a);
    if (y !== void 0) o[a] = y;
  }
  let i = o.randomBytes === void 0 ? En : o.randomBytes,
    f = o.hmac === void 0 ? (a, y) => Gt(t, a, y) : o.hmac,
    { Fp: s, Fn: c } = e,
    { ORDER: l, BITS: u } = c,
    d = Bn(l),
    b = Er(i, d),
    { keygen: w, getPublicKey: _, getSharedSecret: T, utils: O, lengths: B } = Zs(e, o),
    U = {
      prehash: !0,
      lowS: typeof o.lowS === 'boolean' ? o.lowS : !0,
      format: 'compact',
      extraEntropy: !1,
    },
    I = l * Xo + bt < s.ORDER;
  function P(a) {
    let y = l >> bt;
    return a > y;
  }
  function v(a, y) {
    if (!c.isValidNot0(y)) throw Error(`invalid signature ${a}: out of range 1..Point.Fn.ORDER`);
    return y;
  }
  function R() {
    if (!s.isOdd) throw Error("Field doesn't support isOdd");
  }
  function M(a, y, L) {
    return (R(), (a === L ? 0 : 2) | Number(s.isOdd(y)));
  }
  function S() {
    if (I) throw Error('"recovered" sig type is not supported for cofactor >2 curves');
  }
  function g(a, y) {
    Br(y);
    let L = B.signature,
      F = y === 'compact' ? L : y === 'recovered' ? L + 1 : void 0;
    return Ee(a, F);
  }
  class A {
    r;
    s;
    recovery;
    constructor(a, y, L) {
      if (((this.r = v('r', a)), (this.s = v('s', y)), L != null)) {
        if ((S(), ![0, 1, 2, 3].includes(L))) throw Error('invalid recovery id');
        this.recovery = L;
      }
      Object.freeze(this);
    }
    static fromBytes(a, y = U.format) {
      g(a, y);
      let L;
      if (y === 'der') {
        if (a.length > 2 * c.BYTES + 16)
          throw new Tn.Err('invalid signature: DER signature too long');
        let { r: G, s: W } = Tn.toSig(Ee(a), c.BYTES + 1);
        return new A(G, W);
      }
      if (y === 'recovered') ((L = a[0]), (y = 'compact'), (a = a.subarray(1)));
      let F = B.signature / 2,
        Y = a.subarray(0, F),
        z = a.subarray(F, F * 2);
      return new A(c.fromBytes(Y), c.fromBytes(z), L);
    }
    static fromHex(a, y) {
      return this.fromBytes(xn(a), y);
    }
    assertRecovery() {
      let { recovery: a } = this;
      if (a == null) throw Error('invalid recovery id: must be present');
      return a;
    }
    addRecoveryBit(a) {
      return new A(this.r, this.s, a);
    }
    recoverPublicKey(a) {
      let { r: y, s: L } = this,
        F = this.assertRecovery(),
        Y = F === 2 || F === 3 ? y + l : y;
      if (!s.isValid(Y)) throw Error('invalid recovery id: sig.r+curve.n != R.x');
      let z = s.toBytes(Y),
        G = e.fromBytes(Ke(Wo((F & 1) === 0), z)),
        W = c.inv(Y),
        X = E(Ee(a, void 0, 'msgHash')),
        ee = c.create(-X * W),
        J = c.create(L * W),
        fe = e.BASE.mulAddUnsafe(ee, G, J);
      if (fe.is0()) throw Error('invalid recovery: point at infinify');
      return (fe.assertValidity(), fe);
    }
    hasHighS() {
      return P(this.s);
    }
    toBytes(a = U.format) {
      if ((Br(a), a === 'der')) return xn(Tn.hexFromSig(this));
      let { r: y, s: L } = this,
        F = c.toBytes(y),
        Y = c.toBytes(L);
      if (a === 'recovered') return (S(), Ke(Uint8Array.of(this.assertRecovery()), F, Y));
      return Ke(F, Y);
    }
    toHex(a) {
      return cr(this.toBytes(a));
    }
  }
  (Object.freeze(A.prototype), Object.freeze(A));
  let x =
      o.bits2int === void 0
        ? function (y) {
            if (y.length > 8192) throw Error('input is too large');
            let L = je(y),
              F = y.length * 8 - u;
            return F > 0 ? L >> BigInt(F) : L;
          }
        : o.bits2int,
    E =
      o.bits2int_modN === void 0
        ? function (y) {
            return c.create(x(y));
          }
        : o.bits2int_modN,
    D = zt(u);
  function k(a) {
    return (ur('num < 2^' + u, a, Je, D), c.toBytes(a));
  }
  function h(a, y) {
    return (Ee(a, void 0, 'message'), y ? Ee(t(a), void 0, 'prehashed message') : a);
  }
  function m(a, y, L) {
    let { lowS: F, prehash: Y, extraEntropy: z, format: G } = _r(L, U);
    a = h(a, Y);
    let W = E(a),
      X = c.fromBytes(y);
    if (!c.isValidNot0(X)) throw Error('invalid private key');
    let ee = [k(X), k(W)];
    if (z !== !1) {
      let le = z === !0 ? i(B.secretKey) : z;
      ee.push(Ee(le, void 0, 'extraEntropy'));
    }
    let J = Ke(...ee),
      fe = W;
    function ae(le) {
      let Z = x(le);
      if (!c.isValidNot0(Z)) return;
      let oe = e.BASE.multiply(Z).toAffine(),
        se = c.create(oe.x);
      if (se === Je) return;
      let ue;
      if (b !== void 0) {
        let xe = je(wr(b(d), l)),
          pe = c.inv(c.mul(xe, Z)),
          ye = c.mul(xe, fe),
          Oe = c.mul(xe, X);
        ue = c.create(pe * c.create(ye + Oe * se));
      } else {
        let xe = Po(Z, l);
        ue = c.create(xe * c.create(fe + se * X));
      }
      if (ue === Je) return;
      let Se = M(oe.x, oe.y, se),
        De = ue;
      if (F && P(ue)) ((De = c.neg(ue)), (Se ^= 1));
      return new A(se, De, I ? void 0 : Se);
    }
    return { seed: J, k2sig: ae, format: G };
  }
  function j(a, y, L = {}) {
    let { seed: F, k2sig: Y, format: z } = m(a, y, L);
    return Io(t.outputLen, c.BYTES, f)(F, Y).toBytes(z);
  }
  let H;
  function N() {
    if (H !== void 0) return H;
    let a = [],
      y = [
        [e.BASE, !0],
        [e.BASE, !1],
        [e.ZERO, !0],
      ];
    for (let [L, F] of y)
      try {
        let Y = L.toBytes(F).length;
        if (!a.includes(Y)) a.push(Y);
      } catch {}
    return (H = a);
  }
  function V(a, y, L, F = {}) {
    let { lowS: Y, prehash: z, format: G } = _r(F, U);
    L = Ee(L, void 0, 'publicKey');
    let W = N();
    if (!W.includes(L.length))
      throw RangeError(
        `"publicKey" expected Uint8Array of length ${W.join(' or ')}, got length=${L.length}`,
      );
    if (((y = h(y, z)), !Tt(a))) {
      let X = a instanceof A ? ', use sig.toBytes()' : '';
      throw TypeError('verify expects Uint8Array signature' + X);
    }
    g(a, G);
    try {
      let X = A.fromBytes(a, G),
        ee = e.fromBytes(L);
      if (ee.is0()) return !1;
      if (Y && X.hasHighS()) return !1;
      let { r: J, s: fe } = X,
        ae = E(y),
        le = c.inv(fe),
        Z = c.create(ae * le),
        oe = c.create(J * le),
        se = e.BASE.mulAddUnsafe(Z, ee, oe);
      if (se.is0()) return !1;
      let ue = se.toAffine();
      if (c.create(ue.x) !== J) return !1;
      if (G === 'recovered' && X.recovery !== M(ue.x, ue.y, J)) return !1;
      return !0;
    } catch (X) {
      return !1;
    }
  }
  function p(a, y, L = {}) {
    let { prehash: F } = _r(L, U);
    return ((y = h(y, F)), A.fromBytes(a, 'recovered').recoverPublicKey(y).toBytes());
  }
  return Object.freeze({
    keygen: w,
    getPublicKey: _,
    getSharedSecret: T,
    utils: O,
    lengths: B,
    Point: e,
    sign: j,
    verify: V,
    recoverPublicKey: p,
    Signature: A,
    hash: t,
  });
}
var Ws = (e) => (e / 4294967296) | 0,
  Qs = (e) => e >>> 0;
function ei(e, n, r, t) {
  let o = Ws(r),
    i = Qs(r);
  (e.setUint32(n, t ? i : o, t), e.setUint32(n + 4, t ? o : i, t));
}
class Ir {
  blockLen;
  outputLen;
  canXOF = !1;
  padOffset;
  isLE;
  buffer;
  view;
  finished = !1;
  length = 0;
  pos = 0;
  destroyed = !1;
  constructor(e, n, r, t) {
    (te(e, 'blockLen'),
      te(n, 'outputLen'),
      te(r, 'padOffset'),
      pn(t, 'isLE'),
      (this.blockLen = e),
      (this.outputLen = n),
      (this.padOffset = r),
      (this.isLE = t),
      (this.buffer = new Uint8Array(e)),
      (this.view = or(this.buffer)));
  }
  update(e) {
    (_e(this), ne(e));
    let { view: n, buffer: r, blockLen: t } = this,
      o = e.length,
      i = !1;
    for (let f = 0; f < o;) {
      let s = Math.min(t - this.pos, o - f);
      if (s === t) {
        if (o - f < 2 * t && e.byteLength - f >= t) {
          (r.set(o === t ? e : e.subarray(f, f + t)),
            this.process(n, 0),
            r.fill(0),
            (f += t),
            (i = !0));
          continue;
        }
        let c = or(e);
        for (; t <= o - f; f += t) this.process(c, f);
        i = !0;
        continue;
      }
      if (
        (r.set(f === 0 && s === o ? e : e.subarray(f, f + s), this.pos),
        (this.pos += s),
        (f += s),
        this.pos === t)
      )
        (this.process(n, 0), (this.pos = 0), (i = !0));
    }
    if (((this.length += e.length), i)) this.roundClean();
    return this;
  }
  digestInto(e) {
    (_e(this), We(e, this), (this.finished = !0));
    let { buffer: n, view: r, blockLen: t, isLE: o } = this,
      { pos: i } = this;
    if (((n[i++] = 128), n.fill(0, i), this.padOffset > t - i)) (this.process(r, 0), n.fill(0));
    (ei(r, t - 8, this.length * 8, o), this.process(r, 0), this.roundClean());
    let f = this.outputLen,
      s = f / 4,
      c = this.get();
    if (f % 4 || s > c.length) throw Error('invalid outputLen');
    for (let l = 0, u = 0; l < s; l++, u += 4) {
      let d = c[l];
      if (o) ((e[u] = d), (e[u + 1] = d >>> 8), (e[u + 2] = d >>> 16), (e[u + 3] = d >>> 24));
      else ((e[u] = d >>> 24), (e[u + 1] = d >>> 16), (e[u + 2] = d >>> 8), (e[u + 3] = d));
    }
  }
  digest() {
    let { buffer: e, outputLen: n } = this;
    this.digestInto(e);
    let r = e.slice(0, n);
    return (this.destroy(), r);
  }
  _cloneIntoMeta(e) {
    let { buffer: n, length: r, finished: t, destroyed: o, pos: i } = this;
    if (((e.destroyed = o), (e.finished = t), (e.length = r), (e.pos = i), i)) e.buffer.set(n);
    return e;
  }
  clone() {
    return this._cloneInto();
  }
}
var Tr = Uint32Array.from([
  3418070365, 3238371032, 1654270250, 914150663, 2438529370, 812702999, 355462360, 4144912697,
  1731405415, 4290775857, 2394180231, 1750603025, 3675008525, 1694076839, 1203062813, 3204075428,
]);
function Js(e, n, r) {
  ((e[n] = r >>> 24), (e[n + 1] = r >>> 16), (e[n + 2] = r >>> 8), (e[n + 3] = r));
}
var ti = (() => {
    let e = new Uint32Array(160),
      n = BigInt,
      r = n(2),
      t = n(3),
      o = n(4294967296);
    for (let i = 2, f = 0; f < 160; i++) {
      let s = 2;
      while (i % s) s++;
      if (s < i) continue;
      let c = n(i) << n(192),
        l = n(Math.ceil(Math.cbrt(i) * 1099511627776)) << n(24),
        u;
      do ((u = l), (l = (r * u + c / (u * u)) / t));
      while (l < u);
      ((e[f++] = Number(u / o)), (e[f++] = Number(u % o)));
    }
    return e;
  })(),
  Ln = new Uint32Array(16),
  Rn = new Uint32Array(16),
  ef = new Int32Array(16),
  Or = !1;
function ri(e, n, r) {
  let t = e[0] | 0,
    o = e[1] | 0,
    i = e[2] | 0,
    f = e[3] | 0,
    s = e[4] | 0,
    c = e[5] | 0,
    l = e[6] | 0,
    u = e[7] | 0,
    d = e[8] | 0,
    b = e[9] | 0,
    w = e[10] | 0,
    _ = e[11] | 0,
    T = e[12] | 0,
    O = e[13] | 0,
    B = e[14] | 0,
    U = e[15] | 0;
  for (let P = 0; P < 80; P++) {
    let v = P & 15;
    if (P >= 16) {
      let m = n[(v + 1) & 15],
        j = r[(v + 1) & 15],
        H = n[(v + 14) & 15],
        N = r[(v + 14) & 15],
        V = (m >>> 1) ^ (j << 31) ^ (m >>> 8) ^ (j << 24) ^ (m >>> 7),
        p = (m << 31) ^ (j >>> 1) ^ (m << 24) ^ (j >>> 8) ^ (m << 25) ^ (j >>> 7),
        a = (H >>> 19) ^ (N << 13) ^ (H << 3) ^ (N >>> 29) ^ (H >>> 6),
        y = (H << 13) ^ (N >>> 19) ^ (H >>> 29) ^ (N << 3) ^ (H << 26) ^ (N >>> 6),
        L = r[(v + 9) & 15] + r[v] + (p >>> 0) + (y >>> 0);
      ((n[v] = n[(v + 9) & 15] + n[v] + V + a + ((L / 4294967296) | 0)), (r[v] = L));
    }
    let R = (d >>> 14) ^ (b << 18) ^ (d >>> 18) ^ (b << 14) ^ (d << 23) ^ (b >>> 9),
      M = (d << 18) ^ (b >>> 14) ^ (d << 14) ^ (b >>> 18) ^ (d >>> 9) ^ (b << 23),
      S = (U >>> 0) + ti[2 * P + 1] + r[v] + ((O ^ (b & (_ ^ O))) >>> 0) + (M >>> 0),
      g = B + ti[2 * P] + n[v] + (T ^ (d & (w ^ T))) + R,
      A = (t >>> 28) ^ (o << 4) ^ (t << 30) ^ (o >>> 2) ^ (t << 25) ^ (o >>> 7),
      x = (t << 4) ^ (o >>> 28) ^ (t >>> 2) ^ (o << 30) ^ (t >>> 7) ^ (o << 25),
      E = (t & i) ^ (s & (t ^ i)),
      D = (o & f) ^ (c & (o ^ f));
    ((B = T), (U = O), (T = w), (O = _), (w = d), (_ = b));
    let k = (u >>> 0) + S;
    ((d = (l + g + ((k / 4294967296) | 0)) | 0),
      (b = k | 0),
      (l = s),
      (u = c),
      (s = i),
      (c = f),
      (i = t),
      (f = o));
    let h = S + (x >>> 0) + (D >>> 0);
    ((t = (g + A + E + ((h / 4294967296) | 0)) | 0), (o = h | 0));
  }
  let I = (e[1] >>> 0) + (o >>> 0);
  ((e[0] += t + ((I / 4294967296) | 0)),
    (e[1] = I),
    (I = (e[3] >>> 0) + (f >>> 0)),
    (e[2] += i + ((I / 4294967296) | 0)),
    (e[3] = I),
    (I = (e[5] >>> 0) + (c >>> 0)),
    (e[4] += s + ((I / 4294967296) | 0)),
    (e[5] = I),
    (I = (e[7] >>> 0) + (u >>> 0)),
    (e[6] += l + ((I / 4294967296) | 0)),
    (e[7] = I),
    (I = (e[9] >>> 0) + (b >>> 0)),
    (e[8] += d + ((I / 4294967296) | 0)),
    (e[9] = I),
    (I = (e[11] >>> 0) + (_ >>> 0)),
    (e[10] += w + ((I / 4294967296) | 0)),
    (e[11] = I),
    (I = (e[13] >>> 0) + (O >>> 0)),
    (e[12] += T + ((I / 4294967296) | 0)),
    (e[13] = I),
    (I = (e[15] >>> 0) + (U >>> 0)),
    (e[14] += B + ((I / 4294967296) | 0)),
    (e[15] = I));
}
function ni(e, n, r) {
  if (r + 4 <= n) return (e[r] << 24) | (e[r + 1] << 16) | (e[r + 2] << 8) | e[r + 3];
  let t = 0;
  for (let o = 0; o < 4 && r + o <= n; o++) t |= (r + o < n ? e[r + o] : 128) << (24 - 8 * o);
  return t;
}
function tf(e, n, r, t, o, i, f) {
  o.set(r);
  let s = n < 112 ? 128 : 256;
  for (let l = 0; l < s; l += 128) {
    for (let u = 0; u < 16; u++) ((i[u] = ni(e, n, l + u * 8)), (f[u] = ni(e, n, l + u * 8 + 4)));
    if (l + 128 === s) f[15] = n * 8;
    ri(o, i, f);
  }
  let c = new Uint8Array(t);
  for (let l = 0; l < t; l += 4) Js(c, l, o[l >>> 2]);
  return c;
}
function nf(e, n, r, t) {
  let o = !Or,
    i = o ? ef : new Int32Array(16),
    f = o ? Ln : new Uint32Array(16),
    s = o ? Rn : new Uint32Array(16);
  if (o) Or = !0;
  try {
    return tf(e, n, r, t, i, f, s);
  } finally {
    if ((ce(i, f, s), o)) Or = !1;
  }
}
function rf(e, n) {
  let r = e.outputLen;
  return jt(e, 239, (t, o) => nf(t, o, n, r));
}
class oi extends Ir {
  S;
  constructor(e, n) {
    super(128, e, 16, !1);
    this.S = new Int32Array(n);
  }
  get() {
    return this.S;
  }
  _cloneInto(e) {
    return ((e ||= new this.constructor()).S.set(this.S), this._cloneIntoMeta(e));
  }
  process(e, n) {
    for (let r = 0; r < 16; r++, n += 8) ((Ln[r] = e.getUint32(n)), (Rn[r] = e.getUint32(n + 4)));
    ri(this.S, Ln, Rn);
  }
  roundClean() {
    ce(Ln, Rn);
  }
  destroy() {
    ((this.destroyed = !0), ce(this.buffer, this.S));
  }
}
class ii extends oi {
  constructor() {
    super(48, Tr);
  }
}
var wt = rf(
  It(() => new ii(), Ht(2)),
  Tr,
);
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var of = (() => ({
  p: BigInt(
    '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff',
  ),
  n: BigInt(
    '0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973',
  ),
  h: BigInt(1),
  a: BigInt(
    '0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc',
  ),
  b: BigInt(
    '0xb3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef',
  ),
  Gx: BigInt(
    '0xaa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7',
  ),
  Gy: BigInt(
    '0x3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f',
  ),
}))();
var sf = Zo(of),
  si = Jo(sf, wt);
var Xt = Uint8Array.of(0),
  ff = Uint8Array.of();
function cf(e, n, r, t = 32, o) {
  (Ze(e), te(t, 'length'), ne(n, void 0, 'prk'));
  let i = e.outputLen;
  if (n.length < i) throw Error('"prk" must be at least HashLen octets');
  if (t > 255 * i) throw Error('Length must be <= 255*HashLen');
  let f = Math.ceil(t / i);
  if (r === void 0) r = ff;
  else ne(r, void 0, 'info');
  if (!f) {
    if (o) ce(n);
    return new Uint8Array();
  }
  let s = o && f === 1 ? n : new Uint8Array(f * i),
    { iHash: c, oHash: l } = Gt.create(e, n),
    u = o ? n : new Uint8Array(i),
    d = f > 1 ? o?.iHash || e.create() : void 0;
  for (let w = 0; w < f - 1; w++) {
    Xt[0] = w + 1;
    let _ = c._cloneInto(d);
    if (w) _.update(u);
    (_.update(r).update(Xt).digestInto(u),
      l._cloneInto(d).update(u).digestInto(u),
      s.set(u, i * w));
  }
  if (((Xt[0] = f), f > 1)) c.update(u);
  if (
    (c.update(r).update(Xt).digestInto(u),
    l.update(u).digestInto(u),
    s.set(u, i * (f - 1)),
    c.destroy(),
    l.destroy(),
    d?.destroy(),
    u !== s)
  )
    ce(u);
  if ((ce(Xt), t === s.length)) return s;
  let b = s.slice(0, t);
  return (ce(s), b);
}
var Zt = (e, n, r, t, o) => {
  if ((Ze(e), te(o, 'length'), r === void 0)) r = new Uint8Array(e.outputLen);
  let i = Gt.create(e, r).update(n);
  return cf(e, i.digest(), t, o, i);
};
var kn = (() => {
    let e = new Int32Array(48);
    for (let n = 0, r = 1; n < 24; n++)
      for (let t = 0; t < 7; t++)
        if (((r = ((r << 1) ^ ((r >> 7) * 113)) & 255), r & 2))
          if (t === 0) e[n] ^= 1;
          else e[n + 24] ^= 1 << ((1 << (t - 1)) - 1);
    return e;
  })(),
  ci = new Int32Array(50),
  C = (e, n) => (e << n) | (e >>> (32 - n));
function Rr(e, n) {
  let r = ci,
    t,
    o,
    i,
    f,
    s,
    c,
    l,
    u,
    d,
    b,
    w,
    _,
    T,
    O,
    B,
    U,
    I,
    P,
    v,
    R,
    M,
    S,
    g,
    A,
    x,
    E;
  ((o = e[0] ^ e[10] ^ e[20] ^ e[30] ^ e[40]),
    (i = e[1] ^ e[11] ^ e[21] ^ e[31] ^ e[41]),
    (f = e[2] ^ e[12] ^ e[22] ^ e[32] ^ e[42]),
    (s = e[3] ^ e[13] ^ e[23] ^ e[33] ^ e[43]),
    (c = e[4] ^ e[14] ^ e[24] ^ e[34] ^ e[44]),
    (l = e[5] ^ e[15] ^ e[25] ^ e[35] ^ e[45]),
    (u = e[6] ^ e[16] ^ e[26] ^ e[36] ^ e[46]),
    (d = e[7] ^ e[17] ^ e[27] ^ e[37] ^ e[47]),
    (b = e[8] ^ e[18] ^ e[28] ^ e[38] ^ e[48]),
    (w = e[9] ^ e[19] ^ e[29] ^ e[39] ^ e[49]));
  let D = 24 - n;
  for (let k = D & -2; k < 24; k++) {
    if (k < D) r.set(e);
    else {
      let h = e,
        m = r;
      ((_ = C(s, 1) ^ b),
        (T = f ^ w),
        (O = C(l, 1) ^ o),
        (B = c ^ i),
        (U = C(d, 1) ^ f),
        (I = u ^ s),
        (P = C(w, 1) ^ c),
        (v = b ^ l),
        (R = C(i, 1) ^ u),
        (M = o ^ d),
        (S = h[0] ^ _),
        (g = C(h[12] ^ O, 22)),
        (A = C(h[25] ^ I, 22)),
        (x = C(h[37] ^ v, 11)),
        (E = C(h[48] ^ R, 7)),
        (t = S ^ (g & A) ^ kn[k]),
        (m[0] = t),
        (o = t),
        (t = g ^ (~A & x)),
        (m[2] = t),
        (f = t),
        (t = ~A ^ (x | E)),
        (m[4] = t),
        (c = t),
        (t = x ^ (E & S)),
        (m[6] = t),
        (u = t),
        (t = E ^ (S | g)),
        (m[8] = t),
        (b = t),
        (S = C(h[6] ^ P, 14)),
        (g = C(h[18] ^ R, 10)),
        (A = C(h[21] ^ T, 2)),
        (x = C(h[33] ^ B, 23)),
        (E = C(h[45] ^ I, 31)),
        (t = S ^ (g & A)),
        (m[10] = t),
        (o ^= t),
        (t = g ^ (A | x)),
        (m[12] = t),
        (f ^= t),
        (t = A ^ (~x | E)),
        (m[14] = t),
        (c ^= t),
        (t = x ^ (E & S)),
        (m[16] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[18] = t),
        (b ^= t),
        (S = C(h[3] ^ B, 1)),
        (g = C(h[14] ^ U, 3)),
        (A = C(h[27] ^ v, 13)),
        (x = C(h[38] ^ R, 4)),
        (E = C(h[40] ^ _, 9)),
        (t = S ^ (g & A)),
        (m[20] = t),
        (o ^= t),
        (t = g ^ (A | x)),
        (m[22] = t),
        (f ^= t),
        (t = A ^ (x & E)),
        (m[24] = t),
        (c ^= t),
        (t = x ^ (E | ~S)),
        (m[26] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[28] = t),
        (b ^= t),
        (S = C(h[9] ^ M, 14)),
        (g = C(h[10] ^ _, 18)),
        (A = C(h[22] ^ O, 5)),
        (x = C(h[35] ^ I, 8)),
        (E = C(h[46] ^ P, 28)),
        (t = S ^ (g | A)),
        (m[30] = t),
        (o ^= t),
        (t = g ^ (A & ~x)),
        (m[32] = t),
        (f ^= t),
        (t = A ^ (x & E)),
        (m[34] = t),
        (c ^= t),
        (t = x ^ (E | S)),
        (m[36] = t),
        (u ^= t),
        (t = E ^ (S & g)),
        (m[38] = t),
        (b ^= t),
        (S = C(h[4] ^ U, 31)),
        (g = C(h[17] ^ v, 28)),
        (A = C(h[29] ^ M, 20)),
        (x = C(h[31] ^ T, 21)),
        (E = C(h[42] ^ O, 1)),
        (t = S ^ (g & A)),
        (m[40] = t),
        (o ^= t),
        (t = g ^ (A | ~x)),
        (m[42] = t),
        (f ^= t),
        (t = A ^ (x | E)),
        (m[44] = t),
        (c ^= t),
        (t = x ^ (E & S)),
        (m[46] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[48] = t),
        (b ^= t),
        (S = h[1] ^ T),
        (g = C(h[13] ^ B, 22)),
        (A = C(h[24] ^ U, 21)),
        (x = C(h[36] ^ P, 10)),
        (E = C(h[49] ^ M, 7)),
        (t = S ^ (g & A) ^ kn[k + 24]),
        (m[1] = t),
        (i = t),
        (t = g ^ (~A & x)),
        (m[3] = t),
        (s = t),
        (t = ~A ^ (x | E)),
        (m[5] = t),
        (l = t),
        (t = x ^ (E & S)),
        (m[7] = t),
        (d = t),
        (t = E ^ (S | g)),
        (m[9] = t),
        (w = t),
        (S = C(h[7] ^ v, 14)),
        (g = C(h[19] ^ M, 10)),
        (A = C(h[20] ^ _, 1)),
        (x = C(h[32] ^ O, 22)),
        (E = C(h[44] ^ U, 30)),
        (t = S ^ (g & A)),
        (m[11] = t),
        (i ^= t),
        (t = g ^ (A | x)),
        (m[13] = t),
        (s ^= t),
        (t = A ^ (~x | E)),
        (m[15] = t),
        (l ^= t),
        (t = x ^ (E & S)),
        (m[17] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[19] = t),
        (w ^= t),
        (S = h[2] ^ O),
        (g = C(h[15] ^ I, 3)),
        (A = C(h[26] ^ P, 12)),
        (x = C(h[39] ^ M, 4)),
        (E = C(h[41] ^ T, 9)),
        (t = S ^ (g & A)),
        (m[21] = t),
        (i ^= t),
        (t = g ^ (A | x)),
        (m[23] = t),
        (s ^= t),
        (t = A ^ (x & E)),
        (m[25] = t),
        (l ^= t),
        (t = x ^ (E | ~S)),
        (m[27] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[29] = t),
        (w ^= t),
        (S = C(h[8] ^ R, 13)),
        (g = C(h[11] ^ T, 18)),
        (A = C(h[23] ^ B, 5)),
        (x = C(h[34] ^ U, 7)),
        (E = C(h[47] ^ v, 28)),
        (t = S ^ (g | A)),
        (m[31] = t),
        (i ^= t),
        (t = g ^ (A & ~x)),
        (m[33] = t),
        (s ^= t),
        (t = A ^ (x & E)),
        (m[35] = t),
        (l ^= t),
        (t = x ^ (E | S)),
        (m[37] = t),
        (d ^= t),
        (t = E ^ (S & g)),
        (m[39] = t),
        (w ^= t),
        (S = C(h[5] ^ I, 31)),
        (g = C(h[16] ^ P, 27)),
        (A = C(h[28] ^ R, 19)),
        (x = C(h[30] ^ _, 20)),
        (E = C(h[43] ^ B, 1)),
        (t = S ^ (g & A)),
        (m[41] = t),
        (i ^= t),
        (t = g ^ (A | ~x)),
        (m[43] = t),
        (s ^= t),
        (t = A ^ (x | E)),
        (m[45] = t),
        (l ^= t),
        (t = x ^ (E & S)),
        (m[47] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[49] = t),
        (w ^= t));
    }
    k++;
    {
      let h = r,
        m = e;
      ((_ = C(s, 1) ^ b),
        (T = f ^ w),
        (O = C(l, 1) ^ o),
        (B = c ^ i),
        (U = C(d, 1) ^ f),
        (I = u ^ s),
        (P = C(w, 1) ^ c),
        (v = b ^ l),
        (R = C(i, 1) ^ u),
        (M = o ^ d),
        (S = h[0] ^ _),
        (g = C(h[12] ^ O, 22)),
        (A = C(h[25] ^ I, 22)),
        (x = C(h[37] ^ v, 11)),
        (E = C(h[48] ^ R, 7)),
        (t = S ^ (g & A) ^ kn[k]),
        (m[0] = t),
        (o = t),
        (t = g ^ (~A & x)),
        (m[2] = t),
        (f = t),
        (t = ~A ^ (x | E)),
        (m[4] = t),
        (c = t),
        (t = x ^ (E & S)),
        (m[6] = t),
        (u = t),
        (t = E ^ (S | g)),
        (m[8] = t),
        (b = t),
        (S = C(h[6] ^ P, 14)),
        (g = C(h[18] ^ R, 10)),
        (A = C(h[21] ^ T, 2)),
        (x = C(h[33] ^ B, 23)),
        (E = C(h[45] ^ I, 31)),
        (t = S ^ (g & A)),
        (m[10] = t),
        (o ^= t),
        (t = g ^ (A | x)),
        (m[12] = t),
        (f ^= t),
        (t = A ^ (~x | E)),
        (m[14] = t),
        (c ^= t),
        (t = x ^ (E & S)),
        (m[16] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[18] = t),
        (b ^= t),
        (S = C(h[3] ^ B, 1)),
        (g = C(h[14] ^ U, 3)),
        (A = C(h[27] ^ v, 13)),
        (x = C(h[38] ^ R, 4)),
        (E = C(h[40] ^ _, 9)),
        (t = S ^ (g & A)),
        (m[20] = t),
        (o ^= t),
        (t = g ^ (A | x)),
        (m[22] = t),
        (f ^= t),
        (t = A ^ (x & E)),
        (m[24] = t),
        (c ^= t),
        (t = x ^ (E | ~S)),
        (m[26] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[28] = t),
        (b ^= t),
        (S = C(h[9] ^ M, 14)),
        (g = C(h[10] ^ _, 18)),
        (A = C(h[22] ^ O, 5)),
        (x = C(h[35] ^ I, 8)),
        (E = C(h[46] ^ P, 28)),
        (t = S ^ (g | A)),
        (m[30] = t),
        (o ^= t),
        (t = g ^ (A & ~x)),
        (m[32] = t),
        (f ^= t),
        (t = A ^ (x & E)),
        (m[34] = t),
        (c ^= t),
        (t = x ^ (E | S)),
        (m[36] = t),
        (u ^= t),
        (t = E ^ (S & g)),
        (m[38] = t),
        (b ^= t),
        (S = C(h[4] ^ U, 31)),
        (g = C(h[17] ^ v, 28)),
        (A = C(h[29] ^ M, 20)),
        (x = C(h[31] ^ T, 21)),
        (E = C(h[42] ^ O, 1)),
        (t = S ^ (g & A)),
        (m[40] = t),
        (o ^= t),
        (t = g ^ (A | ~x)),
        (m[42] = t),
        (f ^= t),
        (t = A ^ (x | E)),
        (m[44] = t),
        (c ^= t),
        (t = x ^ (E & S)),
        (m[46] = t),
        (u ^= t),
        (t = E ^ (S | g)),
        (m[48] = t),
        (b ^= t),
        (S = h[1] ^ T),
        (g = C(h[13] ^ B, 22)),
        (A = C(h[24] ^ U, 21)),
        (x = C(h[36] ^ P, 10)),
        (E = C(h[49] ^ M, 7)),
        (t = S ^ (g & A) ^ kn[k + 24]),
        (m[1] = t),
        (i = t),
        (t = g ^ (~A & x)),
        (m[3] = t),
        (s = t),
        (t = ~A ^ (x | E)),
        (m[5] = t),
        (l = t),
        (t = x ^ (E & S)),
        (m[7] = t),
        (d = t),
        (t = E ^ (S | g)),
        (m[9] = t),
        (w = t),
        (S = C(h[7] ^ v, 14)),
        (g = C(h[19] ^ M, 10)),
        (A = C(h[20] ^ _, 1)),
        (x = C(h[32] ^ O, 22)),
        (E = C(h[44] ^ U, 30)),
        (t = S ^ (g & A)),
        (m[11] = t),
        (i ^= t),
        (t = g ^ (A | x)),
        (m[13] = t),
        (s ^= t),
        (t = A ^ (~x | E)),
        (m[15] = t),
        (l ^= t),
        (t = x ^ (E & S)),
        (m[17] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[19] = t),
        (w ^= t),
        (S = h[2] ^ O),
        (g = C(h[15] ^ I, 3)),
        (A = C(h[26] ^ P, 12)),
        (x = C(h[39] ^ M, 4)),
        (E = C(h[41] ^ T, 9)),
        (t = S ^ (g & A)),
        (m[21] = t),
        (i ^= t),
        (t = g ^ (A | x)),
        (m[23] = t),
        (s ^= t),
        (t = A ^ (x & E)),
        (m[25] = t),
        (l ^= t),
        (t = x ^ (E | ~S)),
        (m[27] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[29] = t),
        (w ^= t),
        (S = C(h[8] ^ R, 13)),
        (g = C(h[11] ^ T, 18)),
        (A = C(h[23] ^ B, 5)),
        (x = C(h[34] ^ U, 7)),
        (E = C(h[47] ^ v, 28)),
        (t = S ^ (g | A)),
        (m[31] = t),
        (i ^= t),
        (t = g ^ (A & ~x)),
        (m[33] = t),
        (s ^= t),
        (t = A ^ (x & E)),
        (m[35] = t),
        (l ^= t),
        (t = x ^ (E | S)),
        (m[37] = t),
        (d ^= t),
        (t = E ^ (S & g)),
        (m[39] = t),
        (w ^= t),
        (S = C(h[5] ^ I, 31)),
        (g = C(h[16] ^ P, 27)),
        (A = C(h[28] ^ R, 19)),
        (x = C(h[30] ^ _, 20)),
        (E = C(h[43] ^ B, 1)),
        (t = S ^ (g & A)),
        (m[41] = t),
        (i ^= t),
        (t = g ^ (A | ~x)),
        (m[43] = t),
        (s ^= t),
        (t = A ^ (x | E)),
        (m[45] = t),
        (l ^= t),
        (t = x ^ (E & S)),
        (m[47] = t),
        (d ^= t),
        (t = E ^ (S | g)),
        (m[49] = t),
        (w ^= t));
    }
  }
}
function Un(e) {
  let n = (e ^ (e >>> 1)) & 572662306;
  return (
    (e ^= n ^ (n << 1)),
    (n = (e ^ (e >>> 2)) & 202116108),
    (e ^= n ^ (n << 2)),
    (n = (e ^ (e >>> 4)) & 15728880),
    (e ^= n ^ (n << 4)),
    (n = (e ^ (e >>> 8)) & 65280),
    e ^ n ^ (n << 8)
  );
}
function fi(e) {
  let n = (e ^ (e >>> 8)) & 65280;
  return (
    (e ^= n ^ (n << 8)),
    (n = (e ^ (e >>> 4)) & 15728880),
    (e ^= n ^ (n << 4)),
    (n = (e ^ (e >>> 2)) & 202116108),
    (e ^= n ^ (n << 2)),
    (n = (e ^ (e >>> 1)) & 572662306),
    e ^ n ^ (n << 1)
  );
}
function kr(e, n) {
  for (let r = 0; r < n; r += 2) {
    let t = Un(e[r]),
      o = Un(e[r + 1]);
    ((e[r] = (t & 65535) | (o << 16)), (e[r + 1] = (t >>> 16) | (o & 4294901760)));
  }
}
function Ur(e, n) {
  for (let r = 0; r < n; r += 2) {
    let t = e[r],
      o = e[r + 1];
    ((e[r] = fi((t & 65535) | (o << 16))), (e[r + 1] = fi((t >>> 16) | (o & 4294901760))));
  }
}
function kt(e) {
  ((e[2] = ~e[2]),
    (e[3] = ~e[3]),
    (e[14] = ~e[14]),
    (e[15] = ~e[15]),
    (e[16] = ~e[16]),
    (e[17] = ~e[17]),
    (e[28] = ~e[28]),
    (e[29] = ~e[29]),
    (e[34] = ~e[34]),
    (e[35] = ~e[35]),
    (e[44] = ~e[44]),
    (e[45] = ~e[45]));
}
function Mr() {
  for (let e = 0; e < 50; e++) ci[e] = 0;
}
function Nr(e, n) {
  (kr(e, 50), kt(e), Rr(e, n), kt(e), Ur(e, 50), Mr());
}
function ai(e, n, r, t, o, i) {
  (kr(e, 50), kt(e));
  for (let f = 0; f < t; f++, r += o) {
    for (let s = 0; s < o; s += 2) {
      let c = Un(n[r + s]),
        l = Un(n[r + s + 1]);
      ((e[s] ^= (c & 65535) | (l << 16)), (e[s + 1] ^= (c >>> 16) | (l & 4294901760)));
    }
    Rr(e, i);
  }
  (kt(e), Ur(e, 50), Mr());
}
var af = Uint8Array.prototype.set,
  Lr = (e) => {
    if ((te(e, 'rounds'), e < 1 || e > 24)) throw Error('"rounds" expected integer 1..24');
  };
function li(e, n = 24) {
  if (!(e instanceof Uint32Array))
    throw TypeError('"s" expected Uint32Array(50), got type=' + typeof e);
  if (e.length !== 50) throw RangeError('"s" expected Uint32Array(50), got length=' + e.length);
  (Lr(n), Nr(St(e), n));
}
class Mn {
  state;
  pos = 0;
  posOut = 0;
  finished = !1;
  state32;
  stateI32;
  stateI32Src;
  destroyed = !1;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = !1;
  rounds;
  constructor(e, n, r, t = !1, o = 24) {
    if (
      (te(e, 'blockLen'),
      te(n, 'suffix'),
      te(o, 'rounds'),
      pn(t, 'enableXOF'),
      (this.blockLen = e),
      (this.suffix = n),
      (this.outputLen = r),
      (this.enableXOF = t),
      (this.canXOF = t),
      (this.rounds = o),
      te(r, 'outputLen'),
      !(0 < e && e < 200))
    )
      throw Error('"blockLen" must be 1..199');
    let i = new ArrayBuffer(200);
    ((this.state = new Uint8Array(i)),
      (this.state32 = this.stateI32Src = new Uint32Array(i)),
      (this.stateI32 = new Int32Array(i)));
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    let { state32: e, rounds: n } = this;
    if (this.stateI32Src !== e) ((this.stateI32 = St(e)), (this.stateI32Src = e));
    (Lr(n), Le(e), Nr(this.stateI32, n), Le(e), (this.posOut = 0), (this.pos = 0));
  }
  update(e) {
    (_e(this), ne(e));
    let { blockLen: n, state: r, state32: t } = this,
      o = e.length,
      i = n % 4 === 0 && e.byteOffset % 4 === 0,
      f = n >>> 2,
      s = i && o >= n ? St(e) : void 0,
      c = _t && n % 8 === 0 && this.keccak === Mn.prototype.keccak;
    for (let l = 0; l < o;) {
      if (s !== void 0 && this.pos === 0 && l % 4 === 0 && o - l >= n) {
        if (this.stateI32Src !== t) ((this.stateI32 = St(t)), (this.stateI32Src = t));
        let d = this.stateI32,
          b = Math.floor((o - l) / n);
        if (c && b >= 2) {
          (Lr(this.rounds), ai(d, s, l / 4, b, f, this.rounds), (l += b * n), (this.posOut = 0));
          continue;
        }
        for (let w = 0, _ = l / 4; w < f; w++) d[w] ^= s[_ + w];
        ((l += n), (this.pos = n), this.keccak());
        continue;
      }
      let u = Math.min(n - this.pos, o - l);
      for (let d = 0; d < u; d++) r[this.pos++] ^= e[l++];
      if (this.pos === n) this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished) return;
    this.finished = !0;
    let { state: e, suffix: n, pos: r, blockLen: t } = this;
    if (((e[r] ^= n), (n & 128) !== 0 && r === t - 1)) this.keccak();
    ((e[t - 1] ^= 128), this.keccak());
  }
  writeInto(e, n) {
    (_e(this, !1), ne(e), this.finish());
    let r = this.state,
      { blockLen: t } = this;
    for (let o = 0, i = n ?? e.length; o < i;) {
      if (this.posOut >= t) this.keccak();
      let f = Math.min(t - this.posOut, i - o);
      (af.call(e, r.subarray(this.posOut, this.posOut + f), o), (this.posOut += f), (o += f));
    }
    return e;
  }
  xofInto(e) {
    if (!this.enableXOF) throw Error('XOF is not enabled');
    return this.writeInto(e);
  }
  xof(e) {
    return this.xofInto(new Uint8Array(it(e, 'bytes')));
  }
  digestInto(e) {
    if ((We(e, this), this.finished)) throw Error('digest() was already called');
    (this.writeInto(e, this.outputLen), this.destroy());
  }
  digest() {
    return (_e(this), bn(this));
  }
  destroy() {
    ((this.destroyed = !0), this.state.fill(0));
  }
  _cloneInto(e) {
    let { blockLen: n, suffix: r, outputLen: t, rounds: o, enableXOF: i } = this;
    return (
      (e ||= new Mn(n, r, t, i, o)),
      (e.blockLen = n),
      e.state32.set(this.state32),
      (e.pos = this.pos),
      (e.posOut = this.posOut),
      (e.finished = this.finished),
      (e.rounds = o),
      (e.suffix = r),
      (e.outputLen = t),
      (e.enableXOF = i),
      (e.canXOF = this.canXOF),
      (e.destroyed = this.destroyed),
      e
    );
  }
}
function lf(e, n, r, t, o, i, f, s) {
  for (let d = 0; d < n; d++) i[d] = e[d];
  i[n] ^= r;
  let c = ((n >>> 3) + 1) << 1,
    l = n >= t - 8;
  if (l) i[t - 1] ^= 128;
  if ((Le(f), kr(s, c), !l)) s[(t >>> 2) - 1] = -2147483648;
  (kt(s), Rr(s, 24), kt(s), Ur(s, ((o + 7) >>> 3) << 1), Le(f), Mr());
  let u = new Uint8Array(o);
  for (let d = 0; d < o; d++) u[d] = i[d];
  return u;
}
class Pr {
  state;
  pos = 0;
  posOut = 0;
  finished = !1;
  state32;
  stateI32;
  destroyed = !1;
  blockLen;
  suffix;
  outputLen;
  canXOF = !1;
  constructor(e, n, r) {
    ((this.blockLen = e), (this.suffix = n), (this.outputLen = r));
    let t = new ArrayBuffer(200);
    ((this.state = new Uint8Array(t)),
      (this.state32 = new Uint32Array(t)),
      (this.stateI32 = new Int32Array(t)));
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    let { state32: e } = this;
    (Le(e), Nr(this.stateI32, 24), Le(e), (this.posOut = 0), (this.pos = 0));
  }
  update(e) {
    (_e(this), ne(e));
    let { blockLen: n, state: r, stateI32: t } = this,
      o = e.length,
      i = n >>> 2,
      f = e.byteOffset % 4 === 0 && o >= n ? St(e) : void 0;
    for (let s = 0; s < o;) {
      if (f !== void 0 && this.pos === 0 && s % 4 === 0 && o - s >= n) {
        let l = Math.floor((o - s) / n);
        if (_t && l >= 2) {
          (ai(t, f, s / 4, l, i, 24), (s += l * n), (this.posOut = 0));
          continue;
        }
        for (let u = 0, d = s / 4; u < i; u++) t[u] ^= f[d + u];
        ((s += n), this.keccak());
        continue;
      }
      let c = Math.min(n - this.pos, o - s);
      for (let l = 0; l < c; l++) r[this.pos++] ^= e[s++];
      if (this.pos === n) this.keccak();
    }
    return this;
  }
  digestInto(e) {
    (_e(this), We(e, this), (this.finished = !0));
    let { state: n, suffix: r, pos: t, blockLen: o, outputLen: i } = this;
    ((n[t] ^= r), (n[o - 1] ^= 128), this.keccak());
    for (let f = 0; f < i; f++) e[f] = n[f];
    this.destroy();
  }
  digest() {
    _e(this);
    let e = new Uint8Array(this.outputLen);
    return (this.digestInto(e), e);
  }
  destroy() {
    ((this.destroyed = !0), this.state.fill(0));
  }
  _cloneInto(e) {
    let { blockLen: n, suffix: r, outputLen: t } = this;
    return (
      (e ||= new Pr(n, r, t)),
      (e.blockLen = n),
      e.state32.set(this.state32),
      (e.pos = this.pos),
      (e.posOut = this.posOut),
      (e.finished = this.finished),
      (e.suffix = r),
      (e.outputLen = t),
      (e.destroyed = this.destroyed),
      e
    );
  }
}
var uf = (e, n, r, t) => {
  let o = It(() => new Pr(n, e, r), t),
    i = new ArrayBuffer(200),
    f = new Uint8Array(i),
    s = new Uint32Array(i),
    c = new Int32Array(i),
    l = !1,
    u = (d, b) => {
      let w = !l,
        _ = w ? i : new ArrayBuffer(200),
        T = w ? f : new Uint8Array(_),
        O = w ? s : new Uint32Array(_),
        B = w ? c : new Int32Array(_);
      if (w) l = !0;
      try {
        return lf(d, b, e, n, r, T, O, B);
      } finally {
        for (let U = 0; U < 50; U++) B[U] = 0;
        if (w) l = !1;
      }
    };
  return jt(o, n - 1, u);
};
var gt = uf(6, 136, 32, Ht(8));
var df = (e, n, r, t = {}) =>
  xo(
    (o = {}) => (
      (o = Bt({}, o, 'opts', ['dkLen'])),
      new Mn(n, e, o.dkLen === void 0 ? r : o.dkLen, !0)
    ),
    t,
  );
var Wt = df(31, 136, 32, Ht(12));
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var Ve = ne;
var et = wn;
function vr(e, n = 'object') {
  if (
    e === null ||
    typeof e !== 'object' ||
    Array.isArray(e) ||
    Object.prototype.toString.call(e) !== '[object Object]'
  )
    throw TypeError(
      n === 'object'
        ? 'expected valid options object'
        : `"${n}" expected object, got type=${typeof e}`,
    );
  return e;
}
function Nn(e, n) {
  if (((e = ne(e)), (n = ne(n)), e.length !== n.length)) return !1;
  let r = 0;
  for (let t = 0; t < e.length; t++) r |= e[t] ^ n[t];
  return r === 0;
}
function Pe(e) {
  return new Uint8Array(ne(e));
}
function ui(e, ...n) {
  let r = (o) => (typeof o === 'number' ? o : o.bytesLen);
  for (let o = 0; o < n.length; o++) te(r(n[o]), `lengths[${o}]`);
  let t = n.reduce((o, i) => o + r(i), 0);
  return {
    bytesLen: t,
    encode: (o) => {
      let i = new Uint8Array(t);
      for (let f = 0, s = 0; f < n.length; f++) {
        let c = n[f],
          l = r(c),
          u = typeof c === 'number' ? o[f] : c.encode(o[f]);
        if ((ne(u, l, e), i.set(u, s), typeof c !== 'number')) u.fill(0);
        s += l;
      }
      return i;
    },
    decode: (o) => {
      ne(o, t, e);
      let i = [];
      for (let f of n) {
        let s = r(f),
          c = o.subarray(0, s);
        (i.push(typeof f === 'number' ? c : f.decode(c)), (o = o.subarray(s)));
      }
      return i;
    },
  };
}
function qe(...e) {
  for (let n of e)
    if (Array.isArray(n)) for (let r of n) r.fill(0);
    else n.fill(0);
}
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var Q = 256,
  q = 3329,
  hf = 1664,
  pf = 3303,
  yf = 17,
  ge = -3327,
  di = 512,
  bf = (() =>
    Object.freeze({
      512: Object.freeze({ N: Q, Q: q, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
      768: Object.freeze({ N: Q, Q: q, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
      1024: Object.freeze({ N: Q, Q: q, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 }),
    }))(),
  Dn = (() => {
    let e = (s) => {
        let c = ((s % q) + q) % q;
        return c > hf ? c - q : c;
      },
      n = new Uint16Array(128),
      r = 1;
    for (let s = 0; s < 128; s++) ((n[s] = r), (r = (r * yf) % q));
    let t = new Int16Array(128),
      o = 0;
    for (let s = 0; s < 128; s++) {
      let c = 0;
      for (let u = 0, d = s; u < 7; u++, d >>= 1) c = (c << 1) | (d & 1);
      let l = n[c];
      if (s === 1) o = l;
      t[s] = e(l * 65536);
    }
    let i = new Int16Array(128);
    for (let s = 0; s < 128; s++) {
      let c = t[64 + (s >> 1)];
      i[s] = s & 1 ? -c : c;
    }
    let f = e(o * pf * 65536);
    return { zetasMont: t, gammasMont: i, z1fMont: f };
  })();
function Pn(e, n) {
  let { zetasMont: r } = Dn,
    t = 0;
  for (let o = 128; o >= 8; o >>= 2) {
    let i = o >> 1,
      f = o << 1;
    for (let s = 0; s < Q; s += f) {
      let c = r[++t],
        l = t << 1,
        u = r[l],
        d = r[l + 1];
      for (let b = n + s, w = n + s + i; b < w; b++) {
        let _ = b + i,
          T = b + o,
          O = T + i,
          B = e[b],
          U = e[_],
          I = e[T],
          P = e[O],
          v = Math.imul(I, c),
          R = (v - Math.imul((Math.imul(v, ge) << 16) >> 16, q)) >> 16,
          M = Math.imul(P, c),
          S = (M - Math.imul((Math.imul(M, ge) << 16) >> 16, q)) >> 16,
          g = (B + R) | 0,
          A = (B - R) | 0,
          x = (U + S) | 0,
          E = (U - S) | 0,
          D = Math.imul(x, u),
          k = (D - Math.imul((Math.imul(D, ge) << 16) >> 16, q)) >> 16,
          h = Math.imul(E, d),
          m = (h - Math.imul((Math.imul(h, ge) << 16) >> 16, q)) >> 16;
        ((e[b] = (g + k) | 0), (e[_] = (g - k) | 0), (e[T] = (A + m) | 0), (e[O] = (A - m) | 0));
      }
    }
    t += Q / o;
  }
  for (let o = 0; o < Q; o += 4) {
    let i = r[++t],
      f = n + o,
      s = e[f],
      c = e[f + 2],
      l = Math.imul(c, i),
      u = (l - Math.imul((Math.imul(l, ge) << 16) >> 16, q)) >> 16;
    ((e[f] = (s + u) | 0), (e[f + 2] = (s - u) | 0));
    let d = e[f + 1],
      b = e[f + 3],
      w = Math.imul(b, i),
      _ = (w - Math.imul((Math.imul(w, ge) << 16) >> 16, q)) >> 16;
    ((e[f + 1] = (d + _) | 0), (e[f + 3] = (d - _) | 0));
  }
}
function Cr(e, n) {
  let { zetasMont: r, z1fMont: t } = Dn,
    o = 127;
  for (let s = 0; s < Q; s += 4) {
    let c = r[o--],
      l = n + s,
      u = e[l],
      d = e[l + 2],
      b = (d - u) | 0,
      w = Math.imul(b, c);
    ((e[l] = (u + d) | 0), (e[l + 2] = (w - Math.imul((Math.imul(w, ge) << 16) >> 16, q)) >> 16));
    let _ = e[l + 1],
      T = e[l + 3],
      O = (T - _) | 0,
      B = Math.imul(O, c);
    ((e[l + 1] = (_ + T) | 0),
      (e[l + 3] = (B - Math.imul((Math.imul(B, ge) << 16) >> 16, q)) >> 16));
  }
  for (let s = 4; s <= 16; s <<= 2) {
    let c = s << 1,
      l = s << 2;
    for (let u = 0, d = 128 / s - 1; u < Q; u += l, d--) {
      let b = d << 1,
        w = b + 1,
        _ = r[w],
        T = r[b],
        O = r[d];
      for (let B = n + u, U = n + u + s; B < U; B++) {
        let I = B + s,
          P = B + c,
          v = P + s,
          R = e[B],
          M = e[I],
          S = e[P],
          g = e[v],
          A = (R + M) | 0,
          x = (M - R) | 0,
          E = Math.imul(x, _),
          D = (E - Math.imul((Math.imul(E, ge) << 16) >> 16, q)) >> 16,
          k = (S + g) | 0,
          h = (g - S) | 0,
          m = Math.imul(h, T),
          j = (m - Math.imul((Math.imul(m, ge) << 16) >> 16, q)) >> 16;
        e[B] = (A + k) | 0;
        let H = (k - A) | 0,
          N = Math.imul(H, O);
        ((e[P] = (N - Math.imul((Math.imul(N, ge) << 16) >> 16, q)) >> 16), (e[I] = (D + j) | 0));
        let V = (j - D) | 0,
          p = Math.imul(V, O);
        e[v] = (p - Math.imul((Math.imul(p, ge) << 16) >> 16, q)) >> 16;
      }
    }
  }
  let i = r[3],
    f = r[2];
  for (let s = n, c = n + 64; s < c; s++) {
    let l = s + 64,
      u = s + 128,
      d = s + 192,
      b = e[s],
      w = e[l],
      _ = e[u],
      T = e[d],
      O = (b + w) | 0,
      B = (w - b) | 0,
      U = Math.imul(B, i),
      I = (U - Math.imul((Math.imul(U, ge) << 16) >> 16, q)) >> 16,
      P = (_ + T) | 0,
      v = (T - _) | 0,
      R = Math.imul(v, f),
      M = (R - Math.imul((Math.imul(R, ge) << 16) >> 16, q)) >> 16,
      S = (O + P) | 0,
      g = Math.imul(S, di);
    e[s] = (g - Math.imul((Math.imul(g, ge) << 16) >> 16, q)) >> 16;
    let A = (P - O) | 0,
      x = Math.imul(A, t);
    e[u] = (x - Math.imul((Math.imul(x, ge) << 16) >> 16, q)) >> 16;
    let E = (I + M) | 0,
      D = Math.imul(E, di);
    e[l] = (D - Math.imul((Math.imul(D, ge) << 16) >> 16, q)) >> 16;
    let k = (M - I) | 0,
      h = Math.imul(k, t);
    e[d] = (h - Math.imul((Math.imul(h, ge) << 16) >> 16, q)) >> 16;
  }
}
function hi(e, n, r, t) {
  for (let o = 0; o < 128; o++) {
    let i = t + (o << 1),
      f = n + o * 3,
      s = r[i],
      c = r[i + 1];
    ((e[f] = s), (e[f + 1] = (s >> 8) | (c << 4)), (e[f + 2] = c >> 4));
  }
}
function pi(e, n, r, t) {
  for (let o = 0; o < 128; o++) {
    let i = n + (o << 1),
      f = t + o * 3,
      s = r[f],
      c = r[f + 1],
      l = r[f + 2],
      u = (s | ((c & 15) << 8)) - q,
      d = ((c >> 4) | (l << 4)) - q;
    ((e[i] = u + ((u >> 31) & q)), (e[i + 1] = d + ((d >> 31) & q)));
  }
}
function yi(e, n, r, t, o) {
  for (let i = 0; i < 128; i++) {
    let f = n + (i << 1),
      s = t + i * 3,
      c = r[s],
      l = r[s + 1],
      u = r[s + 2],
      d = c | ((l & 15) << 8),
      b = (l >> 4) | (u << 4);
    if (d >= q || b >= q) throw Error(`ML-KEM.${o}: wrong publicKey modulus`);
    ((e[f] = d), (e[f + 1] = b));
  }
}
function wf(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = n + t,
      f = ((r[o] - 833) ^ (r[o] - 2497)) >>> 31,
      s = ((r[o + 1] - 833) ^ (r[o + 1] - 2497)) >>> 31,
      c = ((r[o + 2] - 833) ^ (r[o + 2] - 2497)) >>> 31,
      l = ((r[o + 3] - 833) ^ (r[o + 3] - 2497)) >>> 31,
      u = ((r[o + 4] - 833) ^ (r[o + 4] - 2497)) >>> 31,
      d = ((r[o + 5] - 833) ^ (r[o + 5] - 2497)) >>> 31,
      b = ((r[o + 6] - 833) ^ (r[o + 6] - 2497)) >>> 31,
      w = ((r[o + 7] - 833) ^ (r[o + 7] - 2497)) >>> 31;
    e[i] = f | (s << 1) | (c << 2) | (l << 3) | (u << 4) | (d << 5) | (b << 6) | (w << 7);
  }
}
function gf(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = r + t,
      f = n[i];
    ((e[o] = -(f & 1) & 1665),
      (e[o + 1] = -((f >> 1) & 1) & 1665),
      (e[o + 2] = -((f >> 2) & 1) & 1665),
      (e[o + 3] = -((f >> 3) & 1) & 1665),
      (e[o + 4] = -((f >> 4) & 1) & 1665),
      (e[o + 5] = -((f >> 5) & 1) & 1665),
      (e[o + 6] = -((f >> 6) & 1) & 1665),
      (e[o + 7] = -(f >> 7) & 1665));
  }
}
function mf(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = n + t * 5,
      f = ((Math.imul(r[o], 2520) + 131068) >>> 18) & 31,
      s = ((Math.imul(r[o + 1], 2520) + 131068) >>> 18) & 31,
      c = ((Math.imul(r[o + 2], 2520) + 131068) >>> 18) & 31,
      l = ((Math.imul(r[o + 3], 2520) + 131068) >>> 18) & 31,
      u = ((Math.imul(r[o + 4], 2520) + 131068) >>> 18) & 31,
      d = ((Math.imul(r[o + 5], 2520) + 131068) >>> 18) & 31,
      b = ((Math.imul(r[o + 6], 2520) + 131068) >>> 18) & 31,
      w = ((Math.imul(r[o + 7], 2520) + 131068) >>> 18) & 31;
    ((e[i] = f | (s << 5)),
      (e[i + 1] = (s >> 3) | (c << 2) | (l << 7)),
      (e[i + 2] = (l >> 1) | (u << 4)),
      (e[i + 3] = (u >> 4) | (d << 1) | (b << 6)),
      (e[i + 4] = (b >> 2) | (w << 3)));
  }
}
function xf(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = r + t * 5,
      f = n[i],
      s = n[i + 1],
      c = n[i + 2],
      l = n[i + 3],
      u = n[i + 4];
    ((e[o] = (Math.imul(f & 31, q) + 16) >>> 5),
      (e[o + 1] = (Math.imul((f >> 5) | ((s & 3) << 3), q) + 16) >>> 5),
      (e[o + 2] = (Math.imul((s >> 2) & 31, q) + 16) >>> 5),
      (e[o + 3] = (Math.imul((s >> 7) | ((c & 15) << 1), q) + 16) >>> 5),
      (e[o + 4] = (Math.imul((c >> 4) | ((l & 1) << 4), q) + 16) >>> 5),
      (e[o + 5] = (Math.imul((l >> 1) & 31, q) + 16) >>> 5),
      (e[o + 6] = (Math.imul((l >> 6) | ((u & 7) << 2), q) + 16) >>> 5),
      (e[o + 7] = (Math.imul(u >> 3, q) + 16) >>> 5));
  }
}
function lt(e) {
  let n = (e << 11) + 1664,
    r = Math.imul(n >> 8, 20158) >> 18;
  return (r + ((3328 - (n - Math.imul(r, q))) >>> 31)) & 2047;
}
function Ef(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = n + t * 11,
      f = lt(r[o]),
      s = lt(r[o + 1]),
      c = lt(r[o + 2]),
      l = lt(r[o + 3]),
      u = lt(r[o + 4]),
      d = lt(r[o + 5]),
      b = lt(r[o + 6]),
      w = lt(r[o + 7]);
    ((e[i] = f),
      (e[i + 1] = (f >> 8) | (s << 3)),
      (e[i + 2] = (s >> 5) | (c << 6)),
      (e[i + 3] = c >> 2),
      (e[i + 4] = (c >> 10) | (l << 1)),
      (e[i + 5] = (l >> 7) | (u << 4)),
      (e[i + 6] = (u >> 4) | (d << 7)),
      (e[i + 7] = d >> 1),
      (e[i + 8] = (d >> 9) | (b << 2)),
      (e[i + 9] = (b >> 6) | (w << 5)),
      (e[i + 10] = w >> 3));
  }
}
function Af(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 3,
      i = r + t * 11,
      f = n[i],
      s = n[i + 1],
      c = n[i + 2],
      l = n[i + 3],
      u = n[i + 4],
      d = n[i + 5],
      b = n[i + 6],
      w = n[i + 7],
      _ = n[i + 8],
      T = n[i + 9],
      O = n[i + 10];
    ((e[o] = (Math.imul(f | ((s & 7) << 8), q) + 1024) >>> 11),
      (e[o + 1] = (Math.imul((s >> 3) | ((c & 63) << 5), q) + 1024) >>> 11),
      (e[o + 2] = (Math.imul((c >> 6) | (l << 2) | ((u & 1) << 10), q) + 1024) >>> 11),
      (e[o + 3] = (Math.imul((u >> 1) | ((d & 15) << 7), q) + 1024) >>> 11),
      (e[o + 4] = (Math.imul((d >> 4) | ((b & 127) << 4), q) + 1024) >>> 11),
      (e[o + 5] = (Math.imul((b >> 7) | (w << 1) | ((_ & 3) << 9), q) + 1024) >>> 11),
      (e[o + 6] = (Math.imul((_ >> 2) | ((T & 31) << 6), q) + 1024) >>> 11),
      (e[o + 7] = (Math.imul((T >> 5) | (O << 3), q) + 1024) >>> 11));
  }
}
function vn(e) {
  let n = (Math.imul(e, 20159) + 33554432) >> 26,
    r = (e - Math.imul(n, q)) | 0;
  return (r + ((r >> 31) & q)) | 0;
}
function Fn(e) {
  let n = (Math.imul(e >> 14, 20159) + 2048) >> 12,
    r = (e - Math.imul(n, q)) | 0,
    t = (Math.imul(r, 20159) + 33554432) >> 26;
  return (r - Math.imul(t, q)) | 0;
}
function Sf(e) {
  let n = Fn(e);
  return (n + ((n >> 31) & q)) | 0;
}
function _f(e, n, r, t, o) {
  let { gammasMont: i } = Dn;
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = n[r + s],
      l = n[r + s + 1],
      u = t[o + s],
      d = t[o + s + 1],
      b = Math.imul(l, d),
      w = (b - Math.imul((Math.imul(b, ge) << 16) >> 16, q)) >> 16;
    ((e[s] = (e[s] + Math.imul(c, u) + Math.imul(w, i[f])) | 0),
      (e[s + 1] = (e[s + 1] + Math.imul(c, d) + Math.imul(l, u)) | 0));
  }
}
function bi(e, n, r) {
  let { gammasMont: t } = Dn;
  for (let o = 0; o < r; o++) {
    let i = o * Q,
      f = o * 128;
    for (let s = 0; s < 128; s++) {
      let c = Math.imul(e[i + (s << 1) + 1], t[s]);
      n[f + s] = (c - Math.imul((Math.imul(c, ge) << 16) >> 16, q)) >> 16;
    }
  }
}
function wi(e, n, r, t, o, i) {
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = n[s],
      l = n[s + 1],
      u = r[t + s],
      d = r[t + s + 1];
    ((e[s] = (e[s] + Math.imul(c, u) + Math.imul(l, o[i + f])) | 0),
      (e[s + 1] = (e[s + 1] + Math.imul(c, d) + Math.imul(l, u)) | 0));
  }
}
function gi(e, n, r, t, o, i) {
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = 0,
      l = 0;
    for (let u = 0; u < i; u++) {
      let d = r + u * Q + s,
        b = u * Q + s,
        w = n[d],
        _ = n[d + 1],
        T = t[b],
        O = t[b + 1];
      ((c = (c + Math.imul(w, T) + Math.imul(_, o[u * 128 + f])) | 0),
        (l = (l + Math.imul(w, O) + Math.imul(_, T)) | 0));
    }
    ((e[s] = Fn(c)), (e[s + 1] = Fn(l)));
  }
}
function mi(e) {
  for (let n = 0; n < Q; n++) e[n] = Fn(e[n]);
}
function Ut() {
  let e = new Uint8Array(200);
  return { b: e, w: new Uint32Array(e.buffer) };
}
function Kn(e) {
  (Le(e.w), li(e.w), Le(e.w));
}
function Bf(e, n, r, t) {
  let { b: o } = e;
  (o.fill(0),
    o.set(n, 0),
    (o[32] = r),
    (o[33] = 6),
    (o[71] = 128),
    Kn(e),
    t.set(o.subarray(0, 64)));
}
function Cn(e, n, r, t) {
  let { b: o } = e;
  (o.fill(0),
    o.set(n, 0),
    o.set(r, 32),
    (o[64] = 6),
    (o[71] = 128),
    Kn(e),
    t.set(o.subarray(0, 64)));
}
function Fr(e, n, r, t, o, i) {
  let { b: f } = e;
  (f.fill(0), f.set(t, 0), (f[32] = o), (f[33] = i), (f[34] = 31), (f[167] = 128));
  let s = 0;
  while (s < Q) {
    Kn(e);
    let c = 0;
    for (; c < 168 && s < Q - 1; c += 3) {
      let l = f[c],
        u = f[c + 1],
        d = f[c + 2],
        b = l | ((u & 15) << 8),
        w = (u >> 4) | (d << 4);
      ((n[r + s] = b), (s += (b - q) >>> 31), (n[r + s] = w), (s += (w - q) >>> 31));
    }
    for (; c < 168 && s < Q; c += 3) {
      let l = f[c],
        u = f[c + 1],
        d = f[c + 2],
        b = l | ((u & 15) << 8);
      if (b < q) {
        n[r + s++] = b;
        break;
      }
      let w = (u >> 4) | (d << 4);
      if (w < q) n[r + s++] = w;
    }
  }
}
function If(e, n, r) {
  for (let t = 0; t < 32; t++) {
    let o = t << 2,
      i = n + (t << 3),
      f = r[o] | (r[o + 1] << 8) | (r[o + 2] << 16) | (r[o + 3] << 24),
      s = (f & 1431655765) + ((f >>> 1) & 1431655765);
    ((e[i] = (s & 3) - ((s >>> 2) & 3)),
      (e[i + 1] = ((s >>> 4) & 3) - ((s >>> 6) & 3)),
      (e[i + 2] = ((s >>> 8) & 3) - ((s >>> 10) & 3)),
      (e[i + 3] = ((s >>> 12) & 3) - ((s >>> 14) & 3)),
      (e[i + 4] = ((s >>> 16) & 3) - ((s >>> 18) & 3)),
      (e[i + 5] = ((s >>> 20) & 3) - ((s >>> 22) & 3)),
      (e[i + 6] = ((s >>> 24) & 3) - ((s >>> 26) & 3)),
      (e[i + 7] = ((s >>> 28) & 3) - ((s >>> 30) & 3)));
  }
}
function Dr(e, n, r, t, o) {
  let { b: i } = e;
  (i.fill(0), i.set(t, 0), (i[32] = o), (i[33] = 31), (i[135] = 128), Kn(e), If(n, r, i));
}
function xi(e, n, r, t) {
  let o = 0;
  for (let s = 0; s < e.length; s++) o |= e[s] ^ n[s];
  let i = ((o - 1) >> 31) & 255,
    f = new Uint8Array(32);
  for (let s = 0; s < 32; s++) f[s] = t[s] ^ (i & (r[s] ^ t[s]));
  return f;
}
function Tf(e, n) {
  let { K: r, ETA1: t, du: o, dv: i } = e,
    { cPackU: f, uDecompU: s, cPackV: c, uDecompV: l, cbd1: u } = n,
    d = 384 * r,
    b = d + 32,
    w = 2 * d + 96,
    _ = 32 * o,
    T = 32 * i,
    O = r * _ + T,
    B = 32,
    U = 64,
    I = (R, M, S, g, A, x) => {
      let E = new Int32Array(r * Q),
        D = new Int32Array(r * 128),
        k = new Int32Array(Q),
        h = new Int32Array(Q),
        m = M === null ? new Int32Array(Q) : null,
        j = t === 3 ? new Uint8Array(192) : void 0;
      try {
        for (let N = 0; N < r; N++) (u(x, E, N * Q, A, N, j), Pn(E, N * Q));
        bi(E, D, r);
        let H = new Uint8Array(O);
        for (let N = 0; N < r; N++) {
          if (M !== null) gi(k, M, N * r * Q, E, D, r);
          else {
            k.fill(0);
            for (let V = 0; V < r; V++) (Fr(x, m, 0, S, N, V), wi(k, m, E, V * Q, D, V * 128));
            mi(k);
          }
          (Cr(k, 0), Dr(x, h, 0, A, r + N));
          for (let V = 0; V < Q; V++) k[V] = vn((k[V] + h[V]) | 0);
          f(H, N * _, k);
        }
        (gi(k, R, 0, E, D, r), Cr(k, 0), Dr(x, h, 0, A, 2 * r));
        for (let N = 0; N < Q; N++) k[N] = (k[N] + h[N]) | 0;
        gf(h, g, 0);
        for (let N = 0; N < Q; N++) k[N] = vn((k[N] + h[N]) | 0);
        return (c(H, r * _, k), H);
      } finally {
        if ((E.fill(0), D.fill(0), k.fill(0), h.fill(0), m !== null)) m.fill(0);
        if (j !== void 0) j.fill(0);
      }
    },
    P = (R, M) => {
      let S = new Int32Array(Q),
        g = new Int32Array(Q),
        A = new Int32Array(Q);
      try {
        for (let E = 0; E < r; E++)
          (s(g, R, E * _), Pn(g, 0), pi(A, 0, M, E * 384), _f(S, A, 0, g, 0));
        (mi(S), Cr(S, 0), l(g, R, r * _));
        for (let E = 0; E < Q; E++) g[E] = vn((g[E] - S[E]) | 0);
        let x = new Uint8Array(32);
        return (wf(x, 0, g), x);
      } finally {
        (S.fill(0), g.fill(0), A.fill(0));
      }
    },
    v = Object.freeze({
      secretKey: w,
      publicKey: b,
      cipherText: O,
      seed: 64,
      msg: 32,
      msgRand: 32,
    });
  return Object.freeze({
    info: Object.freeze({ type: 'ml-kem' }),
    lengths: v,
    keygen: (R) => {
      let M = R === void 0,
        S = M ? et(64) : R,
        g = Ut(),
        A = new Uint8Array(64),
        x = new Int32Array(r * Q),
        E = new Int32Array(r * 128),
        D = new Int32Array(Q),
        k = new Int32Array(Q),
        h = new Int32Array(Q),
        m = t === 3 ? new Uint8Array(192) : void 0,
        j;
      try {
        (Ve(S, 64, 'seed'), Bf(g, S.subarray(0, 32), r, A));
        let H = A.subarray(0, 32),
          N = A.subarray(32, 64),
          V = new Uint8Array(b),
          p = new Uint8Array(w);
        for (let a = 0; a < r; a++) {
          (u(g, x, a * Q, N, a, m), Pn(x, a * Q));
          let y = a * Q;
          for (let L = 0; L < Q; L++) x[y + L] = vn(x[y + L]);
          hi(p, a * 384, x, y);
        }
        bi(x, E, r);
        for (let a = 0; a < r; a++) {
          (u(g, D, 0, N, r + a, m), Pn(D, 0), h.fill(0));
          for (let y = 0; y < r; y++) (Fr(g, k, 0, H, y, a), wi(h, k, x, y * Q, E, y * 128));
          for (let y = 0; y < Q; y++) h[y] = Sf((h[y] + D[y]) | 0);
          hi(V, a * 384, h, 0);
        }
        return (
          V.set(H, d),
          (j = gt(V)),
          p.set(V, d),
          p.set(j, d + b),
          p.set(S.subarray(32, 64), w - 32),
          { publicKey: V, secretKey: p }
        );
      } finally {
        if (
          (g.b.fill(0),
          A.fill(0),
          x.fill(0),
          E.fill(0),
          D.fill(0),
          k.fill(0),
          h.fill(0),
          m !== void 0)
        )
          m.fill(0);
        if (j !== void 0) j.fill(0);
        if (M) S.fill(0);
      }
    },
    getPublicKey: (R) => (Ve(R, w, 'secretKey'), Uint8Array.from(R.subarray(d, d + b))),
    encapsulate: (R, M) => {
      let S = M === void 0,
        g = S ? et(32) : M,
        A = Ut(),
        x = new Uint8Array(64),
        E = new Int32Array(r * Q);
      try {
        ((R = Pe(Ve(R, b, 'publicKey'))), Ve(g, 32, 'message'));
        for (let k = 0; k < r; k++) yi(E, k * Q, R, k * 384, 'encapsulate');
        return (
          Cn(A, g, gt(R), x),
          {
            cipherText: I(E, null, R.subarray(d), g, x.subarray(32, 64), A),
            sharedSecret: Pe(x.subarray(0, 32)),
          }
        );
      } finally {
        if ((A.b.fill(0), x.fill(0), E.fill(0), S)) g.fill(0);
      }
    },
    decapsulate: (R, M) => {
      (Ve(M, w, 'secretKey'), (R = Pe(Ve(R, O, 'cipherText'))));
      let S = M.subarray(d, d + b),
        g = M.subarray(d + b, w - 32);
      if (!Nn(gt(S), g)) throw Error('invalid secretKey: hash check failed');
      let A = M.subarray(w - 32, w),
        x = Ut(),
        E = new Uint8Array(64),
        D = new Int32Array(r * Q),
        k,
        h,
        m;
      try {
        ((k = P(R, M)), Cn(x, k, g, E));
        for (let j = 0; j < r; j++) pi(D, j * Q, S, j * 384);
        return (
          (h = I(D, null, S.subarray(d), k, E.subarray(32, 64), x)),
          (m = Wt.create({ dkLen: 32 }).update(A).update(R).digest()),
          xi(R, h, E.subarray(0, 32), m)
        );
      } finally {
        if ((x.b.fill(0), E.fill(0), D.fill(0), k !== void 0)) k.fill(0);
        if (h !== void 0) h.fill(0);
        if (m !== void 0) m.fill(0);
      }
    },
    prepare: (R) => {
      Ve(R, b, 'publicKey');
      let M = Pe(R),
        S = new Int32Array(r * Q);
      for (let k = 0; k < r; k++) yi(S, k * Q, M, k * 384, 'prepare');
      let g = gt(M),
        A = new Int32Array(r * r * Q),
        x = M.subarray(d),
        E = Ut();
      try {
        for (let k = 0; k < r; k++) for (let h = 0; h < r; h++) Fr(E, A, (k * r + h) * Q, x, k, h);
      } finally {
        E.b.fill(0);
      }
      let D = !1;
      return Object.freeze({
        publicKey: M,
        encapsulate: (k) => {
          if (D) throw Error('ML-KEM.encapsulate: prepared key used after clean()');
          let h = k === void 0,
            m = h ? et(32) : k,
            j = Ut(),
            H = new Uint8Array(64);
          try {
            return (
              Ve(m, 32, 'message'),
              Cn(j, m, g, H),
              {
                cipherText: I(S, A, null, m, H.subarray(32, 64), j),
                sharedSecret: Pe(H.subarray(0, 32)),
              }
            );
          } finally {
            if ((j.b.fill(0), H.fill(0), h)) m.fill(0);
          }
        },
        decapsulate: (k, h) => {
          if (D) throw Error('ML-KEM.decapsulate: prepared key used after clean()');
          (Ve(h, w, 'secretKey'), (k = Pe(Ve(k, O, 'cipherText'))));
          let m = h.subarray(d, d + b),
            j = h.subarray(d + b, w - 32);
          if (!Nn(m, M) || !Nn(j, g))
            throw Error('ML-KEM.decapsulate: secretKey does not match prepared publicKey');
          let H = h.subarray(w - 32, w),
            N = Ut(),
            V = new Uint8Array(64),
            p,
            a,
            y;
          try {
            return (
              (p = P(k, h)),
              Cn(N, p, g, V),
              (a = I(S, A, null, p, V.subarray(32, 64), N)),
              (y = Wt.create({ dkLen: 32 }).update(H).update(k).digest()),
              xi(k, a, V.subarray(0, 32), y)
            );
          } finally {
            if ((N.b.fill(0), V.fill(0), p !== void 0)) p.fill(0);
            if (a !== void 0) a.fill(0);
            if (y !== void 0) y.fill(0);
          }
        },
        clean: () => {
          if (!D) (S.fill(0), A.fill(0), (D = !0));
        },
      });
    },
  });
}
var Ei = (() => Tf(bf[1024], { cPackU: Ef, uDecompU: Af, cPackV: mf, uDecompV: xf, cbd1: Dr }))();
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var Of = (e, n) => {
  let r = vr(e, n);
  return (
    vr(r.lengths, `${n}.lengths`),
    Fe(r.keygen, `${n}.keygen`),
    Fe(r.getPublicKey, `${n}.getPublicKey`),
    Fe(r.encapsulate, `${n}.encapsulate`),
    Fe(r.decapsulate, `${n}.decapsulate`),
    r
  );
};
function Mt(e, n) {
  let r = te(e, n);
  if (r === 0) throw RangeError(`"${n}" expected integer greater than 0, got 0`);
  return r;
}
function Qt(e, n) {
  let r = ui(
    n,
    ...e.map((t) => {
      if (typeof t.lengths[n] !== 'number') throw Error('wrong length: ' + n);
      return Mt(t.lengths[n], n);
    }),
  );
  return (Mt(r.bytesLen, n), r);
}
function Lf(e, n, ...r) {
  let t = n,
    o = r,
    i = Qt(o, 'seed'),
    f = Qt(o, 'publicKey'),
    s = Mt(e === void 0 ? i.bytesLen : e, 'realSeedLen');
  function c(u) {
    ne(u, s);
    let d = t(u, i.bytesLen),
      b = d.buffer === u.buffer ? Pe(d) : d,
      w = [],
      _ = [],
      T = [],
      O = [],
      B = !1;
    try {
      for (let U of i.decode(b)) w.push(Pe(U));
      for (let U = 0; U < o.length; U++) {
        let I = o[U].keygen(w[U]);
        (_.push(I.secretKey), T.push(Pe(I.secretKey)), O.push(I.publicKey));
      }
      return ((B = !0), { secretKey: T, publicKey: O });
    } finally {
      if ((qe(b, w, _), !B)) qe(T);
    }
  }
  let l = (u) => {
    let d = u === void 0 ? et(s) : Pe(u),
      b;
    try {
      let { publicKey: w, secretKey: _ } = c(d);
      try {
        b = { secretKey: d, publicKey: f.encode(w) };
      } finally {
        qe(w, _);
      }
      return b;
    } finally {
      if (!b) qe(d);
    }
  };
  return {
    info: { lengths: { seed: s, publicKey: f.bytesLen, secretKey: s } },
    getPublicKey: (u) => {
      ne(u, s, 'secretKey');
      let d = l(u);
      return (qe(d.secretKey), d.publicKey);
    },
    keygen: l,
    expandDecapsulationKey: c,
    realSeedLen: s,
  };
}
function Rf(e, n, r, t, ...o) {
  if (e !== void 0) Mt(e, 'realSeedLen');
  if (n !== void 0) Mt(n, 'realMsgLen');
  if (typeof r !== 'function')
    throw TypeError('"expandSeed" expected function, got type=' + typeof r);
  if (typeof t !== 'function')
    throw TypeError('"combiner" expected function, got type=' + typeof t);
  let i = t,
    f = o;
  if (f.length === 0) throw RangeError('combineKEMS requires at least one KEM');
  for (let _ = 0; _ < f.length; _++) Of(f[_], `kems[${_}]`);
  let s = Lf(e, r, ...f),
    c = Qt(f, 'cipherText'),
    l = Qt(f, 'publicKey'),
    u = Qt(f, 'msg'),
    d = Mt(n === void 0 ? u.bytesLen : n, 'realMsgLen'),
    b = Object.freeze({ ...s.info.lengths, msg: d, msgRand: u.bytesLen, cipherText: c.bytesLen }),
    w = (_, T, O) => {
      let B = i(_, T, O);
      try {
        return Pe(ne(B, d, 'sharedSecret'));
      } catch (U) {
        if (yt(B)) {
          let I = (v) =>
            B.buffer === v.buffer &&
            B.byteOffset < v.byteOffset + v.byteLength &&
            v.byteOffset < B.byteOffset + B.byteLength;
          if (!(_.some(I) || T.some(I))) qe(B);
        }
        throw U;
      }
    };
  return Object.freeze({
    lengths: b,
    getPublicKey: s.getPublicKey,
    keygen: s.keygen,
    encapsulate(_, T = et(u.bytesLen)) {
      let O = l.decode(_),
        B = u.decode(T),
        U = [],
        I = [];
      try {
        for (let v = 0; v < f.length; v++) {
          let R = f[v].encapsulate(O[v], B[v]);
          (U.push(R.sharedSecret), I.push(R.cipherText));
        }
        let P = c.encode(I);
        return { sharedSecret: w(O, I, U), cipherText: P };
      } finally {
        qe(U, I);
      }
    },
    decapsulate(_, T) {
      let O = c.decode(_),
        { publicKey: B, secretKey: U } = s.expandDecapsulationKey(T),
        I = [];
      try {
        for (let P = 0; P < f.length; P++) I.push(f[P].decapsulate(O[P], U[P]));
        return w(B, O, I);
      } finally {
        qe(U, I);
      }
    },
  });
}
function kf(e, n, r, t) {
  let o = e.Point.Fn;
  if (!o) throw Error('no Point.Fn');
  function i(s) {
    let c;
    for (let d = 0, b = n; ; d = b, b += n) {
      if (b > s.length) throw Error('rejection sampling failed');
      if (((c = o.fromBytes(s.subarray(d, b), !0)), o.isValidNot0(c))) break;
    }
    let l = o.toBytes(o.create(c)),
      u = e.getPublicKey(l, !1);
    return { secretKey: l, publicKey: u };
  }
  let f = (s, c) => e.getSharedSecret(c, s).subarray(1);
  return {
    lengths: { secretKey: n, publicKey: r, seed: t, msg: t, cipherText: r },
    keygen(s = et(t)) {
      return (ne(s, t, 'seed'), i(s));
    },
    getPublicKey(s) {
      return e.getPublicKey(s, !1);
    },
    encapsulate(s, c = et(t)) {
      ne(c, t, 'rand');
      let l = void 0;
      try {
        l = i(c).secretKey;
        let u = f(s, l),
          d = e.getPublicKey(l, !1);
        return { sharedSecret: u, cipherText: d };
      } finally {
        if (l) qe(l);
      }
    },
    decapsulate: f,
  };
}
function Uf(e, n, r, t) {
  let { secretKey: o, publicKeyUncompressed: i } = r.lengths;
  if (!o || !i) throw Error('wrong curve');
  let f = kf(r, o, i, t),
    c = 64 + t;
  return Rf(
    32,
    32,
    (l) => (ne(l, 32), Wt(l, { dkLen: c })),
    (l, u, d) => gt(Ke(d[0], d[1], u[1], l[1], Bo(e))),
    n,
    f,
  );
}
var Nt = (() => Uf('MLKEM1024-P384', Ei, si, 48))();
function ie(e, n) {
  return (e << n) | (e >>> (32 - n));
}
function Kr(e, n, r, t, o) {
  let i = lo(e, n, !1);
  if (n && (pt(i, r) || pt(i, t)))
    throw RangeError('output overlapping key or nonce is not supported');
  if (n && o && pt(i, o)) throw RangeError('output overlapping AAD is not supported');
  return i;
}
var Ai = 4194304,
  Me = 0.0000002384185791015625,
  Mf = 0.00000000023283064365386963;
function Si(e, n) {
  let r = 0;
  for (let i = 0; i < 5; i++) {
    let f = e[n + i] + r;
    ((r = Math.floor(f * Me)), (e[n + i] = f - r * Ai));
  }
  let t = e[n + 5] + r;
  ((r = Math.floor(t / 1048576)), (e[n + 5] = t - r * 1048576));
  let o = e[n] + r * 5;
  ((r = Math.floor(o * Me)), (e[n] = o - r * Ai));
  for (let i = 1; i < 5; i++) {
    let f = e[n + i] + r;
    ((r = f >>> 22), (e[n + i] = f & 4194303));
  }
  ((t = e[n + 5] + r),
    (r = t >>> 20),
    (e[n + 5] = t & 1048575),
    (o = e[n] + r * 5),
    (r = o >>> 22),
    (e[n] = o & 4194303),
    (e[n + 1] += r));
}
function Nf(e) {
  let n = e[6],
    r = e[7],
    t = e[8],
    o = e[9],
    i = e[10],
    f = e[11],
    s = 20 * r,
    c = 20 * t,
    l = 20 * o,
    u = 20 * i,
    d = 20 * f;
  ((e[12] = n * n + r * d + t * u + o * l + i * c + f * s),
    (e[13] = n * r + r * n + t * d + o * u + i * l + f * c),
    (e[14] = n * t + r * r + t * n + o * d + i * u + f * l),
    (e[15] = n * o + r * t + t * r + o * n + i * d + f * u),
    (e[16] = n * i + r * o + t * t + o * r + i * n + f * d),
    (e[17] = n * f + r * i + t * o + o * t + i * r + f * n),
    Si(e, 12));
}
function jr(e, n, r) {
  let t = e[0],
    o = e[1],
    i = e[2],
    f = e[3],
    s = e[4],
    c = e[5],
    l = e[6],
    u = e[7],
    d = e[8],
    b = e[9],
    w = e[10],
    _ = e[11],
    T = e[12],
    O = e[13],
    B = e[14],
    U = e[15],
    I = e[16],
    P = e[17],
    v = 20 * u,
    R = 20 * d,
    M = 20 * b,
    S = 20 * w,
    g = 20 * _,
    A = 20 * O,
    x = 20 * B,
    E = 20 * U,
    D = 20 * I,
    k = 20 * P;
  for (let h = 0; h < r; h += 8) {
    let m = n[h],
      j = n[h + 1],
      H = n[h + 2],
      N = n[h + 3],
      V = n[h + 4],
      p = n[h + 5],
      a = n[h + 6],
      y = n[h + 7];
    ((t += m & 4194303),
      (o += ((m >>> 22) | (j << 10)) & 4194303),
      (i += ((j >>> 12) | (H << 20)) & 4194303),
      (f += (H >>> 2) & 4194303),
      (s += ((H >>> 24) | (N << 8)) & 4194303),
      (c += (N >>> 14) | 262144));
    let L = V & 4194303,
      F = ((V >>> 22) | (p << 10)) & 4194303,
      Y = ((p >>> 12) | (a << 20)) & 4194303,
      z = (a >>> 2) & 4194303,
      G = ((a >>> 24) | (y << 8)) & 4194303,
      W = (y >>> 14) | 262144,
      X =
        t * T +
        o * k +
        i * D +
        f * E +
        s * x +
        c * A +
        L * l +
        F * g +
        Y * S +
        z * M +
        G * R +
        W * v,
      ee =
        t * O +
        o * T +
        i * k +
        f * D +
        s * E +
        c * x +
        L * u +
        F * l +
        Y * g +
        z * S +
        G * M +
        W * R,
      J =
        t * B +
        o * O +
        i * T +
        f * k +
        s * D +
        c * E +
        L * d +
        F * u +
        Y * l +
        z * g +
        G * S +
        W * M,
      fe =
        t * U +
        o * B +
        i * O +
        f * T +
        s * k +
        c * D +
        L * b +
        F * d +
        Y * u +
        z * l +
        G * g +
        W * S,
      ae =
        t * I +
        o * U +
        i * B +
        f * O +
        s * T +
        c * k +
        L * w +
        F * b +
        Y * d +
        z * u +
        G * l +
        W * g,
      le =
        t * P +
        o * I +
        i * U +
        f * B +
        s * O +
        c * T +
        L * _ +
        F * w +
        Y * b +
        z * d +
        G * u +
        W * l,
      Z = (X * Me) | 0,
      oe = (ee * Me) | 0,
      se = (J * Me) | 0,
      ue = (fe * Me) | 0,
      Se = (ae * Me) | 0,
      De = (le * Me) | 0,
      xe = (X & 4194303) + De * 20,
      pe = (ee & 4194303) + Z,
      ye = (J & 4194303) + oe,
      Oe = (fe & 4194303) + se,
      io = (ae & 4194303) + ue,
      so = (le & 4194303) + Se;
    ((t = (xe & 4194303) + (so >>> 22) * 20),
      (o = (pe & 4194303) + (xe >>> 22)),
      (i = (ye & 4194303) + (pe >>> 22)),
      (f = (Oe & 4194303) + (ye >>> 22)),
      (s = (io & 4194303) + (Oe >>> 22)),
      (c = (so & 4194303) + (io >>> 22)));
  }
  ((e[0] = t), (e[1] = o), (e[2] = i), (e[3] = f), (e[4] = s), (e[5] = c));
}
function jn(e, n, r, t, o, i = 262144) {
  let f = e[6],
    s = e[7],
    c = e[8],
    l = e[9],
    u = e[10],
    d = e[11],
    b = 20 * s,
    w = 20 * c,
    _ = 20 * l,
    T = 20 * u,
    O = 20 * d,
    B = e[0] + (n & 4194303),
    U = e[1] + (((n >>> 22) | (r << 10)) & 4194303),
    I = e[2] + (((r >>> 12) | (t << 20)) & 4194303),
    P = e[3] + ((t >>> 2) & 4194303),
    v = e[4] + (((t >>> 24) | (o << 8)) & 4194303),
    R = e[5] + ((o >>> 14) | i),
    M = B * f + U * O + I * T + P * _ + v * w + R * b,
    S = B * s + U * f + I * O + P * T + v * _ + R * w,
    g = B * c + U * s + I * f + P * O + v * T + R * _,
    A = B * l + U * c + I * s + P * f + v * O + R * T,
    x = B * u + U * l + I * c + P * s + v * f + R * O,
    E = B * d + U * u + I * l + P * c + v * s + R * f,
    D = (M * Me) | 0,
    k = (S * Me) | 0,
    h = (g * Me) | 0,
    m = (A * Me) | 0,
    j = (x * Me) | 0,
    H = (E * Me) | 0,
    N = (M & 4194303) + H * 20,
    V = (S & 4194303) + D,
    p = (g & 4194303) + k,
    a = (A & 4194303) + h,
    y = (x & 4194303) + m,
    L = (E & 4194303) + j;
  ((e[0] = (N & 4194303) + (L >>> 22) * 20),
    (e[1] = (V & 4194303) + (N >>> 22)),
    (e[2] = (p & 4194303) + (V >>> 22)),
    (e[3] = (a & 4194303) + (p >>> 22)),
    (e[4] = (y & 4194303) + (a >>> 22)),
    (e[5] = (L & 4194303) + (y >>> 22)));
}
function Hr(e, n, r, t, o, i) {
  if (
    ((n &= 268435455),
    (r &= 268435452),
    (t &= 268435452),
    (o &= 268435452),
    e.fill(0, 0, 6),
    (e[6] = n & 4194303),
    (e[7] = ((n >>> 22) | (r << 10)) & 4194303),
    (e[8] = ((r >>> 12) | (t << 20)) & 4194303),
    (e[9] = (t >>> 2) & 4194303),
    (e[10] = ((t >>> 24) | (o << 8)) & 4194303),
    (e[11] = o >>> 14),
    i)
  )
    Nf(e);
}
function _i(e, n, r, t) {
  Si(e, 0);
  let o = e[0],
    i = e[1],
    f = e[2],
    s = e[3],
    c = e[4],
    l = e[5],
    u = o + 5,
    d = u >>> 22;
  u &= 4194303;
  let b = i + d;
  ((d = b >>> 22), (b &= 4194303));
  let w = f + d;
  ((d = w >>> 22), (w &= 4194303));
  let _ = s + d;
  ((d = _ >>> 22), (_ &= 4194303));
  let T = c + d;
  ((d = T >>> 22), (T &= 4194303));
  let O = l + d;
  ((d = O >>> 20), (O &= 1048575));
  let B = -d,
    U = ~B;
  ((o = (o & U) | (u & B)),
    (i = (i & U) | (b & B)),
    (f = (f & U) | (w & B)),
    (s = (s & U) | (_ & B)),
    (c = (c & U) | (T & B)),
    (l = (l & U) | (O & B)));
  let I = 0;
  for (let P = 0; P < 4; P++) {
    I =
      (P === 0
        ? (o | (i << 22)) >>> 0
        : P === 1
          ? ((i >>> 10) | (f << 12)) >>> 0
          : P === 2
            ? ((f >>> 20) | (s << 2) | (c << 24)) >>> 0
            : ((c >>> 8) | (l << 14)) >>> 0) +
      n[P] +
      Math.floor(I * Mf);
    let R = I | 0;
    ((r[t + P * 4] = R),
      (r[t + P * 4 + 1] = R >>> 8),
      (r[t + P * 4 + 2] = R >>> 16),
      (r[t + P * 4 + 3] = R >>> 24));
  }
}
function Jt(e, n, r, t, o, i = 20) {
  let f = e[0],
    s = e[1],
    c = e[2],
    l = e[3],
    u = n[0],
    d = n[1],
    b = n[2],
    w = n[3],
    _ = n[4],
    T = n[5],
    O = n[6],
    B = n[7],
    U = o,
    I = r[0],
    P = r[1],
    v = r[2],
    R = f,
    M = s,
    S = c,
    g = l,
    A = u,
    x = d,
    E = b,
    D = w,
    k = _,
    h = T,
    m = O,
    j = B,
    H = U,
    N = I,
    V = P,
    p = v;
  for (let y = 0; y < i; y += 2)
    ((R = (R + A) | 0),
      (H = ie(H ^ R, 16)),
      (k = (k + H) | 0),
      (A = ie(A ^ k, 12)),
      (R = (R + A) | 0),
      (H = ie(H ^ R, 8)),
      (k = (k + H) | 0),
      (A = ie(A ^ k, 7)),
      (M = (M + x) | 0),
      (N = ie(N ^ M, 16)),
      (h = (h + N) | 0),
      (x = ie(x ^ h, 12)),
      (M = (M + x) | 0),
      (N = ie(N ^ M, 8)),
      (h = (h + N) | 0),
      (x = ie(x ^ h, 7)),
      (S = (S + E) | 0),
      (V = ie(V ^ S, 16)),
      (m = (m + V) | 0),
      (E = ie(E ^ m, 12)),
      (S = (S + E) | 0),
      (V = ie(V ^ S, 8)),
      (m = (m + V) | 0),
      (E = ie(E ^ m, 7)),
      (g = (g + D) | 0),
      (p = ie(p ^ g, 16)),
      (j = (j + p) | 0),
      (D = ie(D ^ j, 12)),
      (g = (g + D) | 0),
      (p = ie(p ^ g, 8)),
      (j = (j + p) | 0),
      (D = ie(D ^ j, 7)),
      (R = (R + x) | 0),
      (p = ie(p ^ R, 16)),
      (m = (m + p) | 0),
      (x = ie(x ^ m, 12)),
      (R = (R + x) | 0),
      (p = ie(p ^ R, 8)),
      (m = (m + p) | 0),
      (x = ie(x ^ m, 7)),
      (M = (M + E) | 0),
      (H = ie(H ^ M, 16)),
      (j = (j + H) | 0),
      (E = ie(E ^ j, 12)),
      (M = (M + E) | 0),
      (H = ie(H ^ M, 8)),
      (j = (j + H) | 0),
      (E = ie(E ^ j, 7)),
      (S = (S + D) | 0),
      (N = ie(N ^ S, 16)),
      (k = (k + N) | 0),
      (D = ie(D ^ k, 12)),
      (S = (S + D) | 0),
      (N = ie(N ^ S, 8)),
      (k = (k + N) | 0),
      (D = ie(D ^ k, 7)),
      (g = (g + A) | 0),
      (V = ie(V ^ g, 16)),
      (h = (h + V) | 0),
      (A = ie(A ^ h, 12)),
      (g = (g + A) | 0),
      (V = ie(V ^ g, 8)),
      (h = (h + V) | 0),
      (A = ie(A ^ h, 7)));
  let a = 0;
  ((t[a++] = (f + R) | 0),
    (t[a++] = (s + M) | 0),
    (t[a++] = (c + S) | 0),
    (t[a++] = (l + g) | 0),
    (t[a++] = (u + A) | 0),
    (t[a++] = (d + x) | 0),
    (t[a++] = (b + E) | 0),
    (t[a++] = (w + D) | 0),
    (t[a++] = (_ + k) | 0),
    (t[a++] = (T + h) | 0),
    (t[a++] = (O + m) | 0),
    (t[a++] = (B + j) | 0),
    (t[a++] = (U + H) | 0),
    (t[a++] = (I + N) | 0),
    (t[a++] = (P + V) | 0),
    (t[a++] = (v + p) | 0));
}
var tt = Uint32Array.of(1634760805, 857760878, 2036477234, 1797285236),
  ke = new Uint32Array(8),
  Ye = new Uint32Array(3),
  ut = new Uint32Array(4),
  Pf = (() => ut.subarray(1))(),
  dt = new Uint8Array(64),
  be = (() => new Uint32Array(dt.buffer))(),
  Mi = new Uint8Array(4096),
  Bi = (() => new Int32Array(Mi.buffer))(),
  nt = new Float64Array(18),
  mt = new Uint32Array(4),
  Vr = new Uint8Array(16);
function me(e, n) {
  return e[n] | (e[n + 1] << 8) | (e[n + 2] << 16) | (e[n + 3] << 24);
}
var vf = 274877906816;
function Ii(e) {
  if (e > vf) throw Error('arx: counter overflow');
}
function Ti(e, n, r) {
  if (e.length !== 32) Ue(e, 32, 'arx key');
  for (let t = 0; t < 8; t++) ke[t] = me(e, t * 4);
  if (r) {
    if (n.length !== 24) throw Error('arx: extended nonce must be 24 bytes');
    for (let t = 0; t < 4; t++) ut[t] = me(n, t * 4);
    (Jt(tt, ke, Pf, be, ut[0]),
      (ke[0] = (be[0] - tt[0]) | 0),
      (ke[1] = (be[1] - tt[1]) | 0),
      (ke[2] = (be[2] - tt[2]) | 0),
      (ke[3] = (be[3] - tt[3]) | 0),
      (ke[4] = (be[12] - ut[0]) | 0),
      (ke[5] = (be[13] - ut[1]) | 0),
      (ke[6] = (be[14] - ut[2]) | 0),
      (ke[7] = (be[15] - ut[3]) | 0),
      (Ye[0] = 0),
      (Ye[1] = me(n, 16)),
      (Ye[2] = me(n, 20)));
  } else {
    if (n.length !== 12) throw Error('arx: nonce must be 12 or 16 bytes');
    ((Ye[0] = me(n, 0)), (Ye[1] = me(n, 4)), (Ye[2] = me(n, 8)));
  }
}
function Oi(e, n) {
  let r = e.length,
    t = r - (r % 64),
    o = 1;
  if (t > 0)
    if (ot && ((e.byteOffset | n.byteOffset) & 3) === 0) {
      let f = dn(e),
        s = dn(n),
        c = t / 4;
      for (let l = 0; l < c; l += 16, o++) {
        Jt(tt, ke, Ye, be, o);
        for (let u = 0; u < 16; u++) s[l + u] = f[l + u] ^ be[u];
      }
    } else
      for (let f = 0; f < t; f += 64, o++) {
        if ((Jt(tt, ke, Ye, be, o), !ot)) hn(be);
        for (let s = 0; s < 64; s++) n[f + s] = e[f + s] ^ dt[s];
      }
  let i = r - t;
  if (i > 0) {
    if ((Jt(tt, ke, Ye, be, o), !ot)) hn(be);
    for (let f = 0; f < i; f++) n[t + f] = e[t + f] ^ dt[f];
  }
}
function Li(e) {
  let n = e.length,
    r = 0;
  if (n >= 128 && ot) {
    let i = n - (n % 32);
    if ((e.byteOffset & 3) === 0)
      (jr(nt, new Int32Array(e.buffer, e.byteOffset, i / 4), i / 4), (r = i));
    else {
      for (; r < i;) {
        let f = Math.min(4096, i - r);
        (Mi.set(e.subarray(r, r + f)), jr(nt, Bi, f >>> 2), (r += f));
      }
      Bi.fill(0);
    }
  }
  let t = n - (n % 16);
  for (; r < t; r += 16) jn(nt, me(e, r), me(e, r + 4), me(e, r + 8), me(e, r + 12));
  let o = n - t;
  if (o > 0) {
    be.fill(0, 0, 4);
    for (let i = 0; i < o; i++) dt[i] = e[t + i];
    jn(nt, me(dt, 0), me(dt, 4), me(dt, 8), me(dt, 12));
  }
}
function Ri(e, n, r, t, o) {
  let i = n ? n.length : 0,
    f = ot && (e.length >= 128 || i >= 128);
  if (o) {
    for (let s = 0; s < 4; s++) mt[s] = me(o, 16 + s * 4) >>> 0;
    Hr(nt, me(o, 0), me(o, 4), me(o, 8), me(o, 12), f);
  } else
    (Jt(tt, ke, Ye, be, 0),
      (mt[0] = be[4]),
      (mt[1] = be[5]),
      (mt[2] = be[6]),
      (mt[3] = be[7]),
      Hr(nt, be[0] | 0, be[1] | 0, be[2] | 0, be[3] | 0, f));
  if (i > 0) Li(n);
  if (e.length > 0) Li(e);
  (jn(
    nt,
    i | 0,
    Math.floor(i / 4294967296) | 0,
    e.length | 0,
    Math.floor(e.length / 4294967296) | 0,
  ),
    _i(nt, mt, r, t));
}
function ki(e) {
  if ((ke.fill(0), Ye.fill(0), ut.fill(0), be.fill(0), nt.fill(0), mt.fill(0), e)) Vr.fill(0);
}
function Ui(e) {
  return e === void 0 ? void 0 : Ue(e, void 0, 'AAD').subarray(0, e.length);
}
function Cf(e) {
  return (n, r, t, ...o) => (
    tr(o, !0),
    {
      encrypt(i, f) {
        let s = Ui(t),
          c = i.length;
        Ii(c);
        let l = Kr(c + 16, f, n, r, s),
          u = l.subarray(0, c);
        try {
          Ti(n, r, e);
          let d = i;
          if (f && pt(i, u) && i.byteOffset < u.byteOffset) (u.set(i), (d = u));
          return (Oi(d, u), Ri(u, s, l, c), l);
        } finally {
          ki(!1);
        }
      },
      decrypt(i, f) {
        let s = Ui(t),
          c = i.length - 16;
        Ii(c);
        let l = Kr(c, f, n, r),
          u = i.subarray(0, c),
          d = i.subarray(c);
        try {
          if ((Ti(n, r, e), Ri(u, s, Vr, 0), !co(d, Vr))) throw Error('invalid tag');
          let b = u;
          if (f && pt(u, l) && u.byteOffset < l.byteOffset) (l.set(u), (b = l));
          return (Oi(b, l), l);
        } finally {
          ki(!0);
        }
      },
    }
  );
}
var Yr = ao({ blockSize: 64, nonceLength: 24, tagLength: 16, withAAD: !0 }, Cf(!0));
var $e = 32,
  ve = 16,
  Vn = 1,
  Ff = 16,
  Ni = Vn + Ff,
  $n = 0,
  en = 1,
  Pi = 2,
  qr = new TextEncoder(),
  vi = qr.encode('paslaptis-secretstream-v1'),
  nl = vi.slice(),
  Df = 1n << 20n,
  zr = 1n << 32n,
  Gr = (1n << 128n) - 1n,
  Kf = 24,
  Yn = 16,
  jf = 0xffffffffffffffffn,
  Hn = qr.encode('paslaptis-secretstream-init-v1\x00'),
  $r = qr.encode('paslaptis-secretstream-rekey-v1\x00');
function Xr(e, n) {
  Ge(e, 'key', $e);
  let { signature: r, rekeyInterval: t } = zi(n),
    o = Ft(ve);
  return { state: Ki('push', e, o, r, t), header: o.slice() };
}
function Ci(e, n, r) {
  (Ge(n, 'key', $e), Ge(e, 'header', ve));
  let { signature: t, rekeyInterval: o } = zi(r);
  return Ki('pull', n, e, t, o);
}
function Fi(e, n, r = $n, t) {
  if ((qi(e, 'push'), e.finalized)) throw Error('stream is already finalized');
  if (e.counter > Gr) throw RangeError('stream counter exhausted');
  if ((Ge(n, 'message'), t !== void 0)) Ge(t, 'additionalData');
  if (!$i(r)) throw RangeError(`invalid stream tag: ${String(r)}`);
  let o = Vi(e.signature, e.counter, t),
    i = new Uint8Array(Vn + n.byteLength),
    f,
    s;
  try {
    ((i[0] = r),
      i.set(n, Vn),
      (f = Hi(e.noncePrefix, e.epochCounter)),
      (s = Yr(e.key, f, o).encrypt(i)));
  } finally {
    if ((de(i), f)) de(f);
  }
  return (ji(e, r), s);
}
function Di(e, n, r) {
  if ((qi(e, 'pull'), r !== void 0)) Ge(r, 'additionalData');
  if (e.finalized || e.counter > Gr) return null;
  if (!(n instanceof Uint8Array) || n.byteLength < Ni) return null;
  let t = Vi(e.signature, e.counter, r),
    o = Hi(e.noncePrefix, e.epochCounter),
    i;
  try {
    i = Yr(e.key, o, t).decrypt(n);
  } catch {
    return null;
  } finally {
    de(o);
  }
  try {
    let f = i[0];
    if (!$i(f)) return null;
    let s = i.slice(Vn);
    try {
      ji(e, f);
    } catch (c) {
      throw (de(s), c);
    }
    return { message: s, tag: f };
  } finally {
    de(i);
  }
}
function tn(e) {
  if (!e || typeof e !== 'object') throw TypeError('invalid stream state');
  if (e.key instanceof Uint8Array) de(e.key);
  if (e.noncePrefix instanceof Uint8Array) de(e.noncePrefix);
  e.finalized = !0;
}
function Ki(e, n, r, t, o) {
  let i = Vf(o, t),
    f = Zt(wt, n, r, i, $e + ve);
  try {
    return {
      direction: e,
      key: f.slice(0, $e),
      noncePrefix: f.slice($e, $e + ve),
      signature: t,
      counter: 0n,
      epochCounter: 0n,
      rekeyInterval: o,
      rekeyCount: 0n,
      finalized: !1,
    };
  } finally {
    de(f);
  }
}
function ji(e, n) {
  if (((e.counter += 1n), (e.epochCounter += 1n), n === en || e.counter > Gr)) {
    tn(e);
    return;
  }
  if (n === Pi || e.epochCounter >= e.rekeyInterval) Hf(e);
}
function Hf(e) {
  let n = new Uint8Array($r.byteLength + e.signature.byteLength);
  (n.set($r, 0), n.set(e.signature, $r.byteLength));
  let r = new Uint8Array(ve + Yn + 8),
    t;
  try {
    r.set(e.noncePrefix, 0);
    let o = new DataView(r.buffer, r.byteOffset, r.byteLength);
    (Yi(o, ve, e.counter),
      o.setBigUint64(ve + Yn, e.epochCounter, !1),
      (t = Zt(wt, e.key, r, n, $e + ve)));
    let i = t.slice(0, $e),
      f;
    try {
      f = t.slice($e, $e + ve);
    } catch (s) {
      throw (de(i), s);
    }
    (de(e.key, e.noncePrefix),
      (e.key = i),
      (e.noncePrefix = f),
      (e.epochCounter = 0n),
      (e.rekeyCount += 1n));
  } finally {
    if ((de(r), t)) de(t);
  }
}
function Vf(e, n) {
  let r = new Uint8Array(Hn.byteLength + 8 + n.byteLength);
  return (
    r.set(Hn, 0),
    new DataView(r.buffer, r.byteOffset, r.byteLength).setBigUint64(Hn.byteLength, e, !1),
    r.set(n, Hn.byteLength + 8),
    r
  );
}
function Hi(e, n) {
  let r = new Uint8Array(Kf);
  return (
    new DataView(r.buffer, r.byteOffset, r.byteLength).setBigUint64(ve, n, !1), r.set(e, 0), r
  );
}
function Vi(e, n, r) {
  let t = r ? r.byteLength : 0,
    o = new Uint8Array(e.byteLength + Yn + t);
  o.set(e, 0);
  let i = new DataView(o.buffer, o.byteOffset, o.byteLength);
  if ((Yi(i, e.byteLength, n), r && t > 0)) o.set(r, e.byteLength + Yn);
  return o;
}
function Yi(e, n, r) {
  (e.setBigUint64(n, r >> 64n, !1), e.setBigUint64(n + 8, r & jf, !1));
}
function $i(e) {
  return e === $n || e === en || e === Pi;
}
function zi(e) {
  let n = e?.signature !== void 0 ? e.signature : vi;
  if ((Ge(n, 'signature'), n.byteLength === 0)) throw RangeError('signature must not be empty');
  let r = e?.rekeyInterval !== void 0 ? e.rekeyInterval : Df;
  if (typeof r !== 'bigint') throw TypeError('rekeyInterval must be a bigint');
  if (r < 1n || r > zr) throw RangeError(`rekeyInterval must be between 1n and ${zr.toString()}n`);
  return { signature: n.slice(), rekeyInterval: r };
}
function Ge(e, n, r) {
  if (!(e instanceof Uint8Array)) throw TypeError(`${n} must be a Uint8Array`);
  if (r !== void 0 && e.byteLength !== r) throw RangeError(`${n} must be ${r} bytes`);
}
function qi(e, n) {
  if (!e || typeof e !== 'object') throw TypeError('invalid stream state');
  if (n !== void 0 && e.direction !== n) throw TypeError(`expected ${n} stream state`);
  if (e.direction !== 'push' && e.direction !== 'pull') throw TypeError('invalid stream direction');
  if (e.finalized) return;
  if (
    (Ge(e.key, 'state.key', $e),
    Ge(e.noncePrefix, 'state.noncePrefix', ve),
    Ge(e.signature, 'state.signature'),
    e.signature.byteLength === 0)
  )
    throw RangeError('state.signature must not be empty');
  if (typeof e.rekeyInterval !== 'bigint' || e.rekeyInterval < 1n || e.rekeyInterval > zr)
    throw RangeError('invalid state.rekeyInterval');
  if (typeof e.counter !== 'bigint' || e.counter < 0n) throw RangeError('invalid state.counter');
  if (
    typeof e.epochCounter !== 'bigint' ||
    e.epochCounter < 0n ||
    e.epochCounter >= e.rekeyInterval
  )
    throw RangeError('invalid state.epochCounter');
  if (typeof e.rekeyCount !== 'bigint' || e.rekeyCount < 0n)
    throw RangeError('invalid state.rekeyCount');
}
var zn = 300,
  Zr = 16,
  qn = {
    symmetric: 'da9422ccc3f3990b4034aa6cf9787d2521a05c20a590061d7fa4d56011c9e593',
    asymmetric: 'd833b386b10f5e5ce22f446638db35eb1aca901261e3a955e46bec4bb50e97bd',
  },
  nn = '.pslpts',
  ht = 64,
  Wr = 1,
  rn = 1,
  Pt = 16,
  rt = ht + rn + Pt,
  Gn = ve,
  Yf = 1665,
  Gi = rt + Zr + Gn,
  Xi = rt + Yf + Gn;
var Zi = (() => {
  let e =
      '0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0',
    n = new Uint8Array(256);
  for (let r = 0; r < 256; r++) n[r] = parseInt(e[r % 160], 16);
  return n;
})();
var $f = ['dkLen', 'key', 'salt', 'personalization'],
  Ae = Int32Array.from([
    4089235720, 1779033703, 2227873595, 3144134277, 4271175723, 1013904242, 1595750129, 2773480762,
    2917565137, 1359893119, 725511199, 2600822924, 4215389547, 528734635, 327033209, 1541459225,
  ]),
  zf = (() => {
    let e = new Uint8Array(192);
    for (let n = 0; n < 192; n++) e[n] = Zi[n] << 1;
    return e;
  })(),
  vt = Le;
function qf(e, n = {}, r, t, o) {
  if ((te(r), e <= 0 || e > r)) throw Error('"dkLen" must be 1..' + r + ', got ' + e);
  let { key: i, salt: f, personalization: s } = n;
  if (i !== void 0 && (i.length < 1 || i.length > r))
    throw Error('"key" expected to be undefined or of length=1..' + r);
  if (f !== void 0) ne(f, t, 'salt');
  if (s !== void 0) ne(s, o, 'personalization');
}
class Wi {
  S;
  buffer;
  buffer32;
  words;
  finished = !1;
  destroyed = !1;
  length = 0;
  pos = 0;
  blockLen;
  outputLen;
  canXOF = !1;
  constructor(e, n, r) {
    (te(e),
      te(n),
      (this.blockLen = e),
      (this.outputLen = n),
      (this.buffer = new Uint8Array(e)),
      (this.words = r || Uint32Array),
      (this.buffer32 = new this.words(this.buffer.buffer, 0, e >>> 2)));
  }
  update(e) {
    (_e(this), ne(e));
    let { blockLen: n, buffer: r, buffer32: t } = this,
      { length: o, byteOffset: i, buffer: f } = e;
    for (let s = 0; s < o;) {
      if (this.pos === n) (vt(t), this.compress(t, 0, !1), vt(t), (this.pos = 0));
      let c = Math.min(n - this.pos, o - s),
        l = i + s;
      if (c === n && !(l % 4) && s + c < o) {
        let u = new this.words(f, l, Math.floor((o - s) / 4));
        vt(u);
        for (let d = 0; s + n < o; d += t.length, s += n)
          ((this.length += n), this.compress(u, d, !1));
        vt(u);
        continue;
      }
      (r.set(s === 0 && c === o ? e : e.subarray(s, s + c), this.pos),
        (this.pos += c),
        (this.length += c),
        (s += c));
    }
    return this;
  }
  digestInto(e) {
    if ((_e(this), We(e, this), e.byteOffset & 3))
      throw RangeError('"output" expected 4-byte aligned byteOffset, got ' + e.byteOffset);
    let { pos: n, buffer32: r } = this;
    ((this.finished = !0), this.buffer.fill(0, n), vt(r), this.compress(r, 0, !0), vt(r));
    let t = this.get(),
      o = e === this.buffer ? r : At(e),
      i = Math.floor(this.outputLen / 4);
    for (let l = 0; l < i; l++) o[l] = ze(t[l]);
    let f = this.outputLen % 4;
    if (!f) return;
    let s = i * 4,
      c = t[i];
    for (let l = 0; l < f; l++) e[s + l] = c >>> (8 * l);
  }
  digest() {
    let { buffer: e, outputLen: n } = this;
    this.digestInto(e);
    let r = e.slice(0, n);
    return (this.destroy(), r);
  }
  _cloneInto(e) {
    let { buffer: n, length: r, finished: t, destroyed: o, outputLen: i, pos: f } = this;
    if (((e ||= new this.constructor({ dkLen: i })), this.S)) e.S.set(this.S);
    return (
      e.buffer.set(n),
      (e.destroyed = o),
      (e.finished = t),
      (e.length = r),
      (e.pos = f),
      (e.outputLen = i),
      e
    );
  }
  clone() {
    return this._cloneInto();
  }
}
class Qi extends Wi {
  S = Ae.slice();
  constructor(e = {}) {
    e = Bt({}, e, 'opts', $f);
    let n = e.dkLen === void 0 ? 64 : e.dkLen;
    super(128, n, Int32Array);
    qf(n, e, 64, 16, 16);
    let { key: r, personalization: t, salt: o } = e,
      i = 0;
    if (r !== void 0) (ne(r, void 0, 'key'), (i = r.length));
    let f = this.S;
    if (((f[0] ^= this.outputLen | (i << 8) | 65536 | 16777216), o !== void 0)) {
      let s = At(rr(o));
      for (let c = 0; c < 4; c++) f[8 + c] ^= ze(s[c]);
    }
    if (t !== void 0) {
      let s = At(rr(t));
      for (let c = 0; c < 4; c++) f[12 + c] ^= ze(s[c]);
    }
    if (r !== void 0) {
      let s = new Uint8Array(this.blockLen);
      (s.set(r), this.update(s), ce(s));
    }
  }
  get() {
    return this.S;
  }
  compress(e, n, r) {
    let t = this.length,
      o = this.S,
      i = o[0],
      f = o[1],
      s = o[2],
      c = o[3],
      l = o[4],
      u = o[5],
      d = o[6],
      b = o[7],
      w = o[8],
      _ = o[9],
      T = o[10],
      O = o[11],
      B = o[12],
      U = o[13],
      I = o[14],
      P = o[15],
      v = Ae[0],
      R = Ae[1],
      M = Ae[2],
      S = Ae[3],
      g = Ae[4],
      A = Ae[5],
      x = Ae[6],
      E = Ae[7],
      D = Ae[8] ^ (t | 0),
      k = Ae[9] ^ ((t / 4294967296) | 0),
      h = Ae[10],
      m = Ae[11],
      j = r ? ~Ae[12] : Ae[12],
      H = r ? ~Ae[13] : Ae[13],
      N = Ae[14],
      V = Ae[15],
      p = 0,
      a = 0,
      y = 0,
      L = zf;
    for (let F = 0; F < 192; F += 16)
      ((y = L[F]),
        (a = (i + w) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + e[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + _) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = k ^ f),
        (a = D ^ i),
        (k = a),
        (D = p),
        (a = (v + D) | 0),
        (R = (((R + k) | 0) + +(a >>> 0 < v >>> 0)) | 0),
        (v = a),
        (p = _ ^ R),
        (a = w ^ v),
        (_ = (p >>> 24) | (a << 8)),
        (w = (p << 8) | (a >>> 24)),
        (y = L[F + 1]),
        (a = (i + w) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + e[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + _) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = k ^ f),
        (a = D ^ i),
        (k = (p >>> 16) | (a << 16)),
        (D = (p << 16) | (a >>> 16)),
        (a = (v + D) | 0),
        (R = (((R + k) | 0) + +(a >>> 0 < v >>> 0)) | 0),
        (v = a),
        (p = _ ^ R),
        (a = w ^ v),
        (_ = (p << 1) | (a >>> 31)),
        (w = (p >>> 31) | (a << 1)),
        (y = L[F + 2]),
        (a = (s + T) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + e[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + O) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = m ^ c),
        (a = h ^ s),
        (m = a),
        (h = p),
        (a = (M + h) | 0),
        (S = (((S + m) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = O ^ S),
        (a = T ^ M),
        (O = (p >>> 24) | (a << 8)),
        (T = (p << 8) | (a >>> 24)),
        (y = L[F + 3]),
        (a = (s + T) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + e[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + O) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = m ^ c),
        (a = h ^ s),
        (m = (p >>> 16) | (a << 16)),
        (h = (p << 16) | (a >>> 16)),
        (a = (M + h) | 0),
        (S = (((S + m) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = O ^ S),
        (a = T ^ M),
        (O = (p << 1) | (a >>> 31)),
        (T = (p >>> 31) | (a << 1)),
        (y = L[F + 4]),
        (a = (l + B) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + e[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + U) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = H ^ u),
        (a = j ^ l),
        (H = a),
        (j = p),
        (a = (g + j) | 0),
        (A = (((A + H) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = U ^ A),
        (a = B ^ g),
        (U = (p >>> 24) | (a << 8)),
        (B = (p << 8) | (a >>> 24)),
        (y = L[F + 5]),
        (a = (l + B) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + e[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + U) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = H ^ u),
        (a = j ^ l),
        (H = (p >>> 16) | (a << 16)),
        (j = (p << 16) | (a >>> 16)),
        (a = (g + j) | 0),
        (A = (((A + H) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = U ^ A),
        (a = B ^ g),
        (U = (p << 1) | (a >>> 31)),
        (B = (p >>> 31) | (a << 1)),
        (y = L[F + 6]),
        (a = (d + I) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + e[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + P) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = V ^ b),
        (a = N ^ d),
        (V = a),
        (N = p),
        (a = (x + N) | 0),
        (E = (((E + V) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = P ^ E),
        (a = I ^ x),
        (P = (p >>> 24) | (a << 8)),
        (I = (p << 8) | (a >>> 24)),
        (y = L[F + 7]),
        (a = (d + I) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + e[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + P) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = V ^ b),
        (a = N ^ d),
        (V = (p >>> 16) | (a << 16)),
        (N = (p << 16) | (a >>> 16)),
        (a = (x + N) | 0),
        (E = (((E + V) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = P ^ E),
        (a = I ^ x),
        (P = (p << 1) | (a >>> 31)),
        (I = (p >>> 31) | (a << 1)),
        (y = L[F + 8]),
        (a = (i + T) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + e[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + O) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = V ^ f),
        (a = N ^ i),
        (V = a),
        (N = p),
        (a = (g + N) | 0),
        (A = (((A + V) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = O ^ A),
        (a = T ^ g),
        (O = (p >>> 24) | (a << 8)),
        (T = (p << 8) | (a >>> 24)),
        (y = L[F + 9]),
        (a = (i + T) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + e[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + O) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = V ^ f),
        (a = N ^ i),
        (V = (p >>> 16) | (a << 16)),
        (N = (p << 16) | (a >>> 16)),
        (a = (g + N) | 0),
        (A = (((A + V) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = O ^ A),
        (a = T ^ g),
        (O = (p << 1) | (a >>> 31)),
        (T = (p >>> 31) | (a << 1)),
        (y = L[F + 10]),
        (a = (s + B) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + e[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + U) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = k ^ c),
        (a = D ^ s),
        (k = a),
        (D = p),
        (a = (x + D) | 0),
        (E = (((E + k) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = U ^ E),
        (a = B ^ x),
        (U = (p >>> 24) | (a << 8)),
        (B = (p << 8) | (a >>> 24)),
        (y = L[F + 11]),
        (a = (s + B) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + e[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + U) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = k ^ c),
        (a = D ^ s),
        (k = (p >>> 16) | (a << 16)),
        (D = (p << 16) | (a >>> 16)),
        (a = (x + D) | 0),
        (E = (((E + k) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = U ^ E),
        (a = B ^ x),
        (U = (p << 1) | (a >>> 31)),
        (B = (p >>> 31) | (a << 1)),
        (y = L[F + 12]),
        (a = (l + I) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + e[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + P) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = m ^ u),
        (a = h ^ l),
        (m = a),
        (h = p),
        (a = (v + h) | 0),
        (R = (((R + m) | 0) + +(a >>> 0 < v >>> 0)) | 0),
        (v = a),
        (p = P ^ R),
        (a = I ^ v),
        (P = (p >>> 24) | (a << 8)),
        (I = (p << 8) | (a >>> 24)),
        (y = L[F + 13]),
        (a = (l + I) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + e[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + P) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = m ^ u),
        (a = h ^ l),
        (m = (p >>> 16) | (a << 16)),
        (h = (p << 16) | (a >>> 16)),
        (a = (v + h) | 0),
        (R = (((R + m) | 0) + +(a >>> 0 < v >>> 0)) | 0),
        (v = a),
        (p = P ^ R),
        (a = I ^ v),
        (P = (p << 1) | (a >>> 31)),
        (I = (p >>> 31) | (a << 1)),
        (y = L[F + 14]),
        (a = (d + w) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + e[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + _) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = H ^ b),
        (a = j ^ d),
        (H = a),
        (j = p),
        (a = (M + j) | 0),
        (S = (((S + H) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = _ ^ S),
        (a = w ^ M),
        (_ = (p >>> 24) | (a << 8)),
        (w = (p << 8) | (a >>> 24)),
        (y = L[F + 15]),
        (a = (d + w) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + e[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + _) | 0) + e[n + y + 1]) | 0) + p) | 0),
        (p = H ^ b),
        (a = j ^ d),
        (H = (p >>> 16) | (a << 16)),
        (j = (p << 16) | (a >>> 16)),
        (a = (M + j) | 0),
        (S = (((S + H) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = _ ^ S),
        (a = w ^ M),
        (_ = (p << 1) | (a >>> 31)),
        (w = (p >>> 31) | (a << 1)));
    ((o[0] ^= i ^ v),
      (o[1] ^= f ^ R),
      (o[2] ^= s ^ M),
      (o[3] ^= c ^ S),
      (o[4] ^= l ^ g),
      (o[5] ^= u ^ A),
      (o[6] ^= d ^ x),
      (o[7] ^= b ^ E),
      (o[8] ^= w ^ D),
      (o[9] ^= _ ^ k),
      (o[10] ^= T ^ h),
      (o[11] ^= O ^ m),
      (o[12] ^= B ^ j),
      (o[13] ^= U ^ H),
      (o[14] ^= I ^ N),
      (o[15] ^= P ^ V));
  }
  destroy() {
    ((this.destroyed = !0), ce(this.buffer32, this.S));
  }
}
var Ct = It((e) => new Qi(e));
var Xn = { Argon2d: 0, Argon2i: 1, Argon2id: 2 },
  sn = 4,
  Ji = (e, n = '') => {
    if (e === void 0) return Uint8Array.of();
    return yn(e, n);
  },
  K = new Int32Array(768),
  Ie = (e, n, r) =>
    (((e >>> 0) + 0.5) * 0.0000000004656612873077393 * ((n >>> 0) + 0.5) -
      (r ^ -2147483648) * 0.00000000023283064365386963) |
    0;
function Te(e, n) {
  ((e &= 511), (n &= 1023));
  let r = 0,
    t = 0,
    o = 0,
    i = K[e],
    f = K[e + 1],
    s = K[e + 2],
    c = K[e + 3],
    l = K[e + 4],
    u = K[e + 5],
    d = K[e + 6],
    b = K[e + 7],
    w = K[e + 8],
    _ = K[e + 9],
    T = K[e + 10],
    O = K[e + 11],
    B = K[e + 12],
    U = K[e + 13],
    I = K[e + 14],
    P = K[e + 15],
    v = K[e + 16],
    R = K[e + 17],
    M = K[e + 18],
    S = K[e + 19],
    g = K[e + 20],
    A = K[e + 21],
    x = K[e + 22],
    E = K[e + 23],
    D = K[e + 24],
    k = K[e + 25],
    h = K[e + 26],
    m = K[e + 27],
    j = K[e + 28],
    H = K[e + 29],
    N = K[e + 30],
    V = K[e + 31];
  for (let p = 0; ; p++) {
    if (
      ((r = (((i + w) | 0) + (Math.imul(i, w) << 1)) | 0),
      (f = (((f + _) | 0) + Ie(i, w, r)) | 0),
      (i = r),
      (o = k ^ f),
      (k = D ^ i),
      (D = o),
      (r = (((s + T) | 0) + (Math.imul(s, T) << 1)) | 0),
      (c = (((c + O) | 0) + Ie(s, T, r)) | 0),
      (s = r),
      (o = m ^ c),
      (m = h ^ s),
      (h = o),
      (r = (((l + B) | 0) + (Math.imul(l, B) << 1)) | 0),
      (u = (((u + U) | 0) + Ie(l, B, r)) | 0),
      (l = r),
      (o = H ^ u),
      (H = j ^ l),
      (j = o),
      (r = (((d + I) | 0) + (Math.imul(d, I) << 1)) | 0),
      (b = (((b + P) | 0) + Ie(d, I, r)) | 0),
      (d = r),
      (o = V ^ b),
      (V = N ^ d),
      (N = o),
      (r = (((v + D) | 0) + (Math.imul(v, D) << 1)) | 0),
      (R = (((R + k) | 0) + Ie(v, D, r)) | 0),
      (v = r),
      (o = _ ^ R),
      (t = w ^ v),
      (_ = (o >>> 24) | (t << 8)),
      (w = (o << 8) | (t >>> 24)),
      (r = (((M + h) | 0) + (Math.imul(M, h) << 1)) | 0),
      (S = (((S + m) | 0) + Ie(M, h, r)) | 0),
      (M = r),
      (o = O ^ S),
      (t = T ^ M),
      (O = (o >>> 24) | (t << 8)),
      (T = (o << 8) | (t >>> 24)),
      (r = (((g + j) | 0) + (Math.imul(g, j) << 1)) | 0),
      (A = (((A + H) | 0) + Ie(g, j, r)) | 0),
      (g = r),
      (o = U ^ A),
      (t = B ^ g),
      (U = (o >>> 24) | (t << 8)),
      (B = (o << 8) | (t >>> 24)),
      (r = (((x + N) | 0) + (Math.imul(x, N) << 1)) | 0),
      (E = (((E + V) | 0) + Ie(x, N, r)) | 0),
      (x = r),
      (o = P ^ E),
      (t = I ^ x),
      (P = (o >>> 24) | (t << 8)),
      (I = (o << 8) | (t >>> 24)),
      (r = (((i + w) | 0) + (Math.imul(i, w) << 1)) | 0),
      (f = (((f + _) | 0) + Ie(i, w, r)) | 0),
      (i = r),
      (o = k ^ f),
      (t = D ^ i),
      (k = (o >>> 16) | (t << 16)),
      (D = (o << 16) | (t >>> 16)),
      (r = (((s + T) | 0) + (Math.imul(s, T) << 1)) | 0),
      (c = (((c + O) | 0) + Ie(s, T, r)) | 0),
      (s = r),
      (o = m ^ c),
      (t = h ^ s),
      (m = (o >>> 16) | (t << 16)),
      (h = (o << 16) | (t >>> 16)),
      (r = (((l + B) | 0) + (Math.imul(l, B) << 1)) | 0),
      (u = (((u + U) | 0) + Ie(l, B, r)) | 0),
      (l = r),
      (o = H ^ u),
      (t = j ^ l),
      (H = (o >>> 16) | (t << 16)),
      (j = (o << 16) | (t >>> 16)),
      (r = (((d + I) | 0) + (Math.imul(d, I) << 1)) | 0),
      (b = (((b + P) | 0) + Ie(d, I, r)) | 0),
      (d = r),
      (o = V ^ b),
      (t = N ^ d),
      (V = (o >>> 16) | (t << 16)),
      (N = (o << 16) | (t >>> 16)),
      (r = (((v + D) | 0) + (Math.imul(v, D) << 1)) | 0),
      (R = (((R + k) | 0) + Ie(v, D, r)) | 0),
      (v = r),
      (o = _ ^ R),
      (t = w ^ v),
      (_ = (o << 1) | (t >>> 31)),
      (w = (o >>> 31) | (t << 1)),
      (r = (((M + h) | 0) + (Math.imul(M, h) << 1)) | 0),
      (S = (((S + m) | 0) + Ie(M, h, r)) | 0),
      (M = r),
      (o = O ^ S),
      (t = T ^ M),
      (O = (o << 1) | (t >>> 31)),
      (T = (o >>> 31) | (t << 1)),
      (r = (((g + j) | 0) + (Math.imul(g, j) << 1)) | 0),
      (A = (((A + H) | 0) + Ie(g, j, r)) | 0),
      (g = r),
      (o = U ^ A),
      (t = B ^ g),
      (U = (o << 1) | (t >>> 31)),
      (B = (o >>> 31) | (t << 1)),
      (r = (((x + N) | 0) + (Math.imul(x, N) << 1)) | 0),
      (E = (((E + V) | 0) + Ie(x, N, r)) | 0),
      (x = r),
      (o = P ^ E),
      (t = I ^ x),
      (P = (o << 1) | (t >>> 31)),
      (I = (o >>> 31) | (t << 1)),
      p)
    )
      break;
    ((t = w),
      (w = T),
      (T = B),
      (B = I),
      (I = t),
      (o = _),
      (_ = O),
      (O = U),
      (U = P),
      (P = o),
      (t = v),
      (v = g),
      (g = t),
      (t = M),
      (M = x),
      (x = t),
      (o = R),
      (R = A),
      (A = o),
      (o = S),
      (S = E),
      (E = o),
      (t = N),
      (N = j),
      (j = h),
      (h = D),
      (D = t),
      (o = V),
      (V = H),
      (H = m),
      (m = k),
      (k = o));
  }
  ((K[n] = i),
    (K[n + 1] = f),
    (K[n + 2] = s),
    (K[n + 3] = c),
    (K[n + 32] = l),
    (K[n + 33] = u),
    (K[n + 34] = d),
    (K[n + 35] = b),
    (K[n + 64] = I),
    (K[n + 65] = P),
    (K[n + 66] = w),
    (K[n + 67] = _),
    (K[n + 96] = T),
    (K[n + 97] = O),
    (K[n + 98] = B),
    (K[n + 99] = U),
    (K[n + 128] = g),
    (K[n + 129] = A),
    (K[n + 130] = x),
    (K[n + 131] = E),
    (K[n + 160] = v),
    (K[n + 161] = R),
    (K[n + 162] = M),
    (K[n + 163] = S),
    (K[n + 192] = h),
    (K[n + 193] = m),
    (K[n + 194] = j),
    (K[n + 195] = H),
    (K[n + 224] = N),
    (K[n + 225] = V),
    (K[n + 226] = D),
    (K[n + 227] = k));
}
function on(e, n, r, t, o) {
  ((n &= 1073741823), (r &= 1073741823), (t &= 1073741823));
  for (let i = 0; i < 256; i += 4)
    ((K[i] = e[n + i] ^ e[r + i]),
      (K[i + 1] = e[n + i + 1] ^ e[r + i + 1]),
      (K[i + 2] = e[n + i + 2] ^ e[r + i + 2]),
      (K[i + 3] = e[n + i + 3] ^ e[r + i + 3]));
  if (
    (Te(0, 256),
    Te(32, 260),
    Te(64, 264),
    Te(96, 268),
    Te(128, 272),
    Te(160, 276),
    Te(192, 280),
    Te(224, 284),
    Te(256, 512),
    Te(288, 516),
    Te(320, 520),
    Te(352, 524),
    Te(384, 528),
    Te(416, 532),
    Te(448, 536),
    Te(480, 540),
    o)
  )
    for (let i = 0; i < 256; i += 4)
      ((e[t + i] ^= K[i] ^ K[512 + i]),
        (e[t + i + 1] ^= K[i + 1] ^ K[513 + i]),
        (e[t + i + 2] ^= K[i + 2] ^ K[514 + i]),
        (e[t + i + 3] ^= K[i + 3] ^ K[515 + i]));
  else
    for (let i = 0; i < 256; i += 4)
      ((e[t + i] = K[i] ^ K[512 + i]),
        (e[t + i + 1] = K[i + 1] ^ K[513 + i]),
        (e[t + i + 2] = K[i + 2] ^ K[514 + i]),
        (e[t + i + 3] = K[i + 3] ^ K[515 + i]));
}
function es(e, n) {
  let r = Dt(e),
    t = new Uint32Array(1),
    o = Dt(t);
  t[0] = ze(n);
  let i = Ct.create({ dkLen: Math.min(n, 64) }),
    f;
  try {
    f = i.update(o).update(r).digest();
  } catch (c) {
    throw (i.destroy(), c);
  }
  if (n <= 64) return f;
  let s;
  try {
    ((s = new Uint8Array(n)), s.set(f.subarray(0, 32)));
    let c = 32,
      l = Ct.create(),
      u = Ct.create();
    try {
      for (; n - c > 64; c += 32)
        (l._cloneInto(u).update(f).digestInto(f), s.set(f.subarray(0, 32), c));
    } finally {
      (u.destroy(), l.destroy());
    }
    let d = Ct.create({ dkLen: n - c });
    try {
      d.update(f).digestInto(s.subarray(c));
    } finally {
      d.destroy();
    }
    return s;
  } catch (c) {
    if (s) ce(s);
    throw c;
  } finally {
    ce(f, t);
  }
}
function Gf(e, n, r, t, o, i, f = !1) {
  let s;
  if (e === 0)
    if (n === 0) s = o - 1;
    else if (f) s = n * t + o - 1;
    else s = n * t + (o == 0 ? -1 : 0);
  else if (f) s = r - t + o - 1;
  else s = r - t + (o == 0 ? -1 : 0);
  let c = e !== 0 && n !== sn - 1 ? (n + 1) * t : 0,
    l = Math.imul(i, i),
    u = ((i * i - (l >>> 0)) * 0.00000000023283064365386963 + 0.5) >>> 0,
    d = Math.imul(s, u),
    b = ((s * u - (d >>> 0)) * 0.00000000023283064365386963 + 0.5) | 0,
    w = c + (s - 1 - b);
  return w >= r ? w - r : w;
}
var Xf = 4294967296,
  Zf = 1048576,
  Wf = 1073741824;
function Xe(e) {
  return Number.isSafeInteger(e) && e >= 0 && e < Xf;
}
var Qf = [
  't',
  'm',
  'p',
  'version',
  'key',
  'personalization',
  'dkLen',
  'asyncTick',
  'maxmem',
  'onProgress',
];
function Jf(e = {}) {
  e = Bt({}, e, 'opts', Qf);
  let n = Object.assign(Object.create(null), {
    t: 3,
    m: Zf,
    p: 1,
    version: 19,
    dkLen: 32,
    maxmem: Wf,
    asyncTick: 10,
  });
  for (let [l, u] of Object.entries(e)) if (u !== void 0) n[l] = u;
  let { dkLen: r, p: t, m: o, t: i, version: f, onProgress: s, asyncTick: c } = n;
  if ((te(r, 'dkLen'), te(t, 'p'), te(o, 'm'), te(i, 't'), !Xe(r) || r < 4))
    throw RangeError('"dkLen" must be 4..');
  if ((it(r, 'dkLen'), !Xe(t) || t < 1 || t >= Math.pow(2, 24)))
    throw RangeError('"p" must be 1..2^24');
  if (!Xe(o)) throw RangeError('"m" must be 0..2^32');
  if (!Xe(i) || i < 1) throw RangeError('"t" (iterations) must be 1..2^32');
  if (s !== void 0 && typeof s !== 'function') throw TypeError('"onProgress" must be a function');
  if ((te(c, 'asyncTick'), !Xe(o) || o < 8 * t))
    throw RangeError('"m" (memory) must be at least 8*p bytes');
  if ((te(f, 'version'), f !== 16 && f !== 19))
    throw RangeError('"version" must be 0x10 or 0x13, got ' + f);
  return n;
}
function ec(e, n, r, t) {
  let o = [],
    i = new Uint32Array(1),
    f = Dt(i),
    s,
    c,
    l = !1,
    u = (d, b) => {
      if (typeof d === 'string') o.push(b);
      return b;
    };
  try {
    let d = u(e, yn(e, 'password')),
      b = u(n, yn(n, 'salt'));
    if (!Xe(d.length)) throw RangeError('"password" must be less of length 1..4Gb');
    if (!Xe(b.length) || b.length < 8) throw RangeError('"salt" must be of length 8..4Gb');
    if (!Object.values(Xn).includes(r)) throw Error('"type" was invalid');
    let {
        p: w,
        dkLen: _,
        m: T,
        t: O,
        version: B,
        key: U,
        personalization: I,
        maxmem: P,
        onProgress: v,
        asyncTick: R,
      } = Jf(t),
      M = U;
    U = u(M, Ji(M, 'key'));
    let S = I;
    if (((I = u(S, Ji(S, 'personalization'))), !Xe(U.length)))
      throw RangeError('"key" must be of length 0..4Gb');
    if (!Xe(I.length)) throw RangeError('"personalization" must be of length 0..4Gb');
    s = Ct.create();
    for (let g of [w, _, T, O, B, r]) ((i[0] = ze(g)), s.update(f));
    for (let g of [d, b, U, I]) ((i[0] = ze(g.length)), s.update(f).update(g));
    return (
      (c = new Uint32Array(18)),
      s.digestInto(Dt(c)),
      (l = !0),
      { H0: c, p: w, dkLen: _, m: T, t: O, version: B, maxmem: P, onProgress: v, asyncTick: R }
    );
  } finally {
    if (s) s.destroy();
    if ((ce(i, ...o), !l && c)) ce(c);
  }
}
function tc(e, n, r, t) {
  let {
      H0: o,
      p: i,
      dkLen: f,
      m: s,
      t: c,
      version: l,
      maxmem: u,
      onProgress: d,
      asyncTick: b,
    } = ec(e, n, r, t),
    w;
  try {
    let _ = i,
      T = 4 * i * Math.floor(s / (sn * i)),
      O = Math.floor(T / i),
      B = Math.floor(O / sn),
      U = T * 1024;
    if ((te(u, 'maxmem'), !Xe(u))) throw RangeError('"maxmem" expected <2**32, got ' + u);
    if (U > u) throw RangeError('"maxmem" limit was hit: memUsed(mP*1024)=' + U + ', maxmem=' + u);
    if (f > u) throw RangeError('"maxmem" limit was hit: dkLen=' + f + ', maxmem=' + u);
    w = new Int32Array(U / 4);
    for (let P = 0; P < i; P++) {
      let v = 256 * O * P;
      o[17] = ze(P);
      for (let R = 0; R < 2; R++) {
        o[16] = ze(R);
        let M = es(o, 1024);
        try {
          w.set(Le(At(M)), v + R * 256);
        } finally {
          ce(M);
        }
      }
    }
    let I;
    if (d) {
      let P = c * sn * i * B - 2 * i,
        v = Math.max(Math.floor(P / 1e4), 1),
        R = 0;
      I = () => {
        if ((R++, d && (!(R % v) || R === P))) d(R / P);
      };
    }
    return {
      type: r,
      mP: T,
      p: i,
      t: c,
      version: l,
      B: w,
      laneLen: O,
      lanes: _,
      segmentLen: B,
      dkLen: f,
      perBlock: I,
      asyncTick: b,
    };
  } catch (_) {
    if (w) ce(w);
    throw _;
  } finally {
    ce(o);
  }
}
function nc(e, n, r, t) {
  let o = new Uint32Array(256);
  try {
    for (let i = 0; i < n; i++) for (let f = 0; f < 256; f++) o[f] ^= e[256 * (r * i + r - 1) + f];
    return es(Le(o), t);
  } finally {
    ce(o);
  }
}
async function rc(e, n, r, t) {
  let o = new Int32Array(1024),
    i = tc(n, r, e, t),
    {
      mP: f,
      p: s,
      t: c,
      version: l,
      B: u,
      laneLen: d,
      lanes: b,
      segmentLen: w,
      perBlock: _,
      asyncTick: T,
    } = i;
  try {
    ((o[262] = f), (o[264] = c), (o[266] = e));
    let O = Date.now();
    for (let B = 0; B < c; B++) {
      let U = B > 0 && l === 19;
      o[256] = B;
      for (let I = 0; I < sn; I++) {
        o[260] = I;
        let P = e == Xn.Argon2i || (e == Xn.Argon2id && B === 0 && I < 2);
        for (let v = 0; v < s; v++) {
          ((o[258] = v), (o[268] = 0));
          let R = 0;
          if (B === 0 && I === 0) {
            if (((R = 2), P)) (o[268]++, on(o, 256, 512, 768, !1), on(o, 768, 512, 0, !1));
          }
          let M = v * d,
            S = M + d - 1,
            g = M + I * w + R,
            A = g === M ? S : g - 1;
          for (let x = R; x < w; x++, g++) {
            if (_) (ce(K), _());
            let E, D;
            if (P) {
              let H = x & 127;
              if (H === 0) (o[268]++, on(o, 256, 512, 768, !1), on(o, 768, 512, 0, !1));
              ((E = o[2 * H] >>> 0), (D = o[2 * H + 1] >>> 0));
            } else {
              let H = 256 * A;
              ((E = u[H] >>> 0), (D = u[H + 1] >>> 0));
            }
            let k = B === 0 && I === 0 ? v : b === 1 ? 0 : D % b,
              h = Gf(B, I, d, w, x, E, k === v),
              m = d * k + h;
            (on(u, 256 * A, 256 * m, g * 256, U), (A = g));
            let j = Date.now() - O;
            if (j >= 0 && j < T) continue;
            (ce(K), await go(), (O = Date.now()));
          }
        }
      }
    }
    return nc(u, s, d, i.dkLen);
  } finally {
    ce(K, o, u);
  }
}
var ts = (e, n, r = {}) => rc(Xn.Argon2id, e, n, r);
var oc = /^[A-Za-z0-9+/]+={0,2}$/,
  ic = /-----(?:BEGIN|END)\s/,
  sc =
    /^\uFEFF?\s*-----BEGIN (PUBLIC KEY|PRIVATE KEY)-----([\s\S]*?)-----END (PUBLIC KEY|PRIVATE KEY)-----\s*$/,
  fc = { 'PUBLIC KEY': 'public', 'PRIVATE KEY': 'private' };
function cc(e) {
  let n = e.replace(/\s+/g, '');
  if (!n || n.length % 4 !== 0 || !oc.test(n)) return;
  let r;
  try {
    return (
      (r = Uint8Array.fromBase64(n, { lastChunkHandling: 'strict' })), r.length > 0 ? n : void 0
    );
  } catch {
    return;
  } finally {
    r?.fill(0);
  }
}
function ac(e, n) {
  if (typeof e !== 'string') return;
  let r = sc.exec(e);
  if (!r) return;
  let t = r[1],
    o = r[2],
    i = r[3];
  if (t !== i) return;
  let f = fc[t];
  if (n && f !== n) return;
  let s = cc(o);
  if (!s) return;
  return { type: f, label: t, key: s };
}
function Qr(e, n) {
  if (typeof e !== 'string') return;
  let r = e.replace(/^\uFEFF/, '').trim();
  if (!r) return;
  if (ic.test(r)) return ac(r, n)?.key;
  return r;
}
async function Jr(e, n) {
  if (!Zn(e)) throw RangeError('Password must not be empty');
  return ts(e, n, { m: 65536, dkLen: 32, t: 3, p: 1 });
}
function fn(e) {
  let n = new TextEncoder().encode('paslaptis-hpq-file-key');
  return Zt(wt, e, void 0, n, 32);
}
function Zn(e) {
  return typeof e === 'string' && e.length > 0;
}
function ns(e) {
  let n = Qr(e, 'public');
  if (!n) return;
  try {
    let r = Uint8Array.fromBase64(n);
    return r.length === Nt.lengths.publicKey ? r : void 0;
  } catch {
    return;
  }
}
function rs(e) {
  let n = Qr(e, 'private');
  if (!n) return;
  try {
    let r = Uint8Array.fromBase64(n);
    if (r.length !== Nt.lengths.secretKey) {
      r.fill(0);
      return;
    }
    return r;
  } catch {
    return;
  }
}
var lc = new TextEncoder(),
  Sl = new TextDecoder('utf-8', { fatal: !0 }),
  _l = ht + rn;
function os(e) {
  return e <= 31 || (e >= 127 && e <= 159);
}
function Wn(e) {
  if (typeof e !== 'string' || !e) return 'download';
  let n = '';
  for (let t of e) if (!os(t.charCodeAt(0))) n += t;
  let r =
    n
      .split(/[/\\]+/)
      .filter(Boolean)
      .at(-1)
      ?.trim() ?? '';
  if (!r || r === '.' || r === '..') return 'download';
  return r;
}
function Qn(e) {
  if (!e || lc.encode(e).byteLength > Pt) return !1;
  for (let n of e) {
    let r = n.charCodeAt(0);
    if (os(r) || n === '.' || n === '/' || n === '\\' || /\s/.test(n)) return !1;
  }
  return !0;
}
function is(e) {
  let n = Wn(e),
    r = n.lastIndexOf('.');
  if (r > 0 && r < n.length - 1) {
    let t = n.slice(0, r),
      o = n.slice(r + 1);
    if (t !== '.' && t !== '..' && t.trim().length > 0 && Qn(o)) return { stem: t, extension: o };
  }
  return { stem: n, extension: '' };
}
function Jn(e, n) {
  return new Promise((r, t) => {
    setTimeout(() => {
      Promise.resolve().then(n).then(r, t);
    }, e);
  });
}
function cn(e) {
  if (e instanceof Uint8Array) return e;
  if (ArrayBuffer.isView(e)) return new Uint8Array(e.buffer, e.byteOffset, e.byteLength);
  return new Uint8Array(e);
}
var xt = globalThis,
  uc = `${xt.location.origin}/file`,
  to = new TextEncoder(),
  dc = new TextDecoder(),
  hc = new TextDecoder('utf-8', { fatal: !0 }),
  ss = ht + rn,
  re = {};
xt.addEventListener('install', (e) => {
  e.waitUntil(xt.skipWaiting());
});
xt.addEventListener('activate', (e) => {
  e.waitUntil(xt.clients.claim());
});
xt.addEventListener('fetch', (e) => {
  if (!e.request.url.startsWith(uc)) return;
  let n,
    r = new ReadableStream({
      start(o) {
        ((n = o), (re.controller = o));
      },
      cancel() {
        if (re.controller === n) re.controller = void 0;
      },
    }),
    t = new Response(r, { headers: { 'Content-Disposition': Mc(re.filename) } });
  e.respondWith(t);
});
xt.addEventListener('message', (e) => {
  let n = pc(e);
  if (n) e.waitUntil(n);
  return;
});
function pc(e) {
  let n = Lc(e);
  if (!n || !Oc(e.data)) return;
  let r = e.data;
  switch (r.cmd) {
    case 'INIT_ASYMMETRIC_ENCRYPTION':
      return Jn(zn, () => {
        gc(n, r.remotePublicKey, r.chunk, r.last);
      });
    case 'INIT_SYMMETRIC_ENCRYPTION':
      return Jn(zn, () => mc(n, r.password, r.chunk, r.last));
    case 'PROCEED_ENCRYPTION':
      xc(n, r.chunk, r.last);
      return;
    case 'PREPARE_FILE_NAME_ENCRYPTION':
      yc(n, r.filename);
      return;
    case 'PREPARE_FILE_NAME_DECRYPTION':
      bc(n, r.filename, r.prefix);
      return;
    case 'CHECK_FILE':
      Sc(n, r.prefix);
      return;
    case 'TEST_SYMMETRIC_DECRYPTION':
      return _c(n, r.password, r.fileHeader, r.chunk, r.last);
    case 'TEST_ASYMMETRIC_DECRYPTION':
      Bc(n, r.secretKey, r.fileHeader, r.chunk, r.last);
      return;
    case 'INIT_SYMMETRIC_DECRYPTION':
      return Ic(n, r.password, r.fileHeader, r.chunk, r.last);
    case 'INIT_ASYMMETRIC_DECRYPTION':
      return Jn(zn, () => {
        Tc(n, r.secretKey, r.fileHeader, r.chunk, r.last);
      });
    case 'PROCEED_DECRYPTION':
      ws(n, r.chunk, r.last);
      return;
    case 'PING':
      return;
  }
}
function er() {
  let e = re.controller;
  if (e) return e;
  throw TypeError('stream does not exist');
}
function fs(e) {
  let n = re.state;
  if (!n) throw Error('Secret stream is not initialized');
  if (n.direction !== e) throw Error('Incorrect stream state');
  return n;
}
function yc(e, n) {
  let { stem: r, extension: t } = is(n);
  ((re.filename = `${r}${nn}`), (re.extension = t), Ce(e, 'FILE_PREPARED_ENCRYPTION'));
}
function bc(e, n, r) {
  let t = oo(r);
  if (t.error) {
    ((re.filename = void 0), Ce(e, t.error));
    return;
  }
  ((re.filename = Nc(n, t.extension)), Ce(e, 'FILE_PREPARED_DECRYPTION'));
}
function wc(e) {
  return e ? en : $n;
}
function no(e, n) {
  if (re.state) tn(re.state);
  ((re.state = e), (re.aad = n));
}
function cs() {
  if (re.state) (tn(re.state), (re.state = void 0));
  ((re.aad = void 0), (re.extension = void 0));
}
function ro(e, n, r) {
  let t = Fi(fs('push'), cn(n), wc(r), re.aad),
    o = er();
  if ((o.enqueue(t), r)) {
    (o.close(),
      (re.controller = void 0),
      (re.state = void 0),
      (re.aad = void 0),
      (re.extension = void 0),
      Ce(e, 'ENCRYPTION_FINISHED'));
    return;
  }
  Ce(e, 'ENCRYPTION_CONTINUE');
}
function gc(e, n, r, t) {
  let o = ns(n);
  if (!o) {
    eo(e, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }
  let i;
  try {
    i = Nt.encapsulate(o);
  } catch {
    eo(e, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }
  let { cipherText: f, sharedSecret: s } = i,
    c;
  try {
    c = fn(s);
    let l = er(),
      u = as('asymmetric', re.extension ?? ''),
      { state: d, header: b } = Xr(c);
    (no(d, u.slice()), l.enqueue(u), l.enqueue(f), l.enqueue(b), ro(e, r, t));
  } finally {
    if ((de(s), c)) de(c);
  }
}
async function mc(e, n, r, t) {
  if (!Zn(n)) {
    eo(e, 'INVALID_PASSWORD');
    return;
  }
  let o = Ft(Zr),
    i = await Jr(n, o),
    f;
  try {
    f = fn(i);
    let s = er(),
      c = as('symmetric', re.extension ?? ''),
      { state: l, header: u } = Xr(f);
    (no(l, c.slice()), s.enqueue(c), s.enqueue(o), s.enqueue(u), ro(e, r, t));
  } finally {
    if ((de(i), f)) de(f);
  }
}
function xc(e, n, r) {
  ro(e, n, r);
}
function eo(e, n) {
  (re.controller?.error(Error('Encryption failed')), (re.controller = void 0), cs(), Ce(e, n));
}
function Ec(e) {
  let n = new Uint8Array(Pt);
  if (!e) return n;
  if (!Qn(e)) throw RangeError('Invalid file extension');
  return (n.set(to.encode(e), 0), n);
}
function Ac(e) {
  if (e.byteLength !== Pt) return;
  let n = e.indexOf(0);
  if (n !== -1) {
    for (let o = n + 1; o < e.byteLength; o++) if (e[o] !== 0) return;
  }
  let r = n === -1 ? e : e.subarray(0, n);
  if (r.byteLength === 0) return '';
  let t;
  try {
    t = hc.decode(r);
  } catch {
    return;
  }
  return Qn(t) ? t : void 0;
}
function as(e, n = '') {
  let r = new Uint8Array(rt);
  return (r.set(to.encode(qn[e]), 0), (r[ht] = Wr), r.set(Ec(n), ss), r);
}
function oo(e) {
  if (!ms(e)) return { error: 'INVALID_FILE' };
  let n = cn(e),
    r = Rc(n.subarray(0, ht));
  if (!r) return { error: 'INVALID_FILE' };
  if (n[ht] !== Wr) return { error: 'UNSUPPORTED_FILE_VERSION' };
  if (n.byteLength < rt) return { error: 'INVALID_FILE' };
  let t = Ac(n.subarray(ss, rt));
  if (t === void 0) return { error: 'INVALID_FILE' };
  return { kind: r, extension: t, prefixBytes: n.subarray(0, rt) };
}
function Sc(e, n) {
  let r = oo(n);
  if (r.error) {
    Ce(e, r.error);
    return;
  }
  Ce(e, r.kind === 'symmetric' ? 'SYMMETRIC_FILE' : 'ASYMMETRIC_FILE');
}
function ls(e, n) {
  if (!ms(e)) return;
  let r = cn(e),
    t = n === 'symmetric' ? Gi : Xi;
  if (r.length !== t) return;
  let o = oo(r);
  if (o.error || o.kind !== n) return;
  let i = t - Gn;
  return {
    keyMaterial: r.subarray(rt, i),
    streamHeader: r.subarray(i),
    aad: o.prefixBytes.slice(),
  };
}
function us(e, n, r) {
  return { state: Ci(n, e), aad: r };
}
async function ds(e, n) {
  if (!Zn(e)) return { error: 'INVALID_PASSWORD' };
  let r = ls(n, 'symmetric');
  if (!r) return { error: 'INVALID_FILE' };
  let t = await Jr(e, r.keyMaterial),
    o;
  try {
    return ((o = fn(t)), us(o, r.streamHeader, r.aad));
  } finally {
    if ((de(t), o)) de(o);
  }
}
function hs(e, n) {
  let r = rs(e);
  if (!r) return { error: 'INVALID_SECRET_KEY' };
  let t, o;
  try {
    let i = ls(n, 'asymmetric');
    if (!i) return { error: 'INVALID_FILE' };
    try {
      t = Nt.decapsulate(i.keyMaterial, r);
    } catch {
      return { error: 'INVALID_FILE' };
    }
    return ((o = fn(t)), us(o, i.streamHeader, i.aad));
  } finally {
    if ((de(r), t)) de(t);
    if (o) de(o);
  }
}
function ps(e, n, r, t) {
  let o;
  try {
    o = Di(e, cn(n), t);
  } catch {
    return;
  }
  if (!o) return;
  if ((o.tag === en) !== r) {
    de(o.message);
    return;
  }
  return o.message;
}
function ys(e, n, r, t, o) {
  if (n.error) {
    Ce(e, n.error);
    return;
  }
  let i;
  try {
    ((i = ps(n.state, r, t, n.aad)), Ce(e, i ? 'DECRYPTION_TEST_PASSED' : o));
  } finally {
    if (i) de(i);
    tn(n.state);
  }
}
async function _c(e, n, r, t, o) {
  let i = await ds(n, r);
  ys(e, i, t, o, 'WRONG_PASSWORD');
}
function Bc(e, n, r, t, o) {
  let i = hs(n, r);
  ys(e, i, t, o, 'WRONG_SECRET_KEY');
}
function bs(e, n, r, t) {
  if (n.error) {
    gs(e, n.error);
    return;
  }
  (no(n.state, n.aad), ws(e, r, t));
}
async function Ic(e, n, r, t, o) {
  let i = await ds(n, r);
  bs(e, i, t, o);
}
function Tc(e, n, r, t, o) {
  let i = hs(n, r);
  bs(e, i, t, o);
}
function ws(e, n, r) {
  let t = ps(fs('pull'), n, r, re.aad);
  if (!t) {
    gs(e, 'DECRYPTION_FAILED');
    return;
  }
  let o = er();
  if ((o.enqueue(t), r)) {
    (o.close(),
      (re.controller = void 0),
      (re.state = void 0),
      (re.aad = void 0),
      Ce(e, 'DECRYPTION_FINISHED'));
    return;
  }
  Ce(e, 'DECRYPTION_CONTINUE');
}
function gs(e, n) {
  (re.controller?.error(Error('Decryption failed')), (re.controller = void 0), cs(), Ce(e, n));
}
function Ce(e, n) {
  e.postMessage({ reply: n });
}
function Oc(e) {
  return typeof e === 'object' && e !== null && 'cmd' in e && typeof e.cmd === 'string';
}
function Lc(e) {
  let n = e.source;
  if (n && 'id' in n && 'postMessage' in n) return n;
  return null;
}
function ms(e) {
  return e instanceof ArrayBuffer || ArrayBuffer.isView(e);
}
function Rc(e) {
  let n = dc.decode(e);
  if (n === qn.symmetric) return 'symmetric';
  if (n === qn.asymmetric) return 'asymmetric';
  return;
}
var kc = new Set(
  Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~', (e) =>
    e.charCodeAt(0),
  ),
);
function Uc(e) {
  let n = "UTF-8''";
  for (let r of to.encode(e))
    n += kc.has(r) ? String.fromCharCode(r) : `%${r.toString(16).toUpperCase().padStart(2, '0')}`;
  return n;
}
function Mc(e) {
  let n = Wn(e),
    r = '';
  for (let t of n) {
    let o = t.charCodeAt(0),
      i = o >= 32 && o <= 126 && t !== '"' && t !== '\\' && t !== ';';
    r += i ? t : '_';
  }
  if (r === n) return `attachment; filename="${r}"`;
  return `attachment; filename="${r}"; filename*=${Uc(n)}`;
}
function Nc(e, n) {
  let r = Wn(e),
    t = r.toLowerCase().endsWith(nn) ? r.slice(0, -nn.length) : r,
    o = !t || !t.trim() || t === '.' || t === '..' ? 'download' : t;
  return n ? `${o}.${n}` : o;
}
