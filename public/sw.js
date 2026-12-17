/*! noble-ciphers - MIT License (c) 2023 Paul Miller (paulmillr.com) */ function cn(t) {
  return (
    t instanceof Uint8Array ||
    (ArrayBuffer.isView(t) &&
      t.constructor.name === 'Uint8Array' &&
      'BYTES_PER_ELEMENT' in t &&
      t.BYTES_PER_ELEMENT === 1)
  );
}
var an = (t) => (t ? `"${t}" ` : '');
function so(t, n = '') {
  if (typeof t !== 'boolean') throw TypeError(an(n) + 'expected boolean, got type=' + typeof t);
  return t;
}
function ln(t, n = '') {
  if (typeof t !== 'number') throw TypeError(an(n) + 'expected number, got ' + typeof t);
  if (!Number.isSafeInteger(t) || t < 0)
    throw RangeError(an(n) + 'expected integer >= 0, got ' + t);
  return t;
}
function Ut(t, n, r = '') {
  if (cn(t) && (n === void 0 || t.length === n)) return t;
  if (n !== void 0) ln(n, 'length');
  let e = cn(t),
    o = n !== void 0 ? ` of length ${n}` : '',
    i = e ? `length=${t.length}` : `type=${typeof t}`,
    f = an(r) + 'expected Uint8Array' + o + ', got ' + i;
  if (!e) throw TypeError(f);
  throw RangeError(f);
}
function un(t) {
  return new Uint32Array(t.buffer, t.byteOffset, Math.floor(t.byteLength / 4));
}
function dt(...t) {
  for (let n = 0; n < t.length; n++) t[n].fill(0);
}
var re = (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function ms(t) {
  return (
    ((t << 24) & 4278190080) | ((t << 8) & 16711680) | ((t >>> 8) & 65280) | ((t >>> 24) & 255)
  );
}
function xs(t) {
  for (let n = 0; n < t.length; n++) t[n] = ms(t[n]);
  return t;
}
var dn = re ? (t) => t : xs;
function he(t, n) {
  if (!t.byteLength || !n.byteLength) return !1;
  return (
    t.buffer === n.buffer &&
    t.byteOffset < n.byteOffset + n.byteLength &&
    n.byteOffset < t.byteOffset + t.byteLength
  );
}
function fo(t, n) {
  if (((t = Ut(t)), (n = Ut(n)), t.length !== n.length)) return !1;
  let r = 0;
  for (let e = 0; e < t.length; e++) r |= t[e] ^ n[e];
  return r === 0;
}
function tr(t, n, r = 0) {
  for (let e = r; e < t.length; e++)
    if (cn(t[e])) throw TypeError(n ? 'AAD expected as a single argument' : 'AAD not supported');
}
function Es(t) {
  if (!t) return !0;
  let n = Error('cannot encrypt() twice with same key + nonce');
  throw (Object.defineProperty(n, 'code', { value: 'ERR_CIPHER_ENCRYPT_TWICE' }), n);
}
var co = (t, n) => {
  function r(e, ...o) {
    if ((Ut(e, void 0, 'key'), t.nonceLength !== void 0)) {
      let d = o[0];
      (Ut(d, t.varSizeNonce ? void 0 : t.nonceLength, 'nonce'), (o[0] = uo(d)));
    }
    let i = t.tagLength,
      f = t.nonceLength !== void 0 ? 1 : 0;
    if (!t.withAAD) tr(o, !1, f);
    if (t.withAAD && o[f] !== void 0) Ut(o[f], void 0, 'AAD');
    let s = n(e, ...o),
      c = (d, b) => {
        if (b !== void 0) {
          if (d !== 2) throw TypeError('cipher output not supported');
          Ut(b, void 0, 'output');
        }
      },
      l = !1;
    return {
      encrypt(d, b) {
        return ((l = Es(l)), Ut(d, void 0, 'data'), c(s.encrypt.length, b), s.encrypt(d, b));
      },
      decrypt(d, b) {
        if ((Ut(d, void 0, 'data'), i && d.length < i))
          throw Error('"ciphertext" expected length >= tagLength=' + i);
        return (c(s.decrypt.length, b), s.decrypt(d, b));
      },
    };
  }
  return (Object.assign(r, t), r);
};
function ao(t, n, r = !0) {
  if ((ln(t, 'expectedLength'), so(r, 'onlyAligned'), n === void 0)) return new Uint8Array(t);
  if ((Ut(n, t, 'output'), r && !lo(n))) throw Error('invalid output, must be aligned');
  return n;
}
function lo(t) {
  return t.byteOffset % 4 === 0;
}
function uo(t) {
  Ut(t);
  let n = new Uint8Array(t.length);
  return (n.set(t), n);
}
function De(t = 32) {
  ln(t, 'bytesLength');
  let n = typeof globalThis === 'object' ? globalThis.crypto : null;
  if (typeof n?.getRandomValues !== 'function')
    throw Error('crypto.getRandomValues must be defined');
  if (t > 65536) throw RangeError(`"bytesLength" expected <= 65536, got ${t}`);
  return n.getRandomValues(new Uint8Array(t));
}
function it(t, n) {
  return (t << n) | (t >>> (32 - n));
}
function er(t, n, r, e, o) {
  let i = ao(t, n, !1);
  if (n && (he(i, r) || he(i, e)))
    throw RangeError('output overlapping key or nonce is not supported');
  if (n && o && he(i, o)) throw RangeError('output overlapping AAD is not supported');
  return i;
}
var ho = 4194304,
  Mt = 0.0000002384185791015625,
  As = 0.00000000023283064365386963;
function po(t, n) {
  let r = 0;
  for (let i = 0; i < 5; i++) {
    let f = t[n + i] + r;
    ((r = Math.floor(f * Mt)), (t[n + i] = f - r * ho));
  }
  let e = t[n + 5] + r;
  ((r = Math.floor(e / 1048576)), (t[n + 5] = e - r * 1048576));
  let o = t[n] + r * 5;
  ((r = Math.floor(o * Mt)), (t[n] = o - r * ho));
  for (let i = 1; i < 5; i++) {
    let f = t[n + i] + r;
    ((r = f >>> 22), (t[n + i] = f & 4194303));
  }
  ((e = t[n + 5] + r),
    (r = e >>> 20),
    (t[n + 5] = e & 1048575),
    (o = t[n] + r * 5),
    (r = o >>> 22),
    (t[n] = o & 4194303),
    (t[n + 1] += r));
}
function Ss(t) {
  let n = t[6],
    r = t[7],
    e = t[8],
    o = t[9],
    i = t[10],
    f = t[11],
    s = 20 * r,
    c = 20 * e,
    l = 20 * o,
    u = 20 * i,
    d = 20 * f;
  ((t[12] = n * n + r * d + e * u + o * l + i * c + f * s),
    (t[13] = n * r + r * n + e * d + o * u + i * l + f * c),
    (t[14] = n * e + r * r + e * n + o * d + i * u + f * l),
    (t[15] = n * o + r * e + e * r + o * n + i * d + f * u),
    (t[16] = n * i + r * o + e * e + o * r + i * n + f * d),
    (t[17] = n * f + r * i + e * o + o * e + i * r + f * n),
    po(t, 12));
}
function nr(t, n, r) {
  let e = t[0],
    o = t[1],
    i = t[2],
    f = t[3],
    s = t[4],
    c = t[5],
    l = t[6],
    u = t[7],
    d = t[8],
    b = t[9],
    w = t[10],
    _ = t[11],
    O = t[12],
    T = t[13],
    B = t[14],
    U = t[15],
    I = t[16],
    v = t[17],
    P = 20 * u,
    L = 20 * d,
    M = 20 * b,
    S = 20 * w,
    g = 20 * _,
    A = 20 * T,
    x = 20 * B,
    E = 20 * U,
    F = 20 * I,
    k = 20 * v;
  for (let h = 0; h < r; h += 8) {
    let m = n[h],
      K = n[h + 1],
      H = n[h + 2],
      N = n[h + 3],
      V = n[h + 4],
      p = n[h + 5],
      a = n[h + 6],
      y = n[h + 7];
    ((e += m & 4194303),
      (o += ((m >>> 22) | (K << 10)) & 4194303),
      (i += ((K >>> 12) | (H << 20)) & 4194303),
      (f += (H >>> 2) & 4194303),
      (s += ((H >>> 24) | (N << 8)) & 4194303),
      (c += (N >>> 14) | 262144));
    let R = V & 4194303,
      D = ((V >>> 22) | (p << 10)) & 4194303,
      Y = ((p >>> 12) | (a << 20)) & 4194303,
      q = (a >>> 2) & 4194303,
      G = ((a >>> 24) | (y << 8)) & 4194303,
      W = (y >>> 14) | 262144,
      Z =
        e * O +
        o * k +
        i * F +
        f * E +
        s * x +
        c * A +
        R * l +
        D * g +
        Y * S +
        q * M +
        G * L +
        W * P,
      tt =
        e * T +
        o * O +
        i * k +
        f * F +
        s * E +
        c * x +
        R * u +
        D * l +
        Y * g +
        q * S +
        G * M +
        W * L,
      J =
        e * B +
        o * T +
        i * O +
        f * k +
        s * F +
        c * E +
        R * d +
        D * u +
        Y * l +
        q * g +
        G * S +
        W * M,
      ft =
        e * U +
        o * B +
        i * T +
        f * O +
        s * k +
        c * F +
        R * b +
        D * d +
        Y * u +
        q * l +
        G * g +
        W * S,
      at =
        e * I +
        o * U +
        i * B +
        f * T +
        s * O +
        c * k +
        R * w +
        D * b +
        Y * d +
        q * u +
        G * l +
        W * g,
      lt =
        e * v +
        o * I +
        i * U +
        f * B +
        s * T +
        c * O +
        R * _ +
        D * w +
        Y * b +
        q * d +
        G * u +
        W * l,
      X = (Z * Mt) | 0,
      ot = (tt * Mt) | 0,
      st = (J * Mt) | 0,
      ut = (ft * Mt) | 0,
      St = (at * Mt) | 0,
      Ft = (lt * Mt) | 0,
      xt = (Z & 4194303) + Ft * 20,
      pt = (tt & 4194303) + X,
      yt = (J & 4194303) + ot,
      Tt = (ft & 4194303) + st,
      oo = (at & 4194303) + ut,
      io = (lt & 4194303) + St;
    ((e = (xt & 4194303) + (io >>> 22) * 20),
      (o = (pt & 4194303) + (xt >>> 22)),
      (i = (yt & 4194303) + (pt >>> 22)),
      (f = (Tt & 4194303) + (yt >>> 22)),
      (s = (oo & 4194303) + (Tt >>> 22)),
      (c = (io & 4194303) + (oo >>> 22)));
  }
  ((t[0] = e), (t[1] = o), (t[2] = i), (t[3] = f), (t[4] = s), (t[5] = c));
}
function hn(t, n, r, e, o, i = 262144) {
  let f = t[6],
    s = t[7],
    c = t[8],
    l = t[9],
    u = t[10],
    d = t[11],
    b = 20 * s,
    w = 20 * c,
    _ = 20 * l,
    O = 20 * u,
    T = 20 * d,
    B = t[0] + (n & 4194303),
    U = t[1] + (((n >>> 22) | (r << 10)) & 4194303),
    I = t[2] + (((r >>> 12) | (e << 20)) & 4194303),
    v = t[3] + ((e >>> 2) & 4194303),
    P = t[4] + (((e >>> 24) | (o << 8)) & 4194303),
    L = t[5] + ((o >>> 14) | i),
    M = B * f + U * T + I * O + v * _ + P * w + L * b,
    S = B * s + U * f + I * T + v * O + P * _ + L * w,
    g = B * c + U * s + I * f + v * T + P * O + L * _,
    A = B * l + U * c + I * s + v * f + P * T + L * O,
    x = B * u + U * l + I * c + v * s + P * f + L * T,
    E = B * d + U * u + I * l + v * c + P * s + L * f,
    F = (M * Mt) | 0,
    k = (S * Mt) | 0,
    h = (g * Mt) | 0,
    m = (A * Mt) | 0,
    K = (x * Mt) | 0,
    H = (E * Mt) | 0,
    N = (M & 4194303) + H * 20,
    V = (S & 4194303) + F,
    p = (g & 4194303) + k,
    a = (A & 4194303) + h,
    y = (x & 4194303) + m,
    R = (E & 4194303) + K;
  ((t[0] = (N & 4194303) + (R >>> 22) * 20),
    (t[1] = (V & 4194303) + (N >>> 22)),
    (t[2] = (p & 4194303) + (V >>> 22)),
    (t[3] = (a & 4194303) + (p >>> 22)),
    (t[4] = (y & 4194303) + (a >>> 22)),
    (t[5] = (R & 4194303) + (y >>> 22)));
}
function rr(t, n, r, e, o, i) {
  if (
    ((n &= 268435455),
    (r &= 268435452),
    (e &= 268435452),
    (o &= 268435452),
    t.fill(0, 0, 6),
    (t[6] = n & 4194303),
    (t[7] = ((n >>> 22) | (r << 10)) & 4194303),
    (t[8] = ((r >>> 12) | (e << 20)) & 4194303),
    (t[9] = (e >>> 2) & 4194303),
    (t[10] = ((e >>> 24) | (o << 8)) & 4194303),
    (t[11] = o >>> 14),
    i)
  )
    Ss(t);
}
function yo(t, n, r, e) {
  po(t, 0);
  let o = t[0],
    i = t[1],
    f = t[2],
    s = t[3],
    c = t[4],
    l = t[5],
    u = o + 5,
    d = u >>> 22;
  u &= 4194303;
  let b = i + d;
  ((d = b >>> 22), (b &= 4194303));
  let w = f + d;
  ((d = w >>> 22), (w &= 4194303));
  let _ = s + d;
  ((d = _ >>> 22), (_ &= 4194303));
  let O = c + d;
  ((d = O >>> 22), (O &= 4194303));
  let T = l + d;
  ((d = T >>> 20), (T &= 1048575));
  let B = -d,
    U = ~B;
  ((o = (o & U) | (u & B)),
    (i = (i & U) | (b & B)),
    (f = (f & U) | (w & B)),
    (s = (s & U) | (_ & B)),
    (c = (c & U) | (O & B)),
    (l = (l & U) | (T & B)));
  let I = 0;
  for (let v = 0; v < 4; v++) {
    I =
      (v === 0
        ? (o | (i << 22)) >>> 0
        : v === 1
          ? ((i >>> 10) | (f << 12)) >>> 0
          : v === 2
            ? ((f >>> 20) | (s << 2) | (c << 24)) >>> 0
            : ((c >>> 8) | (l << 14)) >>> 0) +
      n[v] +
      Math.floor(I * As);
    let L = I | 0;
    ((r[e + v * 4] = L),
      (r[e + v * 4 + 1] = L >>> 8),
      (r[e + v * 4 + 2] = L >>> 16),
      (r[e + v * 4 + 3] = L >>> 24));
  }
}
function Fe(t, n, r, e, o, i = 20) {
  let f = t[0],
    s = t[1],
    c = t[2],
    l = t[3],
    u = n[0],
    d = n[1],
    b = n[2],
    w = n[3],
    _ = n[4],
    O = n[5],
    T = n[6],
    B = n[7],
    U = o,
    I = r[0],
    v = r[1],
    P = r[2],
    L = f,
    M = s,
    S = c,
    g = l,
    A = u,
    x = d,
    E = b,
    F = w,
    k = _,
    h = O,
    m = T,
    K = B,
    H = U,
    N = I,
    V = v,
    p = P;
  for (let y = 0; y < i; y += 2)
    ((L = (L + A) | 0),
      (H = it(H ^ L, 16)),
      (k = (k + H) | 0),
      (A = it(A ^ k, 12)),
      (L = (L + A) | 0),
      (H = it(H ^ L, 8)),
      (k = (k + H) | 0),
      (A = it(A ^ k, 7)),
      (M = (M + x) | 0),
      (N = it(N ^ M, 16)),
      (h = (h + N) | 0),
      (x = it(x ^ h, 12)),
      (M = (M + x) | 0),
      (N = it(N ^ M, 8)),
      (h = (h + N) | 0),
      (x = it(x ^ h, 7)),
      (S = (S + E) | 0),
      (V = it(V ^ S, 16)),
      (m = (m + V) | 0),
      (E = it(E ^ m, 12)),
      (S = (S + E) | 0),
      (V = it(V ^ S, 8)),
      (m = (m + V) | 0),
      (E = it(E ^ m, 7)),
      (g = (g + F) | 0),
      (p = it(p ^ g, 16)),
      (K = (K + p) | 0),
      (F = it(F ^ K, 12)),
      (g = (g + F) | 0),
      (p = it(p ^ g, 8)),
      (K = (K + p) | 0),
      (F = it(F ^ K, 7)),
      (L = (L + x) | 0),
      (p = it(p ^ L, 16)),
      (m = (m + p) | 0),
      (x = it(x ^ m, 12)),
      (L = (L + x) | 0),
      (p = it(p ^ L, 8)),
      (m = (m + p) | 0),
      (x = it(x ^ m, 7)),
      (M = (M + E) | 0),
      (H = it(H ^ M, 16)),
      (K = (K + H) | 0),
      (E = it(E ^ K, 12)),
      (M = (M + E) | 0),
      (H = it(H ^ M, 8)),
      (K = (K + H) | 0),
      (E = it(E ^ K, 7)),
      (S = (S + F) | 0),
      (N = it(N ^ S, 16)),
      (k = (k + N) | 0),
      (F = it(F ^ k, 12)),
      (S = (S + F) | 0),
      (N = it(N ^ S, 8)),
      (k = (k + N) | 0),
      (F = it(F ^ k, 7)),
      (g = (g + A) | 0),
      (V = it(V ^ g, 16)),
      (h = (h + V) | 0),
      (A = it(A ^ h, 12)),
      (g = (g + A) | 0),
      (V = it(V ^ g, 8)),
      (h = (h + V) | 0),
      (A = it(A ^ h, 7)));
  let a = 0;
  ((e[a++] = (f + L) | 0),
    (e[a++] = (s + M) | 0),
    (e[a++] = (c + S) | 0),
    (e[a++] = (l + g) | 0),
    (e[a++] = (u + A) | 0),
    (e[a++] = (d + x) | 0),
    (e[a++] = (b + E) | 0),
    (e[a++] = (w + F) | 0),
    (e[a++] = (_ + k) | 0),
    (e[a++] = (O + h) | 0),
    (e[a++] = (T + m) | 0),
    (e[a++] = (B + K) | 0),
    (e[a++] = (U + H) | 0),
    (e[a++] = (I + N) | 0),
    (e[a++] = (v + V) | 0),
    (e[a++] = (P + p) | 0));
}
var Xt = Uint32Array.of(1634760805, 857760878, 2036477234, 1797285236),
  Rt = new Uint32Array(8),
  jt = new Uint32Array(3),
  oe = new Uint32Array(4),
  _s = (() => oe.subarray(1))(),
  ie = new Uint8Array(64),
  bt = (() => new Uint32Array(ie.buffer))(),
  _o = new Uint8Array(4096),
  bo = (() => new Int32Array(_o.buffer))(),
  Wt = new Float64Array(18),
  pe = new Uint32Array(4),
  or = new Uint8Array(16);
function gt(t, n) {
  return t[n] | (t[n + 1] << 8) | (t[n + 2] << 16) | (t[n + 3] << 24);
}
var Bs = 274877906816;
function wo(t) {
  if (t > Bs) throw Error('arx: counter overflow');
}
function go(t, n, r) {
  if (t.length !== 32) Ut(t, 32, 'arx key');
  for (let e = 0; e < 8; e++) Rt[e] = gt(t, e * 4);
  if (r) {
    if (n.length !== 24) throw Error('arx: extended nonce must be 24 bytes');
    for (let e = 0; e < 4; e++) oe[e] = gt(n, e * 4);
    (Fe(Xt, Rt, _s, bt, oe[0]),
      (Rt[0] = (bt[0] - Xt[0]) | 0),
      (Rt[1] = (bt[1] - Xt[1]) | 0),
      (Rt[2] = (bt[2] - Xt[2]) | 0),
      (Rt[3] = (bt[3] - Xt[3]) | 0),
      (Rt[4] = (bt[12] - oe[0]) | 0),
      (Rt[5] = (bt[13] - oe[1]) | 0),
      (Rt[6] = (bt[14] - oe[2]) | 0),
      (Rt[7] = (bt[15] - oe[3]) | 0),
      (jt[0] = 0),
      (jt[1] = gt(n, 16)),
      (jt[2] = gt(n, 20)));
  } else {
    if (n.length !== 12) throw Error('arx: nonce must be 12 or 16 bytes');
    ((jt[0] = gt(n, 0)), (jt[1] = gt(n, 4)), (jt[2] = gt(n, 8)));
  }
}
function mo(t, n) {
  let r = t.length,
    e = r - (r % 64),
    o = 1;
  if (e > 0)
    if (re && ((t.byteOffset | n.byteOffset) & 3) === 0) {
      let f = un(t),
        s = un(n),
        c = e / 4;
      for (let l = 0; l < c; l += 16, o++) {
        Fe(Xt, Rt, jt, bt, o);
        for (let u = 0; u < 16; u++) s[l + u] = f[l + u] ^ bt[u];
      }
    } else
      for (let f = 0; f < e; f += 64, o++) {
        if ((Fe(Xt, Rt, jt, bt, o), !re)) dn(bt);
        for (let s = 0; s < 64; s++) n[f + s] = t[f + s] ^ ie[s];
      }
  let i = r - e;
  if (i > 0) {
    if ((Fe(Xt, Rt, jt, bt, o), !re)) dn(bt);
    for (let f = 0; f < i; f++) n[e + f] = t[e + f] ^ ie[f];
  }
}
function xo(t) {
  let n = t.length,
    r = 0;
  if (n >= 128 && re) {
    let i = n - (n % 32);
    if ((t.byteOffset & 3) === 0)
      (nr(Wt, new Int32Array(t.buffer, t.byteOffset, i / 4), i / 4), (r = i));
    else {
      for (; r < i;) {
        let f = Math.min(4096, i - r);
        (_o.set(t.subarray(r, r + f)), nr(Wt, bo, f >>> 2), (r += f));
      }
      bo.fill(0);
    }
  }
  let e = n - (n % 16);
  for (; r < e; r += 16) hn(Wt, gt(t, r), gt(t, r + 4), gt(t, r + 8), gt(t, r + 12));
  let o = n - e;
  if (o > 0) {
    bt.fill(0, 0, 4);
    for (let i = 0; i < o; i++) ie[i] = t[e + i];
    hn(Wt, gt(ie, 0), gt(ie, 4), gt(ie, 8), gt(ie, 12));
  }
}
function Eo(t, n, r, e, o) {
  let i = n ? n.length : 0,
    f = re && (t.length >= 128 || i >= 128);
  if (o) {
    for (let s = 0; s < 4; s++) pe[s] = gt(o, 16 + s * 4) >>> 0;
    rr(Wt, gt(o, 0), gt(o, 4), gt(o, 8), gt(o, 12), f);
  } else
    (Fe(Xt, Rt, jt, bt, 0),
      (pe[0] = bt[4]),
      (pe[1] = bt[5]),
      (pe[2] = bt[6]),
      (pe[3] = bt[7]),
      rr(Wt, bt[0] | 0, bt[1] | 0, bt[2] | 0, bt[3] | 0, f));
  if (i > 0) xo(n);
  if (t.length > 0) xo(t);
  (hn(
    Wt,
    i | 0,
    Math.floor(i / 4294967296) | 0,
    t.length | 0,
    Math.floor(t.length / 4294967296) | 0,
  ),
    yo(Wt, pe, r, e));
}
function Ao(t) {
  if ((Rt.fill(0), jt.fill(0), oe.fill(0), bt.fill(0), Wt.fill(0), pe.fill(0), t)) or.fill(0);
}
function So(t) {
  return t === void 0 ? void 0 : Ut(t, void 0, 'AAD').subarray(0, t.length);
}
function Is(t) {
  return (n, r, e, ...o) => (
    tr(o, !0),
    {
      encrypt(i, f) {
        let s = So(e),
          c = i.length;
        wo(c);
        let l = er(c + 16, f, n, r, s),
          u = l.subarray(0, c);
        try {
          go(n, r, t);
          let d = i;
          if (f && he(i, u) && i.byteOffset < u.byteOffset) (u.set(i), (d = u));
          return (mo(d, u), Eo(u, s, l, c), l);
        } finally {
          Ao(!1);
        }
      },
      decrypt(i, f) {
        let s = So(e),
          c = i.length - 16;
        wo(c);
        let l = er(c, f, n, r),
          u = i.subarray(0, c),
          d = i.subarray(c);
        try {
          if ((go(n, r, t), Eo(u, s, or, 0), !fo(d, or))) throw Error('invalid tag');
          let b = u;
          if (f && he(u, l) && u.byteOffset < l.byteOffset) (l.set(u), (b = l));
          return (mo(b, l), l);
        } finally {
          Ao(!0);
        }
      },
    }
  );
}
var ir = co({ blockSize: 64, nonceLength: 24, tagLength: 16, withAAD: !0 }, Is(!0));
function ye(t) {
  return (
    t instanceof Uint8Array ||
    (ArrayBuffer.isView(t) &&
      t.constructor.name === 'Uint8Array' &&
      'BYTES_PER_ELEMENT' in t &&
      t.BYTES_PER_ELEMENT === 1)
  );
}
var xe = (t) => (t ? `"${t}" ` : ''),
  sr = (t, n) => Object.prototype.hasOwnProperty.call(t, n);
function et(t, n = '') {
  if (typeof t !== 'number') throw TypeError(xe(n) + 'expected number, got ' + typeof t);
  if (!Number.isSafeInteger(t) || t < 0)
    throw RangeError(xe(n) + 'expected integer >= 0, got ' + t);
  return t;
}
function se(t, n = 'outputLen') {
  if ((et(t, n), t >= 536870912)) throw RangeError(xe(n) + 'expected fewer than 2^29 bytes');
  return t;
}
function pn(t, n = '') {
  if (typeof t !== 'boolean') throw TypeError(xe(n) + 'expected boolean, got type=' + typeof t);
  return t;
}
function nt(t, n, r = '') {
  if (ye(t) && (n === void 0 || t.length === n)) return t;
  if (n !== void 0) et(n, 'length');
  let e = ye(t),
    o = n !== void 0 ? ` of length ${n}` : '',
    i = e ? `length=${t.length}` : `type=${typeof t}`,
    f = xe(r) + 'expected Uint8Array' + o + ', got ' + i;
  if (!e) throw TypeError(f);
  throw RangeError(f);
}
function fr(t) {
  return Uint8Array.from(nt(t));
}
function Qt(t) {
  if (typeof t !== 'function' || typeof t.create !== 'function')
    throw TypeError('expected hash wrapped by utils.createHasher');
  if (Object.prototype.hasOwnProperty.call(t, 'tupleMode') && t.tupleMode)
    throw TypeError('expected a byte-stream hash');
  if ((et(t.outputLen), et(t.blockLen), t.outputLen < 1 || t.blockLen < 1))
    throw Error('hash blockLen / outputLen must be >= 1');
}
var Os = (t, n) => {
    if (
      t === null ||
      typeof t !== 'object' ||
      Array.isArray(t) ||
      Object.prototype.toString.call(t) !== '[object Object]'
    )
      throw TypeError(xe(n === 'object' ? '' : n) + 'expected object, got type=' + typeof t);
  },
  Bo = (t, n) => {
    if ((Os(t, n), ArrayBuffer.isView(t)))
      throw TypeError(`"${n}" expected object, got ArrayBuffer view`);
    if (sr(t, '__proto__')) throw TypeError(`"${n}.__proto__" is not allowed`);
  };
function _t(t, n = !0) {
  if (n !== !0 && n !== !1)
    throw TypeError('"checkFinished" expected boolean, got type=' + typeof n);
  if (t.destroyed) throw Error('hash was destroyed');
  if (n && t.finished) throw Error('digest() was already called');
}
function Jt(t, n) {
  nt(t, void 0, 'output');
  let r = n.outputLen;
  if (!(t.length >= r)) throw RangeError('"output" expected length >= ' + r);
}
function je(t) {
  return new Uint8Array(t.buffer, t.byteOffset, t.byteLength);
}
function Ee(t) {
  return new Uint32Array(t.buffer, t.byteOffset, Math.floor(t.byteLength / 4));
}
function Ae(t) {
  return new Int32Array(t.buffer, t.byteOffset, Math.floor(t.byteLength / 4));
}
function ct(...t) {
  for (let n = 0; n < t.length; n++) t[n].fill(0);
}
function cr(t) {
  return new DataView(t.buffer, t.byteOffset, t.byteLength);
}
var Se = (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function Oo(t) {
  return (
    ((t << 24) & 4278190080) | ((t << 8) & 16711680) | ((t >>> 8) & 65280) | ((t >>> 24) & 255)
  );
}
var zt = Se ? (t) => t : (t) => Oo(t) >>> 0;
function Ts(t) {
  for (let n = 0; n < t.length; n++) t[n] = Oo(t[n]);
  return t;
}
var Lt = Se ? (t) => t : Ts,
  To = (() =>
    typeof Uint8Array.from([]).toHex === 'function' && typeof Uint8Array.fromHex === 'function')(),
  Rs = Array.from({ length: 256 }, (t, n) => n.toString(16).padStart(2, '0'));
function Ke(t) {
  if ((nt(t), To)) return t.toHex();
  let n = [],
    r = '';
  for (let e of t) if ((n.push(Rs[e]), n.length === 4096)) ((r += n.join('')), (n.length = 0));
  return r + n.join('');
}
function Io(t) {
  return t >= 48 && t <= 57
    ? t - 48
    : t >= 65 && t <= 70
      ? t - 55
      : t >= 97 && t <= 102
        ? t - 87
        : void 0;
}
function ar(t) {
  if (typeof t !== 'string') throw TypeError('hex string expected, got ' + typeof t);
  if (To)
    try {
      return Uint8Array.fromHex(t);
    } catch (o) {
      if (o instanceof SyntaxError) throw RangeError(o.message);
      throw o;
    }
  let n = t.length,
    r = n / 2;
  if (n % 2) throw RangeError('hex string expected, got unpadded hex of length ' + n);
  let e = new Uint8Array(r);
  for (let o = 0, i = 0; o < r; o++, i += 2) {
    let f = Io(t.charCodeAt(i)),
      s = Io(t.charCodeAt(i + 1));
    if (f === void 0 || s === void 0) {
      let c = t[i] + t[i + 1];
      throw RangeError('hex string expected, got non-hex character "' + c + '" at index ' + i);
    }
    e[o] = f * 16 + s;
  }
  return e;
}
function Ro(t) {
  let n = globalThis;
  if (typeof n.scheduler?.yield === 'function') {
    let r = n.scheduler.yield();
    if (t) r.catch(t);
    return r;
  }
  return new Promise((r) => n.setTimeout(r, 0));
}
function Ls(t) {
  if (typeof t !== 'string') throw TypeError('string expected');
  let n = new TextEncoder().encode(t);
  try {
    return new Uint8Array(n);
  } finally {
    ct(n);
  }
}
function yn(t, n = '') {
  if (typeof t === 'string') return Ls(t);
  return nt(t, void 0, n);
}
function lr(...t) {
  let n = 0;
  for (let e = 0; e < t.length; e++) {
    let o = t[e];
    (nt(o), (n += o.length));
  }
  let r = new Uint8Array(n);
  for (let e = 0, o = 0; e < t.length; e++) {
    let i = t[e];
    (r.set(i, o), (o += i.length));
  }
  return r;
}
function _e(t, n, r = 'opts', e = []) {
  if ((Bo(t, 'defaults'), n !== void 0)) Bo(n, r);
  let o = Object.assign(Object.create(null), t, n);
  if (n === void 0) return o;
  let i = Object.getPrototypeOf(n);
  if (
    (i === Object.prototype || i === null) &&
    Object.getOwnPropertyNames(n).length === Object.keys(n).length
  )
    return o;
  for (let f of e.concat(Object.keys(t)))
    if (sr(n, f)) {
      if (!Object.prototype.propertyIsEnumerable.call(n, f)) o[f] = n[f];
    } else if (f in n)
      for (let s = i; s !== null; s = Object.getPrototypeOf(s)) {
        if (!sr(s, f)) continue;
        if (s === Object.prototype) break;
        throw TypeError(`"${f}" option must be an own property`);
      }
  return o;
}
function ur(t, n) {
  try {
    return (se(t.outputLen), t.update(n).digest());
  } catch (r) {
    throw (t.destroy(), r);
  }
}
function bn(t) {
  let n;
  try {
    return ((n = new Uint8Array(se(t.outputLen))), t.digestInto(n), n);
  } catch (r) {
    if (n) ct(n);
    throw (t.destroy(), r);
  }
}
function He(t, n, r, e = !1) {
  let o = Uint8Array.prototype,
    i = Object.getPrototypeOf,
    f = ArrayBuffer.isView,
    s = Object.prototype.hasOwnProperty,
    c = Object.getOwnPropertyDescriptor(i(o), Symbol.toStringTag).get;
  return Object.freeze(
    Object.assign(
      (u, d) =>
        (e && d !== void 0) ||
        !f(u) ||
        i(u) !== o ||
        c.call(u) !== 'Uint8Array' ||
        s.call(u, 'length') ||
        s.call(u, 'buffer') ||
        s.call(u, 'byteOffset') ||
        s.call(u, 'byteLength') ||
        u.length > n
          ? t(u, d)
          : r(u, u.length),
      t,
    ),
  );
}
function Lo(t, n, r) {
  let e = n(void 0);
  if (
    ((t.outputLen = e.outputLen),
    (t.blockLen = e.blockLen),
    (t.canXOF = e.canXOF),
    (t.create = (o) => n(o)),
    r)
  )
    Object.assign(t, r);
  return Object.freeze(t);
}
function Be(t, n) {
  return Lo(
    (e, o) => {
      let i = t(o);
      try {
        return i.update(e).digest();
      } catch (f) {
        throw (i.destroy(), f);
      }
    },
    t,
    n,
  );
}
function ko(t, n) {
  return Lo((e, o) => ur(t(o), e), t, n);
}
function wn(t = 32) {
  et(t, 'bytesLength');
  let n = typeof globalThis === 'object' ? globalThis.crypto : null;
  if (typeof n?.getRandomValues !== 'function')
    throw Error('crypto.getRandomValues must be defined');
  if (t > 65536) throw RangeError(`"bytesLength" expected <= 65536, got ${t}`);
  return n.getRandomValues(new Uint8Array(t));
}
var Ve = (t) => ({ oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, t]) });
class dr {
  oHash;
  iHash;
  blockLen;
  outputLen;
  canXOF = !1;
  finished = !1;
  destroyed = !1;
  constructor(t, n) {
    if (
      (Qt(t),
      nt(n, void 0, 'key'),
      (this.iHash = t.create()),
      typeof this.iHash.update !== 'function')
    )
      throw Error('expected Hash instance');
    ((this.blockLen = this.iHash.blockLen), (this.outputLen = this.iHash.outputLen));
    let r = this.blockLen,
      e = new Uint8Array(r),
      o,
      i;
    try {
      if (n.length > r) {
        let f = t.create();
        try {
          ((o = new Uint8Array(se(f.outputLen))), f.update(n).digestInto(o));
        } finally {
          f.destroy();
        }
      }
      e.set(o ?? n);
      for (let f = 0; f < e.length; f++) e[f] ^= 54;
      (this.iHash.update(e), (this.oHash = i = t.create()));
      for (let f = 0; f < e.length; f++) e[f] ^= 106;
      i.update(e);
    } catch (f) {
      throw (this.iHash.destroy(), i?.destroy(), f);
    } finally {
      if ((ct(e), o)) ct(o);
    }
  }
  update(t) {
    return (_t(this), this.iHash.update(t), this);
  }
  digestInto(t) {
    (_t(this), Jt(t, this), (this.finished = !0));
    let n = t.subarray(0, this.outputLen);
    (this.iHash.digestInto(n), this.oHash.update(n), this.oHash.digestInto(n), this.destroy());
  }
  digest() {
    return (_t(this), bn(this));
  }
  _cloneInto(t) {
    let n = t;
    t ||= Object.create(Object.getPrototypeOf(this), {});
    let {
      oHash: r,
      iHash: e,
      finished: o,
      destroyed: i,
      blockLen: f,
      outputLen: s,
      canXOF: c,
    } = this;
    return (
      (t = t),
      (t.finished = o),
      (t.destroyed = i),
      (t.blockLen = f),
      (t.outputLen = s),
      (t.canXOF = c),
      (t.oHash = r._cloneInto(n?.oHash)),
      (t.iHash = e._cloneInto(n?.iHash)),
      t
    );
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    ((this.destroyed = !0), this.oHash.destroy(), this.iHash.destroy());
  }
}
var Ye = (() => {
  let t = (n, r, e) => ur(new dr(n, r), e);
  return ((t.create = (n, r) => new dr(n, r)), t);
})();
var qe = Uint8Array.of(0),
  ks = Uint8Array.of();
function Us(t, n, r, e = 32, o) {
  (Qt(t), et(e, 'length'), nt(n, void 0, 'prk'));
  let i = t.outputLen;
  if (n.length < i) throw Error('"prk" must be at least HashLen octets');
  if (e > 255 * i) throw Error('Length must be <= 255*HashLen');
  let f = Math.ceil(e / i);
  if (r === void 0) r = ks;
  else nt(r, void 0, 'info');
  if (!f) {
    if (o) ct(n);
    return new Uint8Array();
  }
  let s = o && f === 1 ? n : new Uint8Array(f * i),
    { iHash: c, oHash: l } = Ye.create(t, n),
    u = o ? n : new Uint8Array(i),
    d = f > 1 ? o?.iHash || t.create() : void 0;
  for (let w = 0; w < f - 1; w++) {
    qe[0] = w + 1;
    let _ = c._cloneInto(d);
    if (w) _.update(u);
    (_.update(r).update(qe).digestInto(u),
      l._cloneInto(d).update(u).digestInto(u),
      s.set(u, i * w));
  }
  if (((qe[0] = f), f > 1)) c.update(u);
  if (
    (c.update(r).update(qe).digestInto(u),
    l.update(u).digestInto(u),
    s.set(u, i * (f - 1)),
    c.destroy(),
    l.destroy(),
    d?.destroy(),
    u !== s)
  )
    ct(u);
  if ((ct(qe), e === s.length)) return s;
  let b = s.slice(0, e);
  return (ct(s), b);
}
var ze = (t, n, r, e, o) => {
  if ((Qt(t), et(o, 'length'), r === void 0)) r = new Uint8Array(t.outputLen);
  let i = Ye.create(t, r).update(n);
  return Us(t, i.digest(), e, o, i);
};
var Ms = (t) => (t / 4294967296) | 0,
  Ns = (t) => t >>> 0;
function Uo(t, n, r, e) {
  let o = Ms(r),
    i = Ns(r);
  (t.setUint32(n, e ? i : o, e), t.setUint32(n + 4, e ? o : i, e));
}
class hr {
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
  constructor(t, n, r, e) {
    (et(t, 'blockLen'),
      et(n, 'outputLen'),
      et(r, 'padOffset'),
      pn(e, 'isLE'),
      (this.blockLen = t),
      (this.outputLen = n),
      (this.padOffset = r),
      (this.isLE = e),
      (this.buffer = new Uint8Array(t)),
      (this.view = cr(this.buffer)));
  }
  update(t) {
    (_t(this), nt(t));
    let { view: n, buffer: r, blockLen: e } = this,
      o = t.length,
      i = !1;
    for (let f = 0; f < o;) {
      let s = Math.min(e - this.pos, o - f);
      if (s === e) {
        if (o - f < 2 * e && t.byteLength - f >= e) {
          (r.set(o === e ? t : t.subarray(f, f + e)),
            this.process(n, 0),
            r.fill(0),
            (f += e),
            (i = !0));
          continue;
        }
        let c = cr(t);
        for (; e <= o - f; f += e) this.process(c, f);
        i = !0;
        continue;
      }
      if (
        (r.set(f === 0 && s === o ? t : t.subarray(f, f + s), this.pos),
        (this.pos += s),
        (f += s),
        this.pos === e)
      )
        (this.process(n, 0), (this.pos = 0), (i = !0));
    }
    if (((this.length += t.length), i)) this.roundClean();
    return this;
  }
  digestInto(t) {
    (_t(this), Jt(t, this), (this.finished = !0));
    let { buffer: n, view: r, blockLen: e, isLE: o } = this,
      { pos: i } = this;
    if (((n[i++] = 128), n.fill(0, i), this.padOffset > e - i)) (this.process(r, 0), n.fill(0));
    (Uo(r, e - 8, this.length * 8, o), this.process(r, 0), this.roundClean());
    let f = this.outputLen,
      s = f / 4,
      c = this.get();
    if (f % 4 || s > c.length) throw Error('invalid outputLen');
    for (let l = 0, u = 0; l < s; l++, u += 4) {
      let d = c[l];
      if (o) ((t[u] = d), (t[u + 1] = d >>> 8), (t[u + 2] = d >>> 16), (t[u + 3] = d >>> 24));
      else ((t[u] = d >>> 24), (t[u + 1] = d >>> 16), (t[u + 2] = d >>> 8), (t[u + 3] = d));
    }
  }
  digest() {
    let { buffer: t, outputLen: n } = this;
    this.digestInto(t);
    let r = t.slice(0, n);
    return (this.destroy(), r);
  }
  _cloneIntoMeta(t) {
    let { buffer: n, length: r, finished: e, destroyed: o, pos: i } = this;
    if (((t.destroyed = o), (t.finished = e), (t.length = r), (t.pos = i), i)) t.buffer.set(n);
    return t;
  }
  clone() {
    return this._cloneInto();
  }
}
var pr = Uint32Array.from([
  3418070365, 3238371032, 1654270250, 914150663, 2438529370, 812702999, 355462360, 4144912697,
  1731405415, 4290775857, 2394180231, 1750603025, 3675008525, 1694076839, 1203062813, 3204075428,
]);
function vs(t, n, r) {
  ((t[n] = r >>> 24), (t[n + 1] = r >>> 16), (t[n + 2] = r >>> 8), (t[n + 3] = r));
}
var Mo = (() => {
    let t = new Uint32Array(160),
      n = BigInt,
      r = n(2),
      e = n(3),
      o = n(4294967296);
    for (let i = 2, f = 0; f < 160; i++) {
      let s = 2;
      while (i % s) s++;
      if (s < i) continue;
      let c = n(i) << n(192),
        l = n(Math.ceil(Math.cbrt(i) * 1099511627776)) << n(24),
        u;
      do ((u = l), (l = (r * u + c / (u * u)) / e));
      while (l < u);
      ((t[f++] = Number(u / o)), (t[f++] = Number(u % o)));
    }
    return t;
  })(),
  gn = new Uint32Array(16),
  mn = new Uint32Array(16),
  Ps = new Int32Array(16),
  yr = !1;
function vo(t, n, r) {
  let e = t[0] | 0,
    o = t[1] | 0,
    i = t[2] | 0,
    f = t[3] | 0,
    s = t[4] | 0,
    c = t[5] | 0,
    l = t[6] | 0,
    u = t[7] | 0,
    d = t[8] | 0,
    b = t[9] | 0,
    w = t[10] | 0,
    _ = t[11] | 0,
    O = t[12] | 0,
    T = t[13] | 0,
    B = t[14] | 0,
    U = t[15] | 0;
  for (let v = 0; v < 80; v++) {
    let P = v & 15;
    if (v >= 16) {
      let m = n[(P + 1) & 15],
        K = r[(P + 1) & 15],
        H = n[(P + 14) & 15],
        N = r[(P + 14) & 15],
        V = (m >>> 1) ^ (K << 31) ^ (m >>> 8) ^ (K << 24) ^ (m >>> 7),
        p = (m << 31) ^ (K >>> 1) ^ (m << 24) ^ (K >>> 8) ^ (m << 25) ^ (K >>> 7),
        a = (H >>> 19) ^ (N << 13) ^ (H << 3) ^ (N >>> 29) ^ (H >>> 6),
        y = (H << 13) ^ (N >>> 19) ^ (H >>> 29) ^ (N << 3) ^ (H << 26) ^ (N >>> 6),
        R = r[(P + 9) & 15] + r[P] + (p >>> 0) + (y >>> 0);
      ((n[P] = n[(P + 9) & 15] + n[P] + V + a + ((R / 4294967296) | 0)), (r[P] = R));
    }
    let L = (d >>> 14) ^ (b << 18) ^ (d >>> 18) ^ (b << 14) ^ (d << 23) ^ (b >>> 9),
      M = (d << 18) ^ (b >>> 14) ^ (d << 14) ^ (b >>> 18) ^ (d >>> 9) ^ (b << 23),
      S = (U >>> 0) + Mo[2 * v + 1] + r[P] + ((T ^ (b & (_ ^ T))) >>> 0) + (M >>> 0),
      g = B + Mo[2 * v] + n[P] + (O ^ (d & (w ^ O))) + L,
      A = (e >>> 28) ^ (o << 4) ^ (e << 30) ^ (o >>> 2) ^ (e << 25) ^ (o >>> 7),
      x = (e << 4) ^ (o >>> 28) ^ (e >>> 2) ^ (o << 30) ^ (e >>> 7) ^ (o << 25),
      E = (e & i) ^ (s & (e ^ i)),
      F = (o & f) ^ (c & (o ^ f));
    ((B = O), (U = T), (O = w), (T = _), (w = d), (_ = b));
    let k = (u >>> 0) + S;
    ((d = (l + g + ((k / 4294967296) | 0)) | 0),
      (b = k | 0),
      (l = s),
      (u = c),
      (s = i),
      (c = f),
      (i = e),
      (f = o));
    let h = S + (x >>> 0) + (F >>> 0);
    ((e = (g + A + E + ((h / 4294967296) | 0)) | 0), (o = h | 0));
  }
  let I = (t[1] >>> 0) + (o >>> 0);
  ((t[0] += e + ((I / 4294967296) | 0)),
    (t[1] = I),
    (I = (t[3] >>> 0) + (f >>> 0)),
    (t[2] += i + ((I / 4294967296) | 0)),
    (t[3] = I),
    (I = (t[5] >>> 0) + (c >>> 0)),
    (t[4] += s + ((I / 4294967296) | 0)),
    (t[5] = I),
    (I = (t[7] >>> 0) + (u >>> 0)),
    (t[6] += l + ((I / 4294967296) | 0)),
    (t[7] = I),
    (I = (t[9] >>> 0) + (b >>> 0)),
    (t[8] += d + ((I / 4294967296) | 0)),
    (t[9] = I),
    (I = (t[11] >>> 0) + (_ >>> 0)),
    (t[10] += w + ((I / 4294967296) | 0)),
    (t[11] = I),
    (I = (t[13] >>> 0) + (T >>> 0)),
    (t[12] += O + ((I / 4294967296) | 0)),
    (t[13] = I),
    (I = (t[15] >>> 0) + (U >>> 0)),
    (t[14] += B + ((I / 4294967296) | 0)),
    (t[15] = I));
}
function No(t, n, r) {
  if (r + 4 <= n) return (t[r] << 24) | (t[r + 1] << 16) | (t[r + 2] << 8) | t[r + 3];
  let e = 0;
  for (let o = 0; o < 4 && r + o <= n; o++) e |= (r + o < n ? t[r + o] : 128) << (24 - 8 * o);
  return e;
}
function Cs(t, n, r, e, o, i, f) {
  o.set(r);
  let s = n < 112 ? 128 : 256;
  for (let l = 0; l < s; l += 128) {
    for (let u = 0; u < 16; u++) ((i[u] = No(t, n, l + u * 8)), (f[u] = No(t, n, l + u * 8 + 4)));
    if (l + 128 === s) f[15] = n * 8;
    vo(o, i, f);
  }
  let c = new Uint8Array(e);
  for (let l = 0; l < e; l += 4) vs(c, l, o[l >>> 2]);
  return c;
}
function Ds(t, n, r, e) {
  let o = !yr,
    i = o ? Ps : new Int32Array(16),
    f = o ? gn : new Uint32Array(16),
    s = o ? mn : new Uint32Array(16);
  if (o) yr = !0;
  try {
    return Cs(t, n, r, e, i, f, s);
  } finally {
    if ((ct(i, f, s), o)) yr = !1;
  }
}
function Fs(t, n) {
  let r = t.outputLen;
  return He(t, 239, (e, o) => Ds(e, o, n, r));
}
class Po extends hr {
  S;
  constructor(t, n) {
    super(128, t, 16, !1);
    this.S = new Int32Array(n);
  }
  get() {
    return this.S;
  }
  _cloneInto(t) {
    return ((t ||= new this.constructor()).S.set(this.S), this._cloneIntoMeta(t));
  }
  process(t, n) {
    for (let r = 0; r < 16; r++, n += 8) ((gn[r] = t.getUint32(n)), (mn[r] = t.getUint32(n + 4)));
    vo(this.S, gn, mn);
  }
  roundClean() {
    ct(gn, mn);
  }
  destroy() {
    ((this.destroyed = !0), ct(this.buffer, this.S));
  }
}
class Co extends Po {
  constructor() {
    super(48, pr);
  }
}
var be = Fs(
  Be(() => new Co(), Ve(2)),
  pr,
);
var Kt = 32,
  Nt = 16,
  En = 1,
  js = 16,
  Do = En + js,
  Sn = 0,
  $e = 1,
  Fo = 2,
  gr = new TextEncoder(),
  jo = gr.encode('paslaptis-secretstream-v1'),
  fa = jo.slice(),
  Ks = 1n << 20n,
  wr = 1n << 32n,
  mr = (1n << 128n) - 1n,
  Hs = 24,
  An = 16,
  Vs = 0xffffffffffffffffn,
  xn = gr.encode('paslaptis-secretstream-init-v1\x00'),
  br = gr.encode('paslaptis-secretstream-rekey-v1\x00');
function xr(t, n) {
  $t(t, 'key', Kt);
  let { signature: r, rekeyInterval: e } = Xo(n),
    o = De(Nt);
  return { state: Yo('push', t, o, r, e), header: o.slice() };
}
function Ko(t, n, r) {
  ($t(n, 'key', Kt), $t(t, 'header', Nt));
  let { signature: e, rekeyInterval: o } = Xo(r);
  return Yo('pull', n, t, e, o);
}
function Ho(t, n, r = Sn, e) {
  if ((Wo(t, 'push'), t.finalized)) throw Error('stream is already finalized');
  if (t.counter > mr) throw RangeError('stream counter exhausted');
  if (($t(n, 'message'), e !== void 0)) $t(e, 'additionalData');
  if (!Zo(r)) throw RangeError(`invalid stream tag: ${String(r)}`);
  let o = $o(t.signature, t.counter, e),
    i = new Uint8Array(En + n.byteLength),
    f,
    s;
  try {
    ((i[0] = r),
      i.set(n, En),
      (f = zo(t.noncePrefix, t.epochCounter)),
      (s = ir(t.key, f, o).encrypt(i)));
  } finally {
    if ((dt(i), f)) dt(f);
  }
  return (qo(t, r), s);
}
function Vo(t, n, r) {
  if ((Wo(t, 'pull'), r !== void 0)) $t(r, 'additionalData');
  if (t.finalized || t.counter > mr) return null;
  if (!(n instanceof Uint8Array) || n.byteLength < Do) return null;
  let e = $o(t.signature, t.counter, r),
    o = zo(t.noncePrefix, t.epochCounter),
    i;
  try {
    i = ir(t.key, o, e).decrypt(n);
  } catch {
    return null;
  } finally {
    dt(o);
  }
  try {
    let f = i[0];
    if (!Zo(f)) return null;
    let s = i.slice(En);
    try {
      qo(t, f);
    } catch (c) {
      throw (dt(s), c);
    }
    return { message: s, tag: f };
  } finally {
    dt(i);
  }
}
function Ge(t) {
  if (!t || typeof t !== 'object') throw TypeError('invalid stream state');
  if (t.key instanceof Uint8Array) dt(t.key);
  if (t.noncePrefix instanceof Uint8Array) dt(t.noncePrefix);
  t.finalized = !0;
}
function Yo(t, n, r, e, o) {
  let i = qs(o, e),
    f = ze(be, n, r, i, Kt + Nt);
  try {
    return {
      direction: t,
      key: f.slice(0, Kt),
      noncePrefix: f.slice(Kt, Kt + Nt),
      signature: e,
      counter: 0n,
      epochCounter: 0n,
      rekeyInterval: o,
      rekeyCount: 0n,
      finalized: !1,
    };
  } finally {
    dt(f);
  }
}
function qo(t, n) {
  if (((t.counter += 1n), (t.epochCounter += 1n), n === $e || t.counter > mr)) {
    Ge(t);
    return;
  }
  if (n === Fo || t.epochCounter >= t.rekeyInterval) Ys(t);
}
function Ys(t) {
  let n = new Uint8Array(br.byteLength + t.signature.byteLength);
  (n.set(br, 0), n.set(t.signature, br.byteLength));
  let r = new Uint8Array(Nt + An + 8),
    e;
  try {
    r.set(t.noncePrefix, 0);
    let o = new DataView(r.buffer, r.byteOffset, r.byteLength);
    (Go(o, Nt, t.counter),
      o.setBigUint64(Nt + An, t.epochCounter, !1),
      (e = ze(be, t.key, r, n, Kt + Nt)));
    let i = e.slice(0, Kt),
      f;
    try {
      f = e.slice(Kt, Kt + Nt);
    } catch (s) {
      throw (dt(i), s);
    }
    (dt(t.key, t.noncePrefix),
      (t.key = i),
      (t.noncePrefix = f),
      (t.epochCounter = 0n),
      (t.rekeyCount += 1n));
  } finally {
    if ((dt(r), e)) dt(e);
  }
}
function qs(t, n) {
  let r = new Uint8Array(xn.byteLength + 8 + n.byteLength);
  return (
    r.set(xn, 0),
    new DataView(r.buffer, r.byteOffset, r.byteLength).setBigUint64(xn.byteLength, t, !1),
    r.set(n, xn.byteLength + 8),
    r
  );
}
function zo(t, n) {
  let r = new Uint8Array(Hs);
  return (
    new DataView(r.buffer, r.byteOffset, r.byteLength).setBigUint64(Nt, n, !1), r.set(t, 0), r
  );
}
function $o(t, n, r) {
  let e = r ? r.byteLength : 0,
    o = new Uint8Array(t.byteLength + An + e);
  o.set(t, 0);
  let i = new DataView(o.buffer, o.byteOffset, o.byteLength);
  if ((Go(i, t.byteLength, n), r && e > 0)) o.set(r, t.byteLength + An);
  return o;
}
function Go(t, n, r) {
  (t.setBigUint64(n, r >> 64n, !1), t.setBigUint64(n + 8, r & Vs, !1));
}
function Zo(t) {
  return t === Sn || t === $e || t === Fo;
}
function Xo(t) {
  let n = t?.signature !== void 0 ? t.signature : jo;
  if (($t(n, 'signature'), n.byteLength === 0)) throw RangeError('signature must not be empty');
  let r = t?.rekeyInterval !== void 0 ? t.rekeyInterval : Ks;
  if (typeof r !== 'bigint') throw TypeError('rekeyInterval must be a bigint');
  if (r < 1n || r > wr) throw RangeError(`rekeyInterval must be between 1n and ${wr.toString()}n`);
  return { signature: n.slice(), rekeyInterval: r };
}
function $t(t, n, r) {
  if (!(t instanceof Uint8Array)) throw TypeError(`${n} must be a Uint8Array`);
  if (r !== void 0 && t.byteLength !== r) throw RangeError(`${n} must be ${r} bytes`);
}
function Wo(t, n) {
  if (!t || typeof t !== 'object') throw TypeError('invalid stream state');
  if (n !== void 0 && t.direction !== n) throw TypeError(`expected ${n} stream state`);
  if (t.direction !== 'push' && t.direction !== 'pull') throw TypeError('invalid stream direction');
  if (t.finalized) return;
  if (
    ($t(t.key, 'state.key', Kt),
    $t(t.noncePrefix, 'state.noncePrefix', Nt),
    $t(t.signature, 'state.signature'),
    t.signature.byteLength === 0)
  )
    throw RangeError('state.signature must not be empty');
  if (typeof t.rekeyInterval !== 'bigint' || t.rekeyInterval < 1n || t.rekeyInterval > wr)
    throw RangeError('invalid state.rekeyInterval');
  if (typeof t.counter !== 'bigint' || t.counter < 0n) throw RangeError('invalid state.counter');
  if (
    typeof t.epochCounter !== 'bigint' ||
    t.epochCounter < 0n ||
    t.epochCounter >= t.rekeyInterval
  )
    throw RangeError('invalid state.epochCounter');
  if (typeof t.rekeyCount !== 'bigint' || t.rekeyCount < 0n)
    throw RangeError('invalid state.rekeyCount');
}
var _n = 300,
  Er = 16,
  Bn = {
    symmetric: 'da9422ccc3f3990b4034aa6cf9787d2521a05c20a590061d7fa4d56011c9e593',
    asymmetric: 'd833b386b10f5e5ce22f446638db35eb1aca901261e3a955e46bec4bb50e97bd',
  },
  Ze = '.pslpts',
  Ie = 64,
  Ar = 1,
  Sr = 1,
  Oe = 16,
  fe = Ie + Sr + Oe,
  In = Nt,
  zs = 1665,
  Qo = fe + Er + In,
  Jo = fe + zs + In;
var $s = new TextEncoder();
function ti(t) {
  return t <= 31 || (t >= 127 && t <= 159);
}
function On(t) {
  if (typeof t !== 'string' || !t) return 'download';
  let n = '';
  for (let e of t) if (!ti(e.charCodeAt(0))) n += e;
  let r =
    n
      .split(/[/\\]+/)
      .filter(Boolean)
      .at(-1)
      ?.trim() ?? '';
  if (!r || r === '.' || r === '..') return 'download';
  return r;
}
function Tn(t) {
  if (!t || $s.encode(t).byteLength > Oe) return !1;
  for (let n of t) {
    let r = n.charCodeAt(0);
    if (ti(r) || n === '.' || n === '/' || n === '\\' || /\s/.test(n)) return !1;
  }
  return !0;
}
function ei(t) {
  let n = On(t),
    r = n.lastIndexOf('.');
  if (r > 0 && r < n.length - 1) {
    let e = n.slice(0, r),
      o = n.slice(r + 1);
    if (e !== '.' && e !== '..' && e.trim().length > 0 && Tn(o)) return { stem: e, extension: o };
  }
  return { stem: n, extension: '' };
}
function Rn(t, n) {
  return new Promise((r, e) => {
    setTimeout(() => {
      Promise.resolve().then(n).then(r, e);
    }, t);
  });
}
function Xe(t) {
  if (t instanceof Uint8Array) return t;
  if (ArrayBuffer.isView(t)) return new Uint8Array(t.buffer, t.byteOffset, t.byteLength);
  return new Uint8Array(t);
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ function kn(
  t,
  n,
  r = () => {},
) {
  if (!Array.isArray(t)) throw TypeError(`"${n}" expected array, got type=${typeof t}`);
  for (let e = 0; e < t.length; e++) r(t[e], `${n}[${e}]`);
  return t;
}
var Et = (t, n, r) => nt(t, n, r),
  le = et;
function oi(t, n = '') {
  if (typeof t !== 'string') {
    let r = n && `"${n}" `;
    throw TypeError(r + 'expected string, got type=' + typeof t);
  }
  return t;
}
function ce(t, n = 'object') {
  if (
    t === null ||
    typeof t !== 'object' ||
    Array.isArray(t) ||
    ArrayBuffer.isView(t) ||
    Object.prototype.toString.call(t) !== '[object Object]'
  )
    throw TypeError(
      n === 'object'
        ? 'expected valid options object'
        : `"${n}" expected object, got type=${typeof t}`,
    );
  return t;
}
var ni = (t, n) => Object.prototype.hasOwnProperty.call(t, n);
function wt(t, n) {
  let r = t;
  if (ni(r, n)) return t[n];
  if (!(n in r)) return;
  for (let e = Object.getPrototypeOf(r); e !== null; e = Object.getPrototypeOf(e)) {
    if (!ni(e, n)) continue;
    if (e === Object.prototype) return;
    throw TypeError(`param "${String(n)}" is invalid: expected own property`);
  }
  return;
}
function Dt(t, n) {
  if (typeof t !== 'function')
    throw TypeError(`"${n}" is invalid: expected function, got ${typeof t}`);
  return t;
}
var _r = Ke,
  Ht = (...t) => lr(...t),
  Un = (t) => ar(t),
  Te = ye,
  Mn = (t) => wn(t),
  Ln = BigInt(0),
  ri = BigInt(1),
  Gs = (t) => (t ? `"${t}" ` : '');
function kt(t, n = '') {
  if (typeof t !== 'boolean') throw TypeError(Gs(n) + 'expected boolean, got type=' + typeof t);
  return t;
}
function Nn(t) {
  if (typeof t === 'bigint') {
    if (!ae(t)) throw RangeError('positive bigint expected, got ' + t);
  } else le(t);
  return t;
}
function We(t, n = '') {
  if (typeof t !== 'number') {
    let r = n && `"${n}" `;
    throw TypeError(r + 'expected number, got type=' + typeof t);
  }
  if (!Number.isSafeInteger(t)) {
    let r = n && `"${n}" `;
    throw RangeError(r + 'expected safe integer, got ' + t);
  }
}
function Qe(t) {
  let n = Nn(t).toString(16);
  return n.length & 1 ? '0' + n : n;
}
function ii(t) {
  if (typeof t !== 'string') throw TypeError('hex string expected, got ' + typeof t);
  return t === '' ? Ln : BigInt('0x' + t);
}
function Vt(t) {
  return ii(Ke(t));
}
function vn(t) {
  return ii(Ke(Zs(nt(t)).reverse()));
}
function Je(t, n) {
  if ((et(n), n === 0)) throw Error('zero output length is invalid');
  t = Nn(t);
  let r = n * 2,
    e = t.toString(16);
  if (e.length > r) throw RangeError('number is too large');
  return ar(e.padStart(r, '0'));
}
function Br(t, n) {
  return Je(t, n).reverse();
}
function Zs(t) {
  return Uint8Array.from(Et(t));
}
function si(t) {
  if (typeof t !== 'string') throw TypeError('ascii string expected, got ' + typeof t);
  return Uint8Array.from(t, (n, r) => {
    let e = n.charCodeAt(0);
    if (n.length !== 1 || e > 127)
      throw RangeError(
        `string contains non-ASCII character "${t[r]}" with code ${e} at position ${r}`,
      );
    return e;
  });
}
function ae(t) {
  return typeof t === 'bigint' && Ln <= t;
}
function Ir(t, n, r) {
  return ae(t) && ae(n) && ae(r) && n <= t && t < r;
}
function Or(t, n, r, e) {
  if (!Ir(n, r, e))
    throw RangeError('expected valid ' + t + ': ' + r + ' <= n < ' + e + ', got ' + n);
}
function Re(t) {
  if (t < Ln) throw Error('expected non-negative bigint, got ' + t);
  return t === Ln ? 0 : t.toString(2).length;
}
var tn = (t) => (le(t, 'n'), (ri << BigInt(t)) - ri);
function fi(t, n, r) {
  if ((et(t, 'hashLen'), et(n, 'qByteLen'), typeof r !== 'function'))
    throw TypeError('hmacFn must be a function');
  let e = (T) => new Uint8Array(T),
    o = Uint8Array.of(),
    i = Uint8Array.of(0),
    f = Uint8Array.of(1),
    s = 1000,
    c = e(t),
    l = e(t),
    u = 0,
    d = () => {
      (c.fill(1), l.fill(0), (u = 0));
    },
    b = (...T) => r(l, Ht(c, ...T)),
    w = (T = o) => {
      if (((l = b(i, T)), (c = b()), T.length === 0)) return;
      ((l = b(f, T)), (c = b()));
    },
    _ = () => {
      if (u++ >= s) throw Error('drbg: tried max amount of iterations');
      let T = 0,
        B = [];
      while (T < n) {
        c = b();
        let U = c.slice();
        (B.push(U), (T += c.length));
      }
      return Ht(...B);
    };
  return (T, B) => {
    (d(), w(T));
    let U = void 0;
    while ((U = B(_())) === void 0) w();
    return (d(), U);
  };
}
function Yt(t, n = {}, r = {}, e = 'object') {
  (ce(t, e), ce(n, 'fields'), ce(r, 'optFields'));
  function o(f, s, c) {
    let l = e === 'object' ? `param "${String(f)}"` : `"${e}.${String(f)}"`,
      u;
    if (!c && s === 'function') u = t[f];
    else
      try {
        u = wt(t, f);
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
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var Bt = BigInt(0),
  ht = BigInt(1),
  ue = BigInt(2),
  ui = BigInt(3),
  Rr = BigInt(4),
  di = BigInt(5),
  Xs = BigInt(7),
  hi = BigInt(8),
  Ws = BigInt(9),
  Qs = BigInt(15),
  pi = BigInt(16),
  Js = BigInt('0x10000000000000000');
function vt(t, n) {
  if (n <= Bt) throw Error('mod: expected positive modulus, got ' + n);
  let r = t % n;
  return r >= Bt ? r : n + r;
}
function yi(t, n, r) {
  if (r <= ht) throw Error('pow: expected modulus > 1, got ' + r);
  if (typeof n !== 'bigint') throw TypeError('invalid exponent: expected bigint, got ' + typeof n);
  if (n < Bt) throw Error('invalid exponent, negatives unsupported');
  if (n === Bt) return ht;
  if (n === ht) return t;
  let e = t % r;
  if (e < Bt) e += r;
  if (n < Js) {
    let s = ht;
    while (n > Bt) {
      if (n & ht) s = (s * e) % r;
      ((e = (e * e) % r), (n >>= ht));
    }
    return s;
  }
  let o = [];
  while (n > Bt) (o.push(Number(n & Qs)), (n >>= Rr));
  let i = Array(16);
  ((i[0] = ht), (i[1] = e));
  for (let s = 2; s < 16; s++) i[s] = (i[s - 1] * e) % r;
  let f = i[o[o.length - 1]];
  for (let s = o.length - 2; s >= 0; s--) {
    ((f = (f * f) % r), (f = (f * f) % r), (f = (f * f) % r), (f = (f * f) % r));
    let c = o[s];
    if (c !== 0) f = (f * i[c]) % r;
  }
  return f;
}
function ci(t, n) {
  if (t === Bt) throw Error('invert: expected non-zero number');
  if (n <= ht) throw Error('invert: expected modulus > 1, got ' + n);
  let r = vt(t, n),
    e = n,
    o = Bt,
    i = ht;
  while (r !== Bt) {
    let s = e / r,
      c = e - r * s,
      l = o - i * s;
    ((e = r), (r = c), (o = i), (i = l));
  }
  if (e !== ht) throw Error('invert: does not exist');
  return vt(o, n);
}
function bi(t, n) {
  if (n <= ht) throw Error('invertCt: expected prime modulus > 1, got ' + n);
  let r = vt(t, n);
  if (r === Bt) throw Error('invertCt: expected non-zero number');
  let e = yi(r, n - ue, n);
  if (vt(r * e, n) !== ht) throw Error('invertCt: does not exist');
  return e;
}
function Lr(t, n, r) {
  let e = t;
  if (!e.eql(e.sqr(n), r)) throw Error('Cannot find square root');
}
function kr(t, n) {
  if ((t & ht) === Bt) throw Error(n + ': expected odd modulus, got ' + t);
}
function wi(t, n) {
  let r = t,
    e = (r.ORDER + ht) / Rr,
    o = r.pow(n, e);
  return (Lr(r, o, n), o);
}
function tf(t, n) {
  let r = t,
    e = (r.ORDER - di) / hi,
    o = r.mul(n, ue),
    i = r.pow(o, e),
    f = r.mul(n, i),
    s = r.mul(r.mul(f, ue), i),
    c = r.mul(f, r.sub(s, r.ONE));
  return (Lr(r, c, n), c);
}
function ef(t) {
  let n = Pn(t),
    r = gi(t),
    e = r(n, n.neg(n.ONE)),
    o = r(n, e),
    i = r(n, n.neg(e)),
    f = (t + Xs) / pi;
  return (s, c) => {
    let l = s,
      u = l.pow(c, f),
      d = l.mul(u, e),
      b = l.mul(u, o),
      w = l.mul(u, i),
      _ = l.eql(l.sqr(d), c),
      O = l.eql(l.sqr(b), c);
    ((u = l.cmov(u, d, _)), (d = l.cmov(w, b, O)));
    let T = l.eql(l.sqr(d), c),
      B = l.cmov(u, d, T);
    return (Lr(l, B, c), B);
  };
}
function gi(t) {
  if (t < ui) throw Error('sqrt is not defined for small field');
  kr(t, 'tonelliShanks');
  let n = t - ht,
    r = 0;
  while (n % ue === Bt) ((n /= ue), r++);
  let e = ue,
    o = Pn(t);
  while (ai(o, e) === 1)
    if (e++ > 1000) throw Error('Cannot find square root: probably non-prime P');
  if (r === 1) return wi;
  let i = o.pow(e, n),
    f = (n + ht) / ue;
  return function (c, l) {
    let u = c;
    if (u.is0(l)) return l;
    if (ai(u, l) !== 1) throw Error('Cannot find square root');
    let d = r,
      b = u.mul(u.ONE, i),
      w = u.pow(l, n),
      _ = u.pow(l, f);
    while (!u.eql(w, u.ONE)) {
      if (u.is0(w)) throw Error('Cannot find square root: probably non-prime P');
      let O = 1,
        T = u.sqr(w);
      while (!u.eql(T, u.ONE))
        if ((O++, (T = u.sqr(T)), O === d)) throw Error('Cannot find square root');
      let B = ht << BigInt(d - O - 1),
        U = u.pow(b, B);
      ((d = O), (b = u.sqr(U)), (w = u.mul(w, b)), (_ = u.mul(_, U)));
    }
    return _;
  };
}
function nf(t) {
  if ((kr(t, 'Fp.sqrt'), t % Rr === ui)) return wi;
  if (t % hi === di) return tf;
  if (t % pi === Ws) return ef(t);
  return gi(t);
}
var rf = [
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
function Le(t) {
  if ((ce(t, 'field'), typeof t.ORDER !== 'bigint'))
    throw TypeError('param "ORDER" is invalid: expected bigint, got ' + typeof t.ORDER);
  (We(t.BYTES, 'BYTES'), We(t.BITS, 'BITS'));
  for (let n of rf) Dt(t[n], 'field.' + n);
  if (t.BYTES < 1 || t.BITS < 1) throw Error('invalid field: expected BYTES/BITS > 0');
  if (t.ORDER <= ht) throw Error('invalid field: expected ORDER > 1, got ' + t.ORDER);
  return t;
}
function Ur(t, n, r = !1) {
  (Le(t), kn(n, 'nums'), kt(r, 'passZero'));
  let e = t,
    o = Array(n.length).fill(r ? e.ZERO : void 0),
    i = n.reduce((s, c, l) => {
      if (e.is0(c)) return s;
      return ((o[l] = s), e.mul(s, c));
    }, e.ONE),
    f = e.inv(i);
  return (
    n.reduceRight((s, c, l) => {
      if (e.is0(c)) return s;
      return ((o[l] = e.mul(s, o[l])), e.mul(s, c));
    }, f),
    o
  );
}
function ai(t, n) {
  Le(t);
  let r = t;
  kr(r.ORDER, 'FpLegendre');
  let e = (r.ORDER - ht) / ue,
    o = r.pow(n, e),
    i = r.eql(o, r.ONE),
    f = r.eql(o, r.ZERO),
    s = r.eql(o, r.neg(r.ONE));
  if (!i && !f && !s) throw Error('invalid Legendre symbol result');
  return i ? 1 : f ? 0 : -1;
}
function of(t, n) {
  if (n !== void 0) le(n);
  if (t <= Bt) throw Error('invalid n length: expected positive n, got ' + t);
  if (n !== void 0 && n < 1)
    throw Error('invalid n length: expected positive bit length, got ' + n);
  let r = Re(t);
  if (n !== void 0 && n < r)
    throw Error(`invalid n length: expected nBitLength (${n}) >= bitLen(n) (${r})`);
  let e = n !== void 0 ? n : r,
    o = Math.ceil(e / 8);
  return { nBitLength: e, nByteLength: o };
}
var li = new WeakMap();
class Tr {
  ORDER;
  BITS;
  BYTES;
  isLE;
  ZERO = Bt;
  ONE = ht;
  _lengths;
  _mod;
  constructor(t, n = {}) {
    if (t <= ht) throw Error('invalid field: expected ORDER > 1, got ' + t);
    let r = void 0;
    ((this.isLE = !1),
      Yt(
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
    let e = wt(n, 'BITS'),
      o = wt(n, 'sqrt'),
      i = wt(n, 'isLE'),
      f = wt(n, 'allowedLengths'),
      s = wt(n, 'modFromBytes');
    if (typeof e === 'number') r = e;
    if (typeof o === 'function') Object.defineProperty(this, 'sqrt', { value: o, enumerable: !0 });
    if (typeof i === 'boolean') this.isLE = i;
    if (f) this._lengths = Object.freeze(f.slice());
    if (typeof s === 'boolean') this._mod = s;
    let { nBitLength: c, nByteLength: l } = of(t, r);
    if (l > 2048) throw Error('invalid field: expected ORDER of <= 2048 bytes');
    ((this.ORDER = t), (this.BITS = c), (this.BYTES = l), Object.freeze(this));
  }
  create(t) {
    return vt(t, this.ORDER);
  }
  isValid(t) {
    if (typeof t !== 'bigint')
      throw TypeError('invalid field element: expected bigint, got ' + typeof t);
    return Bt <= t && t < this.ORDER;
  }
  is0(t) {
    return t === Bt;
  }
  isValidNot0(t) {
    return !this.is0(t) && this.isValid(t);
  }
  isOdd(t) {
    return (t & ht) === ht;
  }
  neg(t) {
    return vt(-t, this.ORDER);
  }
  eql(t, n) {
    return t === n;
  }
  sqr(t) {
    return vt(t * t, this.ORDER);
  }
  add(t, n) {
    return vt(t + n, this.ORDER);
  }
  sub(t, n) {
    return vt(t - n, this.ORDER);
  }
  mul(t, n) {
    return vt(t * n, this.ORDER);
  }
  pow(t, n) {
    return yi(t, n, this.ORDER);
  }
  div(t, n) {
    return vt(t * ci(n, this.ORDER), this.ORDER);
  }
  sqrN(t) {
    return t * t;
  }
  addN(t, n) {
    return t + n;
  }
  subN(t, n) {
    return t - n;
  }
  mulN(t, n) {
    return t * n;
  }
  inv(t) {
    return ci(t, this.ORDER);
  }
  sqrt(t) {
    let n = li.get(this);
    if (!n) li.set(this, (n = nf(this.ORDER)));
    return n(this, t);
  }
  toBytes(t) {
    return this.isLE ? Br(t, this.BYTES) : Je(t, this.BYTES);
  }
  fromBytes(t, n = !1) {
    (Et(t), kt(n, 'skipValidation'));
    let { _lengths: r, BYTES: e, isLE: o, ORDER: i, _mod: f } = this;
    if (r) {
      if (t.length < 1 || !r.includes(t.length) || t.length > e)
        throw Error('Field.fromBytes: expected ' + r + ' bytes, got ' + t.length);
      let c = new Uint8Array(e);
      (c.set(t, o ? 0 : c.length - t.length), (t = c));
    }
    if (t.length !== e) throw Error('Field.fromBytes: expected ' + e + ' bytes, got ' + t.length);
    let s = o ? vn(t) : Vt(t);
    if (f) s = vt(s, i);
    if (!n) {
      if (!this.isValid(s)) throw Error('invalid field element: outside of range 0..ORDER');
    }
    return s;
  }
  invertBatch(t) {
    return Ur(this, t, !0);
  }
  cmov(t, n, r) {
    return (kt(r, 'condition'), r ? n : t);
  }
}
function Pn(t, n = {}) {
  return (Object.freeze(Tr.prototype), new Tr(t, n));
}
function mi(t) {
  if (typeof t !== 'bigint') throw Error('field order must be bigint');
  if (t <= ht) throw Error('field order must be greater than 1');
  let n = Re(t - ht);
  return Math.ceil(n / 8);
}
function Cn(t) {
  let n = mi(t);
  return n + Math.ceil(n / 2);
}
function Mr(t, n, r = !1) {
  (Et(t), kt(r, 'isLE'));
  let e = t.length,
    o = mi(n),
    i = Math.max(Cn(n), 16);
  if (e < i || e > 1024) throw Error('expected ' + i + '-1024 bytes of input, got ' + e);
  let f = r ? vn(t) : Vt(t),
    s = vt(f, n - ht) + ht;
  return r ? Br(s, o) : Je(s, o);
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var Pr = BigInt(0),
  en = BigInt(1),
  sf = BigInt(4),
  Nr = 16,
  xi = 128,
  ff = 5,
  Ei = (() => 2147483648)();
function ke(t) {
  let n = t;
  if (typeof n !== 'function')
    throw TypeError('"Point" expected constructor, got type=' + typeof t);
  (Dt(n.fromAffine, 'Point.fromAffine'),
    Dt(n.fromBytes, 'Point.fromBytes'),
    Dt(n.fromHex, 'Point.fromHex'),
    ce(n.BASE, 'Point.BASE'),
    ce(n.ZERO, 'Point.ZERO'),
    Le(n.Fp),
    Le(n.Fn));
}
function Si(t, n) {
  (ke(t), _i(n, t));
  let r = Ur(
    t.Fp,
    n.map((e) => e.Z),
  );
  return n.map((e, o) => t.fromAffine(e.toAffine(r[o])));
}
function cf(t, n, r = 1) {
  if ((le(t, 'windowSize'), t < r || t > n))
    throw RangeError('invalid window size, expected [' + r + '..' + n + '], got W=' + t);
}
function af(t, n) {
  let r = t * (4 * n + 128);
  if (r > Ei)
    throw RangeError(
      'invalid window size: table would need ~' +
        Math.ceil(r / 1048576) +
        ' MiB, max ' +
        Ei / 1048576 +
        ' MiB',
    );
}
function Cr(t, n) {
  if (t === void 0) return;
  Dt(t, 'randomBytes');
  try {
    let r = t(n);
    if (!Te(r) || r.length !== n) return;
  } catch {
    return;
  }
  return t;
}
function _i(t, n) {
  (kn(t, 'points'),
    t.forEach((r, e) => {
      if (!(r instanceof n)) throw Error('invalid point at index ' + e);
    }));
}
function lf(t, n, r) {
  if (!Array.isArray(t)) throw Error('array of scalars expected');
  t.forEach((e, o) => {
    if (!(r === void 0 ? n.isValid(e) : ae(e) && e < r))
      throw Error('invalid scalar at index ' + o);
  });
}
var Bi = new WeakMap();
function vr(t) {
  return Bi.get(t) || 1;
}
function uf(t, n) {
  let r = t.double(),
    e = [t];
  for (let o = 1; o < n; o++) e.push(e[o - 1].add(r));
  return e;
}
function df(t, n) {
  let r = 2 ** n,
    e = r / 2,
    o = BigInt(r - 1),
    i = [];
  while (t > Pr) {
    let f = 0;
    if (t & en) {
      if (((f = Number(t & o)), f >= e)) f -= r;
      t -= BigInt(f);
    }
    (i.push(f), (t >>= en));
  }
  return i;
}
function hf(t, n, r) {
  let e = 2 ** n,
    o = e / 2,
    i = BigInt(e - 1),
    f = BigInt(n),
    s = [];
  for (let c = 0; c < r; c++) {
    let l = Number(t & i);
    if (((t >>= f), l > o)) ((l -= e), (t += en));
    s.push(l);
  }
  if (t !== Pr) throw Error('invalid wnaf');
  return s;
}
function pf(t, n, r) {
  let e = 0;
  for (let i of r) e = Math.max(e, i.length);
  let o = t;
  for (let i = e - 1; i >= 0; i--) {
    if (i !== e - 1) o = o.double();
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
class Dr {
  Point;
  BASE;
  ZERO;
  randomBytes;
  wnafPrecomputes = new WeakMap();
  baseCanBeBlinded;
  bits;
  constructor(t, n) {
    (ke(t),
      (this.randomBytes = Cr(n, Nr)),
      (this.Point = t),
      (this.BASE = t.BASE),
      (this.ZERO = t.ZERO),
      (this.bits = t.Fn.BITS));
  }
  buildWnafTable(t, n, r) {
    let e = Math.ceil(r / n) + 1,
      o = 2 ** (n - 1),
      i = [],
      f = t;
    for (let s = 0; s < e; s++) {
      let c = f;
      for (let l = 0; l < o; l++) (i.push(c), (c = c.add(f)));
      f = i[i.length - 1].double();
    }
    return { W: n, bits: r, windows: e, comp: i };
  }
  wnafCachedCT(t, n) {
    let { W: r, windows: e, comp: o } = t,
      i = 2 ** (r - 1),
      f = hf(n, r, e),
      s = this.ZERO,
      c = this.BASE;
    for (let l = 0; l < e; l++) {
      let u = f[l],
        d = l * i,
        b = Math.abs(u) - 1,
        w = o[d];
      for (let O = 1; O < i; O++) w = O === b ? o[d + O] : w;
      let _ = w.negate();
      if (u === 0) c = c.add(o[d]);
      else s = s.add(u < 0 ? _ : w);
    }
    return { p: s, f: c };
  }
  getWnafPrecomputes(t, n, r, e) {
    let o = this.wnafPrecomputes.get(n),
      i = o?.find((f) => f.W === t && f.bits === r);
    if (!i) {
      if (((i = this.buildWnafTable(n, t, r)), typeof e === 'function'))
        i = { ...i, comp: e(i.comp) };
      if (!o) ((o = []), this.wnafPrecomputes.set(n, o));
      o.push(i);
    }
    return i;
  }
  assertPoint(t) {
    if (!(t instanceof this.Point))
      throw TypeError('"point" expected Point instance, got type=' + typeof t);
  }
  validateMulInput(t, n) {
    if ((this.assertPoint(t), !Ir(n, en, this.Point.Fn.ORDER))) throw Error('invalid scalar');
  }
  runCT(t, n, r, e) {
    let o = vr(t);
    if (o === 1) return this.fixedWindowCT(t, n, r);
    return this.wnafCachedCT(this.getWnafPrecomputes(o, t, r, e), n);
  }
  mulCT(t, n, r) {
    return (this.validateMulInput(t, n), this.runCT(t, n, this.bits, r));
  }
  mulCTBlinded(t, n, r) {
    if ((this.validateMulInput(t, n), this.randomBytes === void 0))
      throw Error('randomBytes is required for scalar blinding');
    let e = this.Point.Fn.BITS + xi,
      o = this.randomBytes(Nr);
    if (!Te(o) || o.length !== Nr) throw Error('randomBytes returned invalid byte array');
    o[0] = (o[0] & 63) | 128;
    let i = n + Vt(o) * this.Point.Fn.ORDER;
    return this.runCT(t, i, e, r);
  }
  fixedWindowCT(t, n, r) {
    let e = ff,
      o = 1 << e,
      i = tn(e),
      f = Array(o);
    f[0] = this.ZERO;
    for (let l = 1; l < o; l++) f[l] = f[l - 1].add(t);
    let s = Math.ceil(r / e),
      c = this.ZERO;
    for (let l = s - 1; l >= 0; l--) {
      if (l !== s - 1) for (let b = 0; b < e; b++) c = c.double();
      let u = Number((n >> BigInt(l * e)) & i),
        d = f[0];
      for (let b = 1; b < o; b++) d = b === u ? f[b] : d;
      c = c.add(d);
    }
    return { p: c, f: c };
  }
  shouldBlind(t, n) {
    if (this.randomBytes === void 0) return !1;
    if (n === en) return !0;
    if (t !== this.BASE) return !1;
    if (this.baseCanBeBlinded === void 0)
      this.baseCanBeBlinded = this.mulUnsafe(this.BASE, this.Point.Fn.ORDER).is0();
    return this.baseCanBeBlinded;
  }
  mulSecret(t, n, r, e) {
    return this.shouldBlind(t, r) ? this.mulCTBlinded(t, n, e) : this.mulCT(t, n, e);
  }
  mulUnsafe(t, n, r) {
    if ((this.assertPoint(t), !ae(n))) throw Error('invalid scalar');
    let e = vr(t);
    if (e === 1 || n >= this.Point.Fn.ORDER) return Dn(this.Point, [t], [n], !0);
    let o = this.getWnafPrecomputes(e, t, this.bits, r);
    return this.wnafCachedCT(o, n).p;
  }
  setWindowSize(t, n) {
    (this.assertPoint(t), cf(n, this.bits));
    let r = Math.ceil((this.bits + xi) / n) + 1;
    (af(r * 2 ** (n - 1), this.Point.Fp.BYTES), Bi.set(t, n), this.wnafPrecomputes.delete(t));
  }
  hasWindowSize(t) {
    return vr(t) !== 1;
  }
}
function Dn(t, n, r, e = !1) {
  if (
    (ke(t),
    _i(n, t),
    kt(e, 'allowOversized'),
    lf(r, t.Fn, e ? t.Fn.ORDER ** sf : void 0),
    n.length !== r.length)
  )
    throw Error('arrays of points and scalars must have equal length');
  let o = n.map((f) => uf(f, 4)),
    i = r.map((f) => df(f, 4));
  return pf(t.ZERO, o, i);
}
function Ai(t, n, r) {
  if (n) {
    if (n.ORDER !== t) throw Error('Field.ORDER must match order: Fp == p, Fn == n');
    return (Le(n), n);
  } else return Pn(t, { isLE: r });
}
function Ii(t, n, r = {}, e) {
  if (t !== 'weierstrass' && t !== 'edwards')
    throw Error('expected curve type "weierstrass" or "edwards"');
  if (e === void 0) e = t === 'edwards';
  if (!n || typeof n !== 'object') throw Error(`expected valid ${t} CURVE object`);
  Yt(r);
  let o = t === 'weierstrass' ? 'b' : 'd',
    i = {};
  for (let c of ['p', 'n', 'h', 'Gx', 'Gy', 'a', o]) {
    let l = wt(n, c);
    if (l !== void 0) i[c] = l;
  }
  for (let c of ['p', 'n', 'h']) {
    let l = i[c];
    if (!(ae(l) && l !== Pr)) throw Error(`CURVE.${c} must be positive bigint`);
  }
  let f = Ai(i.p, wt(r, 'Fp'), e),
    s = Ai(i.n, wt(r, 'Fn'), e);
  for (let c of ['Gx', 'Gy', 'a', o])
    if (!f.isValid(i[c])) throw Error(`CURVE.${c} must be valid field element of CURVE.Fp`);
  return ((n = Object.freeze({ ...n, ...i })), { CURVE: n, Fp: f, Fn: s });
}
function Oi(t, n) {
  return function (e) {
    let o = t(e);
    return { secretKey: o, publicKey: n(o) };
  };
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var yf = BigInt(0);
class Ti extends Error {
  constructor(t = '') {
    super(t);
  }
}
var te = {
    Err: Ti,
    _tlv: {
      encode: (t, n) => {
        let { Err: r } = te;
        if ((We(t, 'tag'), t < 0 || t > 255)) throw new r('tlv.encode: wrong tag');
        if ((oi(n, 'data'), n.length & 1)) throw new r('tlv.encode: unpadded data');
        let e = n.length / 2,
          o = Qe(e);
        if ((o.length / 2) & 128) throw new r('tlv.encode: long form length too big');
        let i = e > 127 ? Qe((o.length / 2) | 128) : '';
        return Qe(t) + i + o + n;
      },
      decode(t, n) {
        let { Err: r } = te;
        n = Et(n, void 0, 'DER data');
        let e = 0;
        if (t < 0 || t > 255) throw new r('tlv.decode: wrong tag');
        if (n.length < 2 || n[e++] !== t) throw new r('tlv.decode: wrong tlv');
        let o = n[e++],
          i = !!(o & 128),
          f = 0;
        if (!i) f = o;
        else {
          let c = o & 127;
          if (!c) throw new r('tlv.decode(long): indefinite length not supported');
          if (c > 4) throw new r('tlv.decode(long): byte length is too big');
          let l = n.subarray(e, e + c);
          if (l.length !== c) throw new r('tlv.decode: length bytes not complete');
          if (l[0] === 0) throw new r('tlv.decode(long): zero leftmost byte');
          for (let u of l) f = (f << 8) | u;
          if (((e += c), f < 128)) throw new r('tlv.decode(long): not minimal encoding');
        }
        let s = n.subarray(e, e + f);
        if (s.length !== f) throw new r('tlv.decode: wrong value length');
        return { v: s, l: n.subarray(e + f) };
      },
    },
    _int: {
      encode(t) {
        let { Err: n } = te;
        if ((Nn(t), t < yf)) throw new n('integer: negative integers are not allowed');
        let r = Qe(t);
        if (Number.parseInt(r[0], 16) & 8) r = '00' + r;
        if (r.length & 1) throw new n('unexpected DER parsing assertion: unpadded hex');
        return r;
      },
      decode(t) {
        let { Err: n } = te;
        if (t.length < 1) throw new n('invalid signature integer: empty');
        if (t[0] & 128) throw new n('invalid signature integer: negative');
        if (t.length > 1 && t[0] === 0 && !(t[1] & 128))
          throw new n('invalid signature integer: unnecessary leading zero');
        return Vt(t);
      },
    },
    toSig(t, n) {
      let { Err: r, _int: e, _tlv: o } = te;
      if (n !== void 0) {
        if ((le(n, 'maxScalarBytes'), n < 1))
          throw new r('invalid signature: maxScalarBytes must be positive');
      }
      let i = Et(t, void 0, 'signature'),
        { v: f, l: s } = o.decode(48, i);
      if (s.length) throw new r('invalid signature: left bytes after parsing');
      let { v: c, l } = o.decode(2, f),
        { v: u, l: d } = o.decode(2, l);
      if (d.length) throw new r('invalid signature: left bytes after parsing');
      if (n !== void 0 && (c.length > n || u.length > n))
        throw new r('invalid signature: integer too large');
      return { r: e.decode(c), s: e.decode(u) };
    },
    hexFromSig(t) {
      let { _tlv: n, _int: r } = te;
      Yt(t, { r: 'bigint', s: 'bigint' }, {}, 'sig');
      let e = n.encode(2, r.encode(t.r)),
        o = n.encode(2, r.encode(t.s)),
        i = e + o;
      return n.encode(48, i);
    },
  },
  Fn = (() => (Object.freeze(te._tlv), Object.freeze(te._int), Object.freeze(te)))();
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var Ri = (t, n) =>
  (t + (t >= 0 ? n : -n) / Li) / n;
function bf(t, n, r) {
  Or('scalar', t, ee, r);
  let [[e, o], [i, f]] = n,
    s = Ri(f * t, r),
    c = Ri(-o * t, r),
    l = t - s * e - c * i,
    u = -s * o - c * f,
    d = l < ee,
    b = u < ee;
  if (d) l = -l;
  if (b) u = -u;
  let w = tn(Math.ceil(Re(r) / 2)) + we;
  if (l < ee || l >= w || u < ee || u >= w) throw Error('splitScalar (endomorphism): failed for k');
  return { k1neg: d, k1: l, k2neg: b, k2: u };
}
function jr(t) {
  if (typeof t !== 'string')
    throw TypeError('Signature format must be a string, got type=' + typeof t);
  if (!['compact', 'recovered', 'der'].includes(t))
    throw RangeError('Signature format must be "compact", "recovered", or "der"');
  return t;
}
function Fr(t, n) {
  Yt(t);
  let r = {};
  for (let e of Object.keys(n)) {
    let o = wt(t, e);
    r[e] = o === void 0 ? n[e] : o;
  }
  if ((kt(r.lowS, 'lowS'), kt(r.prehash, 'prehash'), r.format !== void 0)) jr(r.format);
  return r;
}
var ee = BigInt(0),
  we = BigInt(1),
  Li = BigInt(2),
  jn = BigInt(3),
  wf = BigInt(4);
function ki(t, n = {}) {
  let r = Ii('weierstrass', t, n),
    { Fp: e, Fn: o, CURVE: i } = r,
    { h: f, n: s } = i;
  Yt(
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
  let c = wt(n, 'endo'),
    l = wt(n, 'allowInfinityPoint'),
    u = wt(n, 'clearCofactor'),
    d = wt(n, 'isTorsionFree'),
    b = wt(n, 'fromBytes'),
    w = wt(n, 'toBytes'),
    _ = wt(n, 'randomBytes') ?? Mn,
    O;
  if (c) {
    let a = wt(c, 'beta'),
      y = wt(c, 'basises');
    if (!e.is0(i.a) || typeof a !== 'bigint' || !Array.isArray(y))
      throw Error('invalid endo: expected "beta": bigint and "basises": array');
    O = { beta: a, basises: y.map((R) => [...R]) };
  }
  let T = Mi(e, o);
  function B() {
    if (!e.isOdd) throw Error('compression is not supported: Field does not have .isOdd()');
  }
  function U(a, y, R) {
    if (y.is0()) {
      if (!l) throw RangeError('bad point: ZERO');
      return Uint8Array.of(0);
    }
    let { x: D, y: Y } = y.toAffine(),
      q = e.toBytes(D);
    if ((kt(R, 'isCompressed'), R)) {
      B();
      let G = !e.isOdd(Y);
      return Ht(Ui(G), q);
    } else return Ht(Uint8Array.of(4), q, e.toBytes(Y));
  }
  function I(a) {
    Et(a, void 0, 'Point');
    let { publicKey: y, publicKeyUncompressed: R } = T,
      D = a.length,
      Y = a[0],
      q = a.subarray(1);
    if (l && D === 1 && Y === 0) return { x: e.ZERO, y: e.ZERO };
    if (D === y && (Y === 2 || Y === 3)) {
      let G = e.fromBytes(q);
      if (!e.isValid(G)) throw RangeError('bad point: is not on curve, wrong x');
      let W = A(G),
        Z;
      try {
        Z = e.sqrt(W);
      } catch (ft) {
        let at = ft instanceof Error ? ': ' + ft.message : '';
        throw RangeError('bad point: is not on curve, sqrt error' + at);
      }
      if (e.is0(Z)) throw RangeError('bad point: y=0');
      B();
      let tt = e.isOdd(Z);
      if (((Y & 1) === 1) !== tt) Z = e.neg(Z);
      return { x: G, y: Z };
    } else if (D === R && Y === 4) {
      let G = e.BYTES,
        W = e.fromBytes(q.subarray(0, G)),
        Z = e.fromBytes(q.subarray(G, G * 2));
      if (!x(W, Z)) throw RangeError('bad point: is not on curve');
      if (e.is0(Z)) throw RangeError('bad point: y=0');
      return { x: W, y: Z };
    } else
      throw RangeError(`bad point: got length ${D}, expected compressed=${y} or uncompressed=${R}`);
  }
  let v = w === void 0 ? U : w,
    P = b === void 0 ? I : b,
    L = e.mul(i.b, jn),
    M = e.is0(i.a) ? (a) => e.ZERO : (a) => e.mul(i.a, a),
    S = e.eql(i.a, e.neg(e.mul(e.ONE, jn))),
    g = i.b;
  function A(a) {
    let y = e.sqr(a),
      R = e.mul(y, a);
    return e.add(e.add(R, e.mul(a, i.a)), i.b);
  }
  function x(a, y) {
    let R = e.sqr(y),
      D = A(a);
    return e.eql(R, D);
  }
  if (!x(i.Gx, i.Gy)) throw Error('bad curve params: generator point');
  let E = e.mul(e.pow(i.a, jn), wf),
    F = e.mul(e.sqr(i.b), BigInt(27));
  if (e.is0(e.add(E, F))) throw Error('bad curve params: a or b');
  function k(a, y, R = !1) {
    if (!e.isValid(y) || (R && e.is0(y))) throw RangeError(`bad point coordinate ${a}`);
    return typeof y === 'object' && y !== null ? e.create(y) : y;
  }
  function h(a) {
    if (!(a instanceof N)) throw Error('Weierstrass Point expected');
  }
  function m(a) {
    if (!O || !O.basises) throw Error('no endo');
    return bf(a, O.basises, o.ORDER);
  }
  function K(a, y, R, D) {
    if (!o.isValid(D)) throw RangeError('invalid scalar: out of range');
    if (O) {
      let { k1neg: Y, k1: q, k2neg: G, k2: W } = m(D),
        Z = new N(e.mul(R.X, O.beta), R.Y, R.Z);
      (a.push(Y ? R.negate() : R, G ? Z.negate() : Z), y.push(q, W));
    } else (a.push(R), y.push(D));
  }
  let H = new WeakSet();
  class N {
    static BASE = new N(i.Gx, i.Gy, e.ONE);
    static ZERO = new N(e.ZERO, e.ONE, e.ZERO);
    static Fp = e;
    static Fn = o;
    X;
    Y;
    Z;
    constructor(a, y, R) {
      ((this.X = k('x', a)), (this.Y = k('y', y, !0)), (this.Z = k('z', R)), Object.freeze(this));
    }
    static CURVE() {
      return i;
    }
    static fromAffine(a) {
      let { x: y, y: R } = a || {};
      if (!a || !e.isValid(y) || !e.isValid(R)) throw Error('invalid affine point');
      if (a instanceof N) throw Error('projective point not allowed');
      if (e.is0(y) && e.is0(R)) return N.ZERO;
      return new N(y, R, e.ONE);
    }
    static fromBytes(a) {
      let y = N.fromAffine(P(Et(a, void 0, 'point')));
      return (y.assertValidity(), y);
    }
    static fromHex(a) {
      return N.fromBytes(Un(a));
    }
    get x() {
      return this.toAffine().x;
    }
    get y() {
      return this.toAffine().y;
    }
    precompute(a = 6, y = !0) {
      if ((kt(y, 'isLazy'), p.setWindowSize(this, a), !y)) this.multiply(jn);
      return this;
    }
    assertValidity() {
      let a = this;
      if (a.is0()) {
        if (l && e.is0(a.X) && e.is0(a.Z)) return;
        throw RangeError('bad point: ZERO');
      }
      if (H.has(a)) return;
      let { X: y, Y: R, Z: D } = a,
        Y = e.sqr(D),
        q = e.mul(e.sqr(R), D),
        G = e.mul(e.sqr(y), y),
        W = e.add(e.add(G, M(e.mul(y, Y))), e.mul(i.b, e.mul(Y, D)));
      if (!e.eql(q, W)) throw RangeError('bad point: equation left != right');
      if (!a.isTorsionFree()) throw RangeError('bad point: not in prime-order subgroup');
      H.add(a);
    }
    hasEvenY() {
      let { y: a } = this.toAffine();
      if (!e.isOdd) throw Error("Field doesn't support isOdd");
      return !e.isOdd(a);
    }
    equals(a) {
      h(a);
      let { X: y, Y: R, Z: D } = this,
        { X: Y, Y: q, Z: G } = a,
        W = e.eql(e.mul(y, G), e.mul(Y, D)),
        Z = e.eql(e.mul(R, G), e.mul(q, D));
      return W && Z;
    }
    negate() {
      return new N(this.X, e.neg(this.Y), this.Z);
    }
    double() {
      let { X: a, Y: y, Z: R } = this;
      if (S) {
        let J = e.sqr(a),
          ft = e.sqr(y),
          at = e.sqr(R),
          lt = e.mul(a, y);
        lt = e.addN(lt, lt);
        let X = e.mul(a, R);
        X = e.addN(X, X);
        let ot = e.mul(g, at);
        ot = e.subN(ot, X);
        let st = e.addN(ot, ot);
        return (
          (ot = e.addN(st, ot)),
          (st = e.subN(ft, ot)),
          (ot = e.addN(ft, ot)),
          (ot = e.mul(st, ot)),
          (st = e.mul(st, lt)),
          (lt = e.addN(at, at)),
          (at = e.addN(at, lt)),
          (X = e.mul(g, X)),
          (X = e.subN(X, at)),
          (X = e.subN(X, J)),
          (lt = e.addN(X, X)),
          (X = e.addN(X, lt)),
          (lt = e.addN(J, J)),
          (J = e.addN(lt, J)),
          (J = e.subN(J, at)),
          (J = e.mul(J, X)),
          (ot = e.add(ot, J)),
          (J = e.mul(y, R)),
          (J = e.addN(J, J)),
          (X = e.mul(J, X)),
          (st = e.sub(st, X)),
          (X = e.mul(J, ft)),
          (X = e.add(X, X)),
          (X = e.add(X, X)),
          new N(st, ot, X)
        );
      }
      let { ZERO: D, ZERO: Y, ZERO: q } = e,
        G = e.mul(a, a),
        W = e.mul(y, y),
        Z = e.mul(R, R),
        tt = e.mul(a, y);
      return (
        (tt = e.add(tt, tt)),
        (q = e.mul(a, R)),
        (q = e.add(q, q)),
        (D = M(q)),
        (Y = e.mul(L, Z)),
        (Y = e.add(D, Y)),
        (D = e.sub(W, Y)),
        (Y = e.add(W, Y)),
        (Y = e.mul(D, Y)),
        (D = e.mul(tt, D)),
        (q = e.mul(L, q)),
        (Z = M(Z)),
        (tt = e.sub(G, Z)),
        (tt = M(tt)),
        (tt = e.add(tt, q)),
        (q = e.add(G, G)),
        (G = e.add(q, G)),
        (G = e.add(G, Z)),
        (G = e.mul(G, tt)),
        (Y = e.add(Y, G)),
        (Z = e.mul(y, R)),
        (Z = e.add(Z, Z)),
        (G = e.mul(Z, tt)),
        (D = e.sub(D, G)),
        (q = e.mul(Z, W)),
        (q = e.add(q, q)),
        (q = e.add(q, q)),
        new N(D, Y, q)
      );
    }
    add(a) {
      h(a);
      let { X: y, Y: R, Z: D } = this,
        { X: Y, Y: q, Z: G } = a;
      if (S) {
        let st = e.mul(y, Y),
          ut = e.mul(R, q),
          St = e.mul(D, G),
          Ft = e.addN(y, R),
          xt = e.addN(Y, q);
        ((Ft = e.mul(Ft, xt)), (xt = e.addN(st, ut)), (Ft = e.subN(Ft, xt)), (xt = e.addN(R, D)));
        let pt = e.addN(q, G);
        ((xt = e.mul(xt, pt)), (pt = e.addN(ut, St)), (xt = e.subN(xt, pt)), (pt = e.addN(y, D)));
        let yt = e.addN(Y, G);
        ((pt = e.mul(pt, yt)), (yt = e.addN(st, St)), (yt = e.subN(pt, yt)));
        let Tt = e.mul(g, St);
        return (
          (pt = e.subN(yt, Tt)),
          (Tt = e.addN(pt, pt)),
          (pt = e.addN(pt, Tt)),
          (Tt = e.subN(ut, pt)),
          (pt = e.addN(ut, pt)),
          (yt = e.mul(g, yt)),
          (ut = e.addN(St, St)),
          (St = e.addN(ut, St)),
          (yt = e.subN(yt, St)),
          (yt = e.subN(yt, st)),
          (ut = e.addN(yt, yt)),
          (yt = e.addN(ut, yt)),
          (ut = e.addN(st, st)),
          (st = e.addN(ut, st)),
          (st = e.subN(st, St)),
          (ut = e.mul(xt, yt)),
          (St = e.mul(st, yt)),
          (yt = e.mul(pt, Tt)),
          (yt = e.add(yt, St)),
          (pt = e.mul(Ft, pt)),
          (pt = e.sub(pt, ut)),
          (Tt = e.mul(xt, Tt)),
          (ut = e.mul(Ft, st)),
          (Tt = e.add(Tt, ut)),
          new N(pt, yt, Tt)
        );
      }
      let { ZERO: W, ZERO: Z, ZERO: tt } = e,
        J = e.mul(y, Y),
        ft = e.mul(R, q),
        at = e.mul(D, G),
        lt = e.add(y, R),
        X = e.add(Y, q);
      ((lt = e.mul(lt, X)), (X = e.add(J, ft)), (lt = e.sub(lt, X)), (X = e.add(y, D)));
      let ot = e.add(Y, G);
      return (
        (X = e.mul(X, ot)),
        (ot = e.add(J, at)),
        (X = e.sub(X, ot)),
        (ot = e.add(R, D)),
        (W = e.add(q, G)),
        (ot = e.mul(ot, W)),
        (W = e.add(ft, at)),
        (ot = e.sub(ot, W)),
        (tt = M(X)),
        (W = e.mul(L, at)),
        (tt = e.add(W, tt)),
        (W = e.sub(ft, tt)),
        (tt = e.add(ft, tt)),
        (Z = e.mul(W, tt)),
        (ft = e.add(J, J)),
        (ft = e.add(ft, J)),
        (at = M(at)),
        (X = e.mul(L, X)),
        (ft = e.add(ft, at)),
        (at = e.sub(J, at)),
        (at = M(at)),
        (X = e.add(X, at)),
        (J = e.mul(ft, X)),
        (Z = e.add(Z, J)),
        (J = e.mul(ot, X)),
        (W = e.mul(lt, W)),
        (W = e.sub(W, J)),
        (J = e.mul(lt, ft)),
        (tt = e.mul(ot, tt)),
        (tt = e.add(tt, J)),
        new N(W, Z, tt)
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
      let { p: y, f: R } = p.mulSecret(this, a, f, V);
      return V([y, R])[0];
    }
    multiplyUnsafe(a) {
      let y = this,
        R = a;
      if (!o.isValid(R)) throw RangeError('invalid scalar: out of range');
      if (R === ee || y.is0()) return N.ZERO;
      if (R === we) return y;
      if (p.hasWindowSize(this)) return p.mulUnsafe(y, R, V);
      let D = [],
        Y = [];
      return (K(D, Y, y, R), Dn(N, D, Y));
    }
    mulAddUnsafe(a, y, R) {
      h(y);
      let D = [],
        Y = [];
      return (K(D, Y, this, a), K(D, Y, y, R), Dn(N, D, Y));
    }
    toAffine(a) {
      let y = this,
        R = a;
      if (R != null && !e.isValid(R)) throw RangeError('"invertedZ" expected valid field element');
      let { X: D, Y, Z: q } = y;
      if (e.eql(q, e.ONE)) return { x: D, y: Y };
      let G = y.is0();
      if (R == null) R = G ? e.ONE : e.inv(q);
      let W = e.mul(D, R),
        Z = e.mul(Y, R),
        tt = e.mul(q, R);
      if (G) return { x: e.ZERO, y: e.ZERO };
      if (!e.eql(tt, e.ONE)) throw Error('invZ was invalid');
      return { x: W, y: Z };
    }
    isTorsionFree() {
      if (f === we) return !0;
      if (d) return d(N, this);
      return p.mulUnsafe(this, s).is0();
    }
    clearCofactor() {
      if (f === we) return this;
      if (u) return u(N, this);
      return f < o.ORDER ? this.multiplyUnsafe(f) : p.mulUnsafe(this, f, V);
    }
    isSmallOrder() {
      if (f === we) return this.is0();
      return this.clearCofactor().is0();
    }
    toBytes(a = !0) {
      return (kt(a, 'isCompressed'), this.assertValidity(), v(N, this, a));
    }
    toHex(a = !0) {
      return _r(this.toBytes(a));
    }
    toString() {
      return `<Point ${this.is0() ? 'ZERO' : this.toHex()}>`;
    }
  }
  let V = (a) => Si(N, a),
    p = new Dr(N, _);
  if (p.bits >= 6) N.BASE.precompute(6);
  return (Object.freeze(N.prototype), Object.freeze(N), N);
}
function Ui(t) {
  return Uint8Array.of(t ? 2 : 3);
}
function Mi(t, n) {
  return {
    secretKey: n.BYTES,
    publicKey: 1 + t.BYTES,
    publicKeyUncompressed: 1 + 2 * t.BYTES,
    publicKeyHasPrefix: !0,
    signature: 2 * n.BYTES,
  };
}
function gf(t, n = {}) {
  (ke(t), Yt(n, {}, { randomBytes: 'function' }));
  let { Fn: r } = t,
    e = wt(n, 'randomBytes') ?? Mn,
    o = Object.assign(Mi(t.Fp, r), { seed: Math.max(Cn(r.ORDER), 16) });
  function i(w) {
    try {
      let _ = r.fromBytes(w);
      return r.isValidNot0(_);
    } catch (_) {
      return !1;
    }
  }
  function f(w, _) {
    let { publicKey: O, publicKeyUncompressed: T } = o;
    if (_ !== void 0) kt(_, 'isCompressed');
    try {
      let B = w.length;
      if (_ === !0 && B !== O) return !1;
      if (_ === !1 && B !== T) return !1;
      return !t.fromBytes(w).is0();
    } catch (B) {
      return !1;
    }
  }
  function s(w) {
    return ((w = w === void 0 ? e(o.seed) : w), Mr(Et(w, o.seed, 'seed'), r.ORDER));
  }
  function c(w, _ = !0) {
    return t.BASE.multiply(r.fromBytes(w)).toBytes(_);
  }
  function l(w) {
    let { secretKey: _, publicKey: O, publicKeyUncompressed: T } = o,
      B = r._lengths;
    if (!Te(w)) return;
    let U = Et(w, void 0, 'key').length,
      I = U === O || U === T,
      v = U === _ || !!B?.includes(U);
    if (I && v) return;
    return I;
  }
  function u(w, _, O = !0) {
    if (l(w) === !0) throw Error('first arg must be private key');
    if (l(_) === !1) throw Error('second arg must be public key');
    let T = r.fromBytes(w),
      B = t.fromBytes(_);
    if (B.is0()) throw Error('invalid public key: point at infinity');
    return B.multiply(T).toBytes(O);
  }
  let d = { isValidSecretKey: i, isValidPublicKey: f, randomSecretKey: s },
    b = Oi(s, c);
  return (
    Object.freeze(d),
    Object.freeze(o),
    Object.freeze({
      getPublicKey: c,
      getSharedSecret: u,
      keygen: b,
      Point: t,
      utils: d,
      lengths: o,
    })
  );
}
function Ni(t, n, r = {}) {
  ke(t);
  let e = n;
  (Qt(e),
    Yt(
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
    let y = wt(r, a);
    if (y !== void 0) o[a] = y;
  }
  let i = o.randomBytes === void 0 ? Mn : o.randomBytes,
    f = o.hmac === void 0 ? (a, y) => Ye(e, a, y) : o.hmac,
    { Fp: s, Fn: c } = t,
    { ORDER: l, BITS: u } = c,
    d = Cn(l),
    b = Cr(i, d),
    { keygen: w, getPublicKey: _, getSharedSecret: O, utils: T, lengths: B } = gf(t, o),
    U = {
      prehash: !0,
      lowS: typeof o.lowS === 'boolean' ? o.lowS : !0,
      format: 'compact',
      extraEntropy: !1,
    },
    I = l * Li + we < s.ORDER;
  function v(a) {
    let y = l >> we;
    return a > y;
  }
  function P(a, y) {
    if (!c.isValidNot0(y)) throw Error(`invalid signature ${a}: out of range 1..Point.Fn.ORDER`);
    return y;
  }
  function L() {
    if (!s.isOdd) throw Error("Field doesn't support isOdd");
  }
  function M(a, y, R) {
    return (L(), (a === R ? 0 : 2) | Number(s.isOdd(y)));
  }
  function S() {
    if (I) throw Error('"recovered" sig type is not supported for cofactor >2 curves');
  }
  function g(a, y) {
    jr(y);
    let R = B.signature,
      D = y === 'compact' ? R : y === 'recovered' ? R + 1 : void 0;
    return Et(a, D);
  }
  class A {
    r;
    s;
    recovery;
    constructor(a, y, R) {
      if (((this.r = P('r', a)), (this.s = P('s', y)), R != null)) {
        if ((S(), ![0, 1, 2, 3].includes(R))) throw Error('invalid recovery id');
        this.recovery = R;
      }
      Object.freeze(this);
    }
    static fromBytes(a, y = U.format) {
      g(a, y);
      let R;
      if (y === 'der') {
        if (a.length > 2 * c.BYTES + 16)
          throw new Fn.Err('invalid signature: DER signature too long');
        let { r: G, s: W } = Fn.toSig(Et(a), c.BYTES + 1);
        return new A(G, W);
      }
      if (y === 'recovered') ((R = a[0]), (y = 'compact'), (a = a.subarray(1)));
      let D = B.signature / 2,
        Y = a.subarray(0, D),
        q = a.subarray(D, D * 2);
      return new A(c.fromBytes(Y), c.fromBytes(q), R);
    }
    static fromHex(a, y) {
      return this.fromBytes(Un(a), y);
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
      let { r: y, s: R } = this,
        D = this.assertRecovery(),
        Y = D === 2 || D === 3 ? y + l : y;
      if (!s.isValid(Y)) throw Error('invalid recovery id: sig.r+curve.n != R.x');
      let q = s.toBytes(Y),
        G = t.fromBytes(Ht(Ui((D & 1) === 0), q)),
        W = c.inv(Y),
        Z = E(Et(a, void 0, 'msgHash')),
        tt = c.create(-Z * W),
        J = c.create(R * W),
        ft = t.BASE.mulAddUnsafe(tt, G, J);
      if (ft.is0()) throw Error('invalid recovery: point at infinify');
      return (ft.assertValidity(), ft);
    }
    hasHighS() {
      return v(this.s);
    }
    toBytes(a = U.format) {
      if ((jr(a), a === 'der')) return Un(Fn.hexFromSig(this));
      let { r: y, s: R } = this,
        D = c.toBytes(y),
        Y = c.toBytes(R);
      if (a === 'recovered') return (S(), Ht(Uint8Array.of(this.assertRecovery()), D, Y));
      return Ht(D, Y);
    }
    toHex(a) {
      return _r(this.toBytes(a));
    }
  }
  (Object.freeze(A.prototype), Object.freeze(A));
  let x =
      o.bits2int === void 0
        ? function (y) {
            if (y.length > 8192) throw Error('input is too large');
            let R = Vt(y),
              D = y.length * 8 - u;
            return D > 0 ? R >> BigInt(D) : R;
          }
        : o.bits2int,
    E =
      o.bits2int_modN === void 0
        ? function (y) {
            return c.create(x(y));
          }
        : o.bits2int_modN,
    F = tn(u);
  function k(a) {
    return (Or('num < 2^' + u, a, ee, F), c.toBytes(a));
  }
  function h(a, y) {
    return (Et(a, void 0, 'message'), y ? Et(e(a), void 0, 'prehashed message') : a);
  }
  function m(a, y, R) {
    let { lowS: D, prehash: Y, extraEntropy: q, format: G } = Fr(R, U);
    a = h(a, Y);
    let W = E(a),
      Z = c.fromBytes(y);
    if (!c.isValidNot0(Z)) throw Error('invalid private key');
    let tt = [k(Z), k(W)];
    if (q !== !1) {
      let lt = q === !0 ? i(B.secretKey) : q;
      tt.push(Et(lt, void 0, 'extraEntropy'));
    }
    let J = Ht(...tt),
      ft = W;
    function at(lt) {
      let X = x(lt);
      if (!c.isValidNot0(X)) return;
      let ot = t.BASE.multiply(X).toAffine(),
        st = c.create(ot.x);
      if (st === ee) return;
      let ut;
      if (b !== void 0) {
        let xt = Vt(Mr(b(d), l)),
          pt = c.inv(c.mul(xt, X)),
          yt = c.mul(xt, ft),
          Tt = c.mul(xt, Z);
        ut = c.create(pt * c.create(yt + Tt * st));
      } else {
        let xt = bi(X, l);
        ut = c.create(xt * c.create(ft + st * Z));
      }
      if (ut === ee) return;
      let St = M(ot.x, ot.y, st),
        Ft = ut;
      if (D && v(ut)) ((Ft = c.neg(ut)), (St ^= 1));
      return new A(st, Ft, I ? void 0 : St);
    }
    return { seed: J, k2sig: at, format: G };
  }
  function K(a, y, R = {}) {
    let { seed: D, k2sig: Y, format: q } = m(a, y, R);
    return fi(e.outputLen, c.BYTES, f)(D, Y).toBytes(q);
  }
  let H;
  function N() {
    if (H !== void 0) return H;
    let a = [],
      y = [
        [t.BASE, !0],
        [t.BASE, !1],
        [t.ZERO, !0],
      ];
    for (let [R, D] of y)
      try {
        let Y = R.toBytes(D).length;
        if (!a.includes(Y)) a.push(Y);
      } catch {}
    return (H = a);
  }
  function V(a, y, R, D = {}) {
    let { lowS: Y, prehash: q, format: G } = Fr(D, U);
    R = Et(R, void 0, 'publicKey');
    let W = N();
    if (!W.includes(R.length))
      throw RangeError(
        `"publicKey" expected Uint8Array of length ${W.join(' or ')}, got length=${R.length}`,
      );
    if (((y = h(y, q)), !Te(a))) {
      let Z = a instanceof A ? ', use sig.toBytes()' : '';
      throw TypeError('verify expects Uint8Array signature' + Z);
    }
    g(a, G);
    try {
      let Z = A.fromBytes(a, G),
        tt = t.fromBytes(R);
      if (tt.is0()) return !1;
      if (Y && Z.hasHighS()) return !1;
      let { r: J, s: ft } = Z,
        at = E(y),
        lt = c.inv(ft),
        X = c.create(at * lt),
        ot = c.create(J * lt),
        st = t.BASE.mulAddUnsafe(X, tt, ot);
      if (st.is0()) return !1;
      let ut = st.toAffine();
      if (c.create(ut.x) !== J) return !1;
      if (G === 'recovered' && Z.recovery !== M(ut.x, ut.y, J)) return !1;
      return !0;
    } catch (Z) {
      return !1;
    }
  }
  function p(a, y, R = {}) {
    let { prehash: D } = Fr(R, U);
    return ((y = h(y, D)), A.fromBytes(a, 'recovered').recoverPublicKey(y).toBytes());
  }
  return Object.freeze({
    keygen: w,
    getPublicKey: _,
    getSharedSecret: O,
    utils: T,
    lengths: B,
    Point: t,
    sign: K,
    verify: V,
    recoverPublicKey: p,
    Signature: A,
    hash: e,
  });
}
/*! noble-curves - MIT License (c) 2022 Paul Miller (paulmillr.com) */ var mf = (() => ({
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
var xf = ki(mf),
  vi = Ni(xf, be);
var Kn = (() => {
    let t = new Int32Array(48);
    for (let n = 0, r = 1; n < 24; n++)
      for (let e = 0; e < 7; e++)
        if (((r = ((r << 1) ^ ((r >> 7) * 113)) & 255), r & 2))
          if (e === 0) t[n] ^= 1;
          else t[n + 24] ^= 1 << ((1 << (e - 1)) - 1);
    return t;
  })(),
  Ci = new Int32Array(50),
  C = (t, n) => (t << n) | (t >>> (32 - n));
function Hr(t, n) {
  let r = Ci,
    e,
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
    O,
    T,
    B,
    U,
    I,
    v,
    P,
    L,
    M,
    S,
    g,
    A,
    x,
    E;
  ((o = t[0] ^ t[10] ^ t[20] ^ t[30] ^ t[40]),
    (i = t[1] ^ t[11] ^ t[21] ^ t[31] ^ t[41]),
    (f = t[2] ^ t[12] ^ t[22] ^ t[32] ^ t[42]),
    (s = t[3] ^ t[13] ^ t[23] ^ t[33] ^ t[43]),
    (c = t[4] ^ t[14] ^ t[24] ^ t[34] ^ t[44]),
    (l = t[5] ^ t[15] ^ t[25] ^ t[35] ^ t[45]),
    (u = t[6] ^ t[16] ^ t[26] ^ t[36] ^ t[46]),
    (d = t[7] ^ t[17] ^ t[27] ^ t[37] ^ t[47]),
    (b = t[8] ^ t[18] ^ t[28] ^ t[38] ^ t[48]),
    (w = t[9] ^ t[19] ^ t[29] ^ t[39] ^ t[49]));
  let F = 24 - n;
  for (let k = F & -2; k < 24; k++) {
    if (k < F) r.set(t);
    else {
      let h = t,
        m = r;
      ((_ = C(s, 1) ^ b),
        (O = f ^ w),
        (T = C(l, 1) ^ o),
        (B = c ^ i),
        (U = C(d, 1) ^ f),
        (I = u ^ s),
        (v = C(w, 1) ^ c),
        (P = b ^ l),
        (L = C(i, 1) ^ u),
        (M = o ^ d),
        (S = h[0] ^ _),
        (g = C(h[12] ^ T, 22)),
        (A = C(h[25] ^ I, 22)),
        (x = C(h[37] ^ P, 11)),
        (E = C(h[48] ^ L, 7)),
        (e = S ^ (g & A) ^ Kn[k]),
        (m[0] = e),
        (o = e),
        (e = g ^ (~A & x)),
        (m[2] = e),
        (f = e),
        (e = ~A ^ (x | E)),
        (m[4] = e),
        (c = e),
        (e = x ^ (E & S)),
        (m[6] = e),
        (u = e),
        (e = E ^ (S | g)),
        (m[8] = e),
        (b = e),
        (S = C(h[6] ^ v, 14)),
        (g = C(h[18] ^ L, 10)),
        (A = C(h[21] ^ O, 2)),
        (x = C(h[33] ^ B, 23)),
        (E = C(h[45] ^ I, 31)),
        (e = S ^ (g & A)),
        (m[10] = e),
        (o ^= e),
        (e = g ^ (A | x)),
        (m[12] = e),
        (f ^= e),
        (e = A ^ (~x | E)),
        (m[14] = e),
        (c ^= e),
        (e = x ^ (E & S)),
        (m[16] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[18] = e),
        (b ^= e),
        (S = C(h[3] ^ B, 1)),
        (g = C(h[14] ^ U, 3)),
        (A = C(h[27] ^ P, 13)),
        (x = C(h[38] ^ L, 4)),
        (E = C(h[40] ^ _, 9)),
        (e = S ^ (g & A)),
        (m[20] = e),
        (o ^= e),
        (e = g ^ (A | x)),
        (m[22] = e),
        (f ^= e),
        (e = A ^ (x & E)),
        (m[24] = e),
        (c ^= e),
        (e = x ^ (E | ~S)),
        (m[26] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[28] = e),
        (b ^= e),
        (S = C(h[9] ^ M, 14)),
        (g = C(h[10] ^ _, 18)),
        (A = C(h[22] ^ T, 5)),
        (x = C(h[35] ^ I, 8)),
        (E = C(h[46] ^ v, 28)),
        (e = S ^ (g | A)),
        (m[30] = e),
        (o ^= e),
        (e = g ^ (A & ~x)),
        (m[32] = e),
        (f ^= e),
        (e = A ^ (x & E)),
        (m[34] = e),
        (c ^= e),
        (e = x ^ (E | S)),
        (m[36] = e),
        (u ^= e),
        (e = E ^ (S & g)),
        (m[38] = e),
        (b ^= e),
        (S = C(h[4] ^ U, 31)),
        (g = C(h[17] ^ P, 28)),
        (A = C(h[29] ^ M, 20)),
        (x = C(h[31] ^ O, 21)),
        (E = C(h[42] ^ T, 1)),
        (e = S ^ (g & A)),
        (m[40] = e),
        (o ^= e),
        (e = g ^ (A | ~x)),
        (m[42] = e),
        (f ^= e),
        (e = A ^ (x | E)),
        (m[44] = e),
        (c ^= e),
        (e = x ^ (E & S)),
        (m[46] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[48] = e),
        (b ^= e),
        (S = h[1] ^ O),
        (g = C(h[13] ^ B, 22)),
        (A = C(h[24] ^ U, 21)),
        (x = C(h[36] ^ v, 10)),
        (E = C(h[49] ^ M, 7)),
        (e = S ^ (g & A) ^ Kn[k + 24]),
        (m[1] = e),
        (i = e),
        (e = g ^ (~A & x)),
        (m[3] = e),
        (s = e),
        (e = ~A ^ (x | E)),
        (m[5] = e),
        (l = e),
        (e = x ^ (E & S)),
        (m[7] = e),
        (d = e),
        (e = E ^ (S | g)),
        (m[9] = e),
        (w = e),
        (S = C(h[7] ^ P, 14)),
        (g = C(h[19] ^ M, 10)),
        (A = C(h[20] ^ _, 1)),
        (x = C(h[32] ^ T, 22)),
        (E = C(h[44] ^ U, 30)),
        (e = S ^ (g & A)),
        (m[11] = e),
        (i ^= e),
        (e = g ^ (A | x)),
        (m[13] = e),
        (s ^= e),
        (e = A ^ (~x | E)),
        (m[15] = e),
        (l ^= e),
        (e = x ^ (E & S)),
        (m[17] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[19] = e),
        (w ^= e),
        (S = h[2] ^ T),
        (g = C(h[15] ^ I, 3)),
        (A = C(h[26] ^ v, 12)),
        (x = C(h[39] ^ M, 4)),
        (E = C(h[41] ^ O, 9)),
        (e = S ^ (g & A)),
        (m[21] = e),
        (i ^= e),
        (e = g ^ (A | x)),
        (m[23] = e),
        (s ^= e),
        (e = A ^ (x & E)),
        (m[25] = e),
        (l ^= e),
        (e = x ^ (E | ~S)),
        (m[27] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[29] = e),
        (w ^= e),
        (S = C(h[8] ^ L, 13)),
        (g = C(h[11] ^ O, 18)),
        (A = C(h[23] ^ B, 5)),
        (x = C(h[34] ^ U, 7)),
        (E = C(h[47] ^ P, 28)),
        (e = S ^ (g | A)),
        (m[31] = e),
        (i ^= e),
        (e = g ^ (A & ~x)),
        (m[33] = e),
        (s ^= e),
        (e = A ^ (x & E)),
        (m[35] = e),
        (l ^= e),
        (e = x ^ (E | S)),
        (m[37] = e),
        (d ^= e),
        (e = E ^ (S & g)),
        (m[39] = e),
        (w ^= e),
        (S = C(h[5] ^ I, 31)),
        (g = C(h[16] ^ v, 27)),
        (A = C(h[28] ^ L, 19)),
        (x = C(h[30] ^ _, 20)),
        (E = C(h[43] ^ B, 1)),
        (e = S ^ (g & A)),
        (m[41] = e),
        (i ^= e),
        (e = g ^ (A | ~x)),
        (m[43] = e),
        (s ^= e),
        (e = A ^ (x | E)),
        (m[45] = e),
        (l ^= e),
        (e = x ^ (E & S)),
        (m[47] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[49] = e),
        (w ^= e));
    }
    k++;
    {
      let h = r,
        m = t;
      ((_ = C(s, 1) ^ b),
        (O = f ^ w),
        (T = C(l, 1) ^ o),
        (B = c ^ i),
        (U = C(d, 1) ^ f),
        (I = u ^ s),
        (v = C(w, 1) ^ c),
        (P = b ^ l),
        (L = C(i, 1) ^ u),
        (M = o ^ d),
        (S = h[0] ^ _),
        (g = C(h[12] ^ T, 22)),
        (A = C(h[25] ^ I, 22)),
        (x = C(h[37] ^ P, 11)),
        (E = C(h[48] ^ L, 7)),
        (e = S ^ (g & A) ^ Kn[k]),
        (m[0] = e),
        (o = e),
        (e = g ^ (~A & x)),
        (m[2] = e),
        (f = e),
        (e = ~A ^ (x | E)),
        (m[4] = e),
        (c = e),
        (e = x ^ (E & S)),
        (m[6] = e),
        (u = e),
        (e = E ^ (S | g)),
        (m[8] = e),
        (b = e),
        (S = C(h[6] ^ v, 14)),
        (g = C(h[18] ^ L, 10)),
        (A = C(h[21] ^ O, 2)),
        (x = C(h[33] ^ B, 23)),
        (E = C(h[45] ^ I, 31)),
        (e = S ^ (g & A)),
        (m[10] = e),
        (o ^= e),
        (e = g ^ (A | x)),
        (m[12] = e),
        (f ^= e),
        (e = A ^ (~x | E)),
        (m[14] = e),
        (c ^= e),
        (e = x ^ (E & S)),
        (m[16] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[18] = e),
        (b ^= e),
        (S = C(h[3] ^ B, 1)),
        (g = C(h[14] ^ U, 3)),
        (A = C(h[27] ^ P, 13)),
        (x = C(h[38] ^ L, 4)),
        (E = C(h[40] ^ _, 9)),
        (e = S ^ (g & A)),
        (m[20] = e),
        (o ^= e),
        (e = g ^ (A | x)),
        (m[22] = e),
        (f ^= e),
        (e = A ^ (x & E)),
        (m[24] = e),
        (c ^= e),
        (e = x ^ (E | ~S)),
        (m[26] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[28] = e),
        (b ^= e),
        (S = C(h[9] ^ M, 14)),
        (g = C(h[10] ^ _, 18)),
        (A = C(h[22] ^ T, 5)),
        (x = C(h[35] ^ I, 8)),
        (E = C(h[46] ^ v, 28)),
        (e = S ^ (g | A)),
        (m[30] = e),
        (o ^= e),
        (e = g ^ (A & ~x)),
        (m[32] = e),
        (f ^= e),
        (e = A ^ (x & E)),
        (m[34] = e),
        (c ^= e),
        (e = x ^ (E | S)),
        (m[36] = e),
        (u ^= e),
        (e = E ^ (S & g)),
        (m[38] = e),
        (b ^= e),
        (S = C(h[4] ^ U, 31)),
        (g = C(h[17] ^ P, 28)),
        (A = C(h[29] ^ M, 20)),
        (x = C(h[31] ^ O, 21)),
        (E = C(h[42] ^ T, 1)),
        (e = S ^ (g & A)),
        (m[40] = e),
        (o ^= e),
        (e = g ^ (A | ~x)),
        (m[42] = e),
        (f ^= e),
        (e = A ^ (x | E)),
        (m[44] = e),
        (c ^= e),
        (e = x ^ (E & S)),
        (m[46] = e),
        (u ^= e),
        (e = E ^ (S | g)),
        (m[48] = e),
        (b ^= e),
        (S = h[1] ^ O),
        (g = C(h[13] ^ B, 22)),
        (A = C(h[24] ^ U, 21)),
        (x = C(h[36] ^ v, 10)),
        (E = C(h[49] ^ M, 7)),
        (e = S ^ (g & A) ^ Kn[k + 24]),
        (m[1] = e),
        (i = e),
        (e = g ^ (~A & x)),
        (m[3] = e),
        (s = e),
        (e = ~A ^ (x | E)),
        (m[5] = e),
        (l = e),
        (e = x ^ (E & S)),
        (m[7] = e),
        (d = e),
        (e = E ^ (S | g)),
        (m[9] = e),
        (w = e),
        (S = C(h[7] ^ P, 14)),
        (g = C(h[19] ^ M, 10)),
        (A = C(h[20] ^ _, 1)),
        (x = C(h[32] ^ T, 22)),
        (E = C(h[44] ^ U, 30)),
        (e = S ^ (g & A)),
        (m[11] = e),
        (i ^= e),
        (e = g ^ (A | x)),
        (m[13] = e),
        (s ^= e),
        (e = A ^ (~x | E)),
        (m[15] = e),
        (l ^= e),
        (e = x ^ (E & S)),
        (m[17] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[19] = e),
        (w ^= e),
        (S = h[2] ^ T),
        (g = C(h[15] ^ I, 3)),
        (A = C(h[26] ^ v, 12)),
        (x = C(h[39] ^ M, 4)),
        (E = C(h[41] ^ O, 9)),
        (e = S ^ (g & A)),
        (m[21] = e),
        (i ^= e),
        (e = g ^ (A | x)),
        (m[23] = e),
        (s ^= e),
        (e = A ^ (x & E)),
        (m[25] = e),
        (l ^= e),
        (e = x ^ (E | ~S)),
        (m[27] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[29] = e),
        (w ^= e),
        (S = C(h[8] ^ L, 13)),
        (g = C(h[11] ^ O, 18)),
        (A = C(h[23] ^ B, 5)),
        (x = C(h[34] ^ U, 7)),
        (E = C(h[47] ^ P, 28)),
        (e = S ^ (g | A)),
        (m[31] = e),
        (i ^= e),
        (e = g ^ (A & ~x)),
        (m[33] = e),
        (s ^= e),
        (e = A ^ (x & E)),
        (m[35] = e),
        (l ^= e),
        (e = x ^ (E | S)),
        (m[37] = e),
        (d ^= e),
        (e = E ^ (S & g)),
        (m[39] = e),
        (w ^= e),
        (S = C(h[5] ^ I, 31)),
        (g = C(h[16] ^ v, 27)),
        (A = C(h[28] ^ L, 19)),
        (x = C(h[30] ^ _, 20)),
        (E = C(h[43] ^ B, 1)),
        (e = S ^ (g & A)),
        (m[41] = e),
        (i ^= e),
        (e = g ^ (A | ~x)),
        (m[43] = e),
        (s ^= e),
        (e = A ^ (x | E)),
        (m[45] = e),
        (l ^= e),
        (e = x ^ (E & S)),
        (m[47] = e),
        (d ^= e),
        (e = E ^ (S | g)),
        (m[49] = e),
        (w ^= e));
    }
  }
}
function Hn(t) {
  let n = (t ^ (t >>> 1)) & 572662306;
  return (
    (t ^= n ^ (n << 1)),
    (n = (t ^ (t >>> 2)) & 202116108),
    (t ^= n ^ (n << 2)),
    (n = (t ^ (t >>> 4)) & 15728880),
    (t ^= n ^ (n << 4)),
    (n = (t ^ (t >>> 8)) & 65280),
    t ^ n ^ (n << 8)
  );
}
function Pi(t) {
  let n = (t ^ (t >>> 8)) & 65280;
  return (
    (t ^= n ^ (n << 8)),
    (n = (t ^ (t >>> 4)) & 15728880),
    (t ^= n ^ (n << 4)),
    (n = (t ^ (t >>> 2)) & 202116108),
    (t ^= n ^ (n << 2)),
    (n = (t ^ (t >>> 1)) & 572662306),
    t ^ n ^ (n << 1)
  );
}
function Vr(t, n) {
  for (let r = 0; r < n; r += 2) {
    let e = Hn(t[r]),
      o = Hn(t[r + 1]);
    ((t[r] = (e & 65535) | (o << 16)), (t[r + 1] = (e >>> 16) | (o & 4294901760)));
  }
}
function Yr(t, n) {
  for (let r = 0; r < n; r += 2) {
    let e = t[r],
      o = t[r + 1];
    ((t[r] = Pi((e & 65535) | (o << 16))), (t[r + 1] = Pi((e >>> 16) | (o & 4294901760))));
  }
}
function Ue(t) {
  ((t[2] = ~t[2]),
    (t[3] = ~t[3]),
    (t[14] = ~t[14]),
    (t[15] = ~t[15]),
    (t[16] = ~t[16]),
    (t[17] = ~t[17]),
    (t[28] = ~t[28]),
    (t[29] = ~t[29]),
    (t[34] = ~t[34]),
    (t[35] = ~t[35]),
    (t[44] = ~t[44]),
    (t[45] = ~t[45]));
}
function qr() {
  for (let t = 0; t < 50; t++) Ci[t] = 0;
}
function zr(t, n) {
  (Vr(t, 50), Ue(t), Hr(t, n), Ue(t), Yr(t, 50), qr());
}
function Di(t, n, r, e, o, i) {
  (Vr(t, 50), Ue(t));
  for (let f = 0; f < e; f++, r += o) {
    for (let s = 0; s < o; s += 2) {
      let c = Hn(n[r + s]),
        l = Hn(n[r + s + 1]);
      ((t[s] ^= (c & 65535) | (l << 16)), (t[s + 1] ^= (c >>> 16) | (l & 4294901760)));
    }
    Hr(t, i);
  }
  (Ue(t), Yr(t, 50), qr());
}
var Ef = Uint8Array.prototype.set,
  Kr = (t) => {
    if ((et(t, 'rounds'), t < 1 || t > 24)) throw Error('"rounds" expected integer 1..24');
  };
function Fi(t, n = 24) {
  if (!(t instanceof Uint32Array))
    throw TypeError('"s" expected Uint32Array(50), got type=' + typeof t);
  if (t.length !== 50) throw RangeError('"s" expected Uint32Array(50), got length=' + t.length);
  (Kr(n), zr(Ae(t), n));
}
class Vn {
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
  constructor(t, n, r, e = !1, o = 24) {
    if (
      (et(t, 'blockLen'),
      et(n, 'suffix'),
      et(o, 'rounds'),
      pn(e, 'enableXOF'),
      (this.blockLen = t),
      (this.suffix = n),
      (this.outputLen = r),
      (this.enableXOF = e),
      (this.canXOF = e),
      (this.rounds = o),
      et(r, 'outputLen'),
      !(0 < t && t < 200))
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
    let { state32: t, rounds: n } = this;
    if (this.stateI32Src !== t) ((this.stateI32 = Ae(t)), (this.stateI32Src = t));
    (Kr(n), Lt(t), zr(this.stateI32, n), Lt(t), (this.posOut = 0), (this.pos = 0));
  }
  update(t) {
    (_t(this), nt(t));
    let { blockLen: n, state: r, state32: e } = this,
      o = t.length,
      i = n % 4 === 0 && t.byteOffset % 4 === 0,
      f = n >>> 2,
      s = i && o >= n ? Ae(t) : void 0,
      c = Se && n % 8 === 0 && this.keccak === Vn.prototype.keccak;
    for (let l = 0; l < o;) {
      if (s !== void 0 && this.pos === 0 && l % 4 === 0 && o - l >= n) {
        if (this.stateI32Src !== e) ((this.stateI32 = Ae(e)), (this.stateI32Src = e));
        let d = this.stateI32,
          b = Math.floor((o - l) / n);
        if (c && b >= 2) {
          (Kr(this.rounds), Di(d, s, l / 4, b, f, this.rounds), (l += b * n), (this.posOut = 0));
          continue;
        }
        for (let w = 0, _ = l / 4; w < f; w++) d[w] ^= s[_ + w];
        ((l += n), (this.pos = n), this.keccak());
        continue;
      }
      let u = Math.min(n - this.pos, o - l);
      for (let d = 0; d < u; d++) r[this.pos++] ^= t[l++];
      if (this.pos === n) this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished) return;
    this.finished = !0;
    let { state: t, suffix: n, pos: r, blockLen: e } = this;
    if (((t[r] ^= n), (n & 128) !== 0 && r === e - 1)) this.keccak();
    ((t[e - 1] ^= 128), this.keccak());
  }
  writeInto(t, n) {
    (_t(this, !1), nt(t), this.finish());
    let r = this.state,
      { blockLen: e } = this;
    for (let o = 0, i = n ?? t.length; o < i;) {
      if (this.posOut >= e) this.keccak();
      let f = Math.min(e - this.posOut, i - o);
      (Ef.call(t, r.subarray(this.posOut, this.posOut + f), o), (this.posOut += f), (o += f));
    }
    return t;
  }
  xofInto(t) {
    if (!this.enableXOF) throw Error('XOF is not enabled');
    return this.writeInto(t);
  }
  xof(t) {
    return this.xofInto(new Uint8Array(se(t, 'bytes')));
  }
  digestInto(t) {
    if ((Jt(t, this), this.finished)) throw Error('digest() was already called');
    (this.writeInto(t, this.outputLen), this.destroy());
  }
  digest() {
    return (_t(this), bn(this));
  }
  destroy() {
    ((this.destroyed = !0), this.state.fill(0));
  }
  _cloneInto(t) {
    let { blockLen: n, suffix: r, outputLen: e, rounds: o, enableXOF: i } = this;
    return (
      (t ||= new Vn(n, r, e, i, o)),
      (t.blockLen = n),
      t.state32.set(this.state32),
      (t.pos = this.pos),
      (t.posOut = this.posOut),
      (t.finished = this.finished),
      (t.rounds = o),
      (t.suffix = r),
      (t.outputLen = e),
      (t.enableXOF = i),
      (t.canXOF = this.canXOF),
      (t.destroyed = this.destroyed),
      t
    );
  }
}
function Af(t, n, r, e, o, i, f, s) {
  for (let d = 0; d < n; d++) i[d] = t[d];
  i[n] ^= r;
  let c = ((n >>> 3) + 1) << 1,
    l = n >= e - 8;
  if (l) i[e - 1] ^= 128;
  if ((Lt(f), Vr(s, c), !l)) s[(e >>> 2) - 1] = -2147483648;
  (Ue(s), Hr(s, 24), Ue(s), Yr(s, ((o + 7) >>> 3) << 1), Lt(f), qr());
  let u = new Uint8Array(o);
  for (let d = 0; d < o; d++) u[d] = i[d];
  return u;
}
class $r {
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
  constructor(t, n, r) {
    ((this.blockLen = t), (this.suffix = n), (this.outputLen = r));
    let e = new ArrayBuffer(200);
    ((this.state = new Uint8Array(e)),
      (this.state32 = new Uint32Array(e)),
      (this.stateI32 = new Int32Array(e)));
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    let { state32: t } = this;
    (Lt(t), zr(this.stateI32, 24), Lt(t), (this.posOut = 0), (this.pos = 0));
  }
  update(t) {
    (_t(this), nt(t));
    let { blockLen: n, state: r, stateI32: e } = this,
      o = t.length,
      i = n >>> 2,
      f = t.byteOffset % 4 === 0 && o >= n ? Ae(t) : void 0;
    for (let s = 0; s < o;) {
      if (f !== void 0 && this.pos === 0 && s % 4 === 0 && o - s >= n) {
        let l = Math.floor((o - s) / n);
        if (Se && l >= 2) {
          (Di(e, f, s / 4, l, i, 24), (s += l * n), (this.posOut = 0));
          continue;
        }
        for (let u = 0, d = s / 4; u < i; u++) e[u] ^= f[d + u];
        ((s += n), this.keccak());
        continue;
      }
      let c = Math.min(n - this.pos, o - s);
      for (let l = 0; l < c; l++) r[this.pos++] ^= t[s++];
      if (this.pos === n) this.keccak();
    }
    return this;
  }
  digestInto(t) {
    (_t(this), Jt(t, this), (this.finished = !0));
    let { state: n, suffix: r, pos: e, blockLen: o, outputLen: i } = this;
    ((n[e] ^= r), (n[o - 1] ^= 128), this.keccak());
    for (let f = 0; f < i; f++) t[f] = n[f];
    this.destroy();
  }
  digest() {
    _t(this);
    let t = new Uint8Array(this.outputLen);
    return (this.digestInto(t), t);
  }
  destroy() {
    ((this.destroyed = !0), this.state.fill(0));
  }
  _cloneInto(t) {
    let { blockLen: n, suffix: r, outputLen: e } = this;
    return (
      (t ||= new $r(n, r, e)),
      (t.blockLen = n),
      t.state32.set(this.state32),
      (t.pos = this.pos),
      (t.posOut = this.posOut),
      (t.finished = this.finished),
      (t.suffix = r),
      (t.outputLen = e),
      (t.destroyed = this.destroyed),
      t
    );
  }
}
var Sf = (t, n, r, e) => {
  let o = Be(() => new $r(n, t, r), e),
    i = new ArrayBuffer(200),
    f = new Uint8Array(i),
    s = new Uint32Array(i),
    c = new Int32Array(i),
    l = !1,
    u = (d, b) => {
      let w = !l,
        _ = w ? i : new ArrayBuffer(200),
        O = w ? f : new Uint8Array(_),
        T = w ? s : new Uint32Array(_),
        B = w ? c : new Int32Array(_);
      if (w) l = !0;
      try {
        return Af(d, b, t, n, r, O, T, B);
      } finally {
        for (let U = 0; U < 50; U++) B[U] = 0;
        if (w) l = !1;
      }
    };
  return He(o, n - 1, u);
};
var ge = Sf(6, 136, 32, Ve(8));
var _f = (t, n, r, e = {}) =>
  ko(
    (o = {}) => (
      (o = _e({}, o, 'opts', ['dkLen'])),
      new Vn(n, t, o.dkLen === void 0 ? r : o.dkLen, !0)
    ),
    e,
  );
var nn = _f(31, 136, 32, Ve(12));
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var qt = nt;
var ne = wn;
function Gr(t, n = 'object') {
  if (
    t === null ||
    typeof t !== 'object' ||
    Array.isArray(t) ||
    Object.prototype.toString.call(t) !== '[object Object]'
  )
    throw TypeError(
      n === 'object'
        ? 'expected valid options object'
        : `"${n}" expected object, got type=${typeof t}`,
    );
  return t;
}
function Yn(t, n) {
  if (((t = nt(t)), (n = nt(n)), t.length !== n.length)) return !1;
  let r = 0;
  for (let e = 0; e < t.length; e++) r |= t[e] ^ n[e];
  return r === 0;
}
function Pt(t) {
  return new Uint8Array(nt(t));
}
function ji(t, ...n) {
  let r = (o) => (typeof o === 'number' ? o : o.bytesLen);
  for (let o = 0; o < n.length; o++) et(r(n[o]), `lengths[${o}]`);
  let e = n.reduce((o, i) => o + r(i), 0);
  return {
    bytesLen: e,
    encode: (o) => {
      let i = new Uint8Array(e);
      for (let f = 0, s = 0; f < n.length; f++) {
        let c = n[f],
          l = r(c),
          u = typeof c === 'number' ? o[f] : c.encode(o[f]);
        if ((nt(u, l, t), i.set(u, s), typeof c !== 'number')) u.fill(0);
        s += l;
      }
      return i;
    },
    decode: (o) => {
      nt(o, e, t);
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
function Gt(...t) {
  for (let n of t)
    if (Array.isArray(n)) for (let r of n) r.fill(0);
    else n.fill(0);
}
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var Q = 256,
  z = 3329,
  Bf = 1664,
  If = 3303,
  Of = 17,
  mt = -3327,
  Ki = 512,
  Tf = (() =>
    Object.freeze({
      512: Object.freeze({ N: Q, Q: z, K: 2, ETA1: 3, ETA2: 2, du: 10, dv: 4, RBGstrength: 128 }),
      768: Object.freeze({ N: Q, Q: z, K: 3, ETA1: 2, ETA2: 2, du: 10, dv: 4, RBGstrength: 192 }),
      1024: Object.freeze({ N: Q, Q: z, K: 4, ETA1: 2, ETA2: 2, du: 11, dv: 5, RBGstrength: 256 }),
    }))(),
  Zn = (() => {
    let t = (s) => {
        let c = ((s % z) + z) % z;
        return c > Bf ? c - z : c;
      },
      n = new Uint16Array(128),
      r = 1;
    for (let s = 0; s < 128; s++) ((n[s] = r), (r = (r * Of) % z));
    let e = new Int16Array(128),
      o = 0;
    for (let s = 0; s < 128; s++) {
      let c = 0;
      for (let u = 0, d = s; u < 7; u++, d >>= 1) c = (c << 1) | (d & 1);
      let l = n[c];
      if (s === 1) o = l;
      e[s] = t(l * 65536);
    }
    let i = new Int16Array(128);
    for (let s = 0; s < 128; s++) {
      let c = e[64 + (s >> 1)];
      i[s] = s & 1 ? -c : c;
    }
    let f = t(o * If * 65536);
    return { zetasMont: e, gammasMont: i, z1fMont: f };
  })();
function qn(t, n) {
  let { zetasMont: r } = Zn,
    e = 0;
  for (let o = 128; o >= 8; o >>= 2) {
    let i = o >> 1,
      f = o << 1;
    for (let s = 0; s < Q; s += f) {
      let c = r[++e],
        l = e << 1,
        u = r[l],
        d = r[l + 1];
      for (let b = n + s, w = n + s + i; b < w; b++) {
        let _ = b + i,
          O = b + o,
          T = O + i,
          B = t[b],
          U = t[_],
          I = t[O],
          v = t[T],
          P = Math.imul(I, c),
          L = (P - Math.imul((Math.imul(P, mt) << 16) >> 16, z)) >> 16,
          M = Math.imul(v, c),
          S = (M - Math.imul((Math.imul(M, mt) << 16) >> 16, z)) >> 16,
          g = (B + L) | 0,
          A = (B - L) | 0,
          x = (U + S) | 0,
          E = (U - S) | 0,
          F = Math.imul(x, u),
          k = (F - Math.imul((Math.imul(F, mt) << 16) >> 16, z)) >> 16,
          h = Math.imul(E, d),
          m = (h - Math.imul((Math.imul(h, mt) << 16) >> 16, z)) >> 16;
        ((t[b] = (g + k) | 0), (t[_] = (g - k) | 0), (t[O] = (A + m) | 0), (t[T] = (A - m) | 0));
      }
    }
    e += Q / o;
  }
  for (let o = 0; o < Q; o += 4) {
    let i = r[++e],
      f = n + o,
      s = t[f],
      c = t[f + 2],
      l = Math.imul(c, i),
      u = (l - Math.imul((Math.imul(l, mt) << 16) >> 16, z)) >> 16;
    ((t[f] = (s + u) | 0), (t[f + 2] = (s - u) | 0));
    let d = t[f + 1],
      b = t[f + 3],
      w = Math.imul(b, i),
      _ = (w - Math.imul((Math.imul(w, mt) << 16) >> 16, z)) >> 16;
    ((t[f + 1] = (d + _) | 0), (t[f + 3] = (d - _) | 0));
  }
}
function Zr(t, n) {
  let { zetasMont: r, z1fMont: e } = Zn,
    o = 127;
  for (let s = 0; s < Q; s += 4) {
    let c = r[o--],
      l = n + s,
      u = t[l],
      d = t[l + 2],
      b = (d - u) | 0,
      w = Math.imul(b, c);
    ((t[l] = (u + d) | 0), (t[l + 2] = (w - Math.imul((Math.imul(w, mt) << 16) >> 16, z)) >> 16));
    let _ = t[l + 1],
      O = t[l + 3],
      T = (O - _) | 0,
      B = Math.imul(T, c);
    ((t[l + 1] = (_ + O) | 0),
      (t[l + 3] = (B - Math.imul((Math.imul(B, mt) << 16) >> 16, z)) >> 16));
  }
  for (let s = 4; s <= 16; s <<= 2) {
    let c = s << 1,
      l = s << 2;
    for (let u = 0, d = 128 / s - 1; u < Q; u += l, d--) {
      let b = d << 1,
        w = b + 1,
        _ = r[w],
        O = r[b],
        T = r[d];
      for (let B = n + u, U = n + u + s; B < U; B++) {
        let I = B + s,
          v = B + c,
          P = v + s,
          L = t[B],
          M = t[I],
          S = t[v],
          g = t[P],
          A = (L + M) | 0,
          x = (M - L) | 0,
          E = Math.imul(x, _),
          F = (E - Math.imul((Math.imul(E, mt) << 16) >> 16, z)) >> 16,
          k = (S + g) | 0,
          h = (g - S) | 0,
          m = Math.imul(h, O),
          K = (m - Math.imul((Math.imul(m, mt) << 16) >> 16, z)) >> 16;
        t[B] = (A + k) | 0;
        let H = (k - A) | 0,
          N = Math.imul(H, T);
        ((t[v] = (N - Math.imul((Math.imul(N, mt) << 16) >> 16, z)) >> 16), (t[I] = (F + K) | 0));
        let V = (K - F) | 0,
          p = Math.imul(V, T);
        t[P] = (p - Math.imul((Math.imul(p, mt) << 16) >> 16, z)) >> 16;
      }
    }
  }
  let i = r[3],
    f = r[2];
  for (let s = n, c = n + 64; s < c; s++) {
    let l = s + 64,
      u = s + 128,
      d = s + 192,
      b = t[s],
      w = t[l],
      _ = t[u],
      O = t[d],
      T = (b + w) | 0,
      B = (w - b) | 0,
      U = Math.imul(B, i),
      I = (U - Math.imul((Math.imul(U, mt) << 16) >> 16, z)) >> 16,
      v = (_ + O) | 0,
      P = (O - _) | 0,
      L = Math.imul(P, f),
      M = (L - Math.imul((Math.imul(L, mt) << 16) >> 16, z)) >> 16,
      S = (T + v) | 0,
      g = Math.imul(S, Ki);
    t[s] = (g - Math.imul((Math.imul(g, mt) << 16) >> 16, z)) >> 16;
    let A = (v - T) | 0,
      x = Math.imul(A, e);
    t[u] = (x - Math.imul((Math.imul(x, mt) << 16) >> 16, z)) >> 16;
    let E = (I + M) | 0,
      F = Math.imul(E, Ki);
    t[l] = (F - Math.imul((Math.imul(F, mt) << 16) >> 16, z)) >> 16;
    let k = (M - I) | 0,
      h = Math.imul(k, e);
    t[d] = (h - Math.imul((Math.imul(h, mt) << 16) >> 16, z)) >> 16;
  }
}
function Hi(t, n, r, e) {
  for (let o = 0; o < 128; o++) {
    let i = e + (o << 1),
      f = n + o * 3,
      s = r[i],
      c = r[i + 1];
    ((t[f] = s), (t[f + 1] = (s >> 8) | (c << 4)), (t[f + 2] = c >> 4));
  }
}
function Vi(t, n, r, e) {
  for (let o = 0; o < 128; o++) {
    let i = n + (o << 1),
      f = e + o * 3,
      s = r[f],
      c = r[f + 1],
      l = r[f + 2],
      u = (s | ((c & 15) << 8)) - z,
      d = ((c >> 4) | (l << 4)) - z;
    ((t[i] = u + ((u >> 31) & z)), (t[i + 1] = d + ((d >> 31) & z)));
  }
}
function Yi(t, n, r, e, o) {
  for (let i = 0; i < 128; i++) {
    let f = n + (i << 1),
      s = e + i * 3,
      c = r[s],
      l = r[s + 1],
      u = r[s + 2],
      d = c | ((l & 15) << 8),
      b = (l >> 4) | (u << 4);
    if (d >= z || b >= z) throw Error(`ML-KEM.${o}: wrong publicKey modulus`);
    ((t[f] = d), (t[f + 1] = b));
  }
}
function Rf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = n + e,
      f = ((r[o] - 833) ^ (r[o] - 2497)) >>> 31,
      s = ((r[o + 1] - 833) ^ (r[o + 1] - 2497)) >>> 31,
      c = ((r[o + 2] - 833) ^ (r[o + 2] - 2497)) >>> 31,
      l = ((r[o + 3] - 833) ^ (r[o + 3] - 2497)) >>> 31,
      u = ((r[o + 4] - 833) ^ (r[o + 4] - 2497)) >>> 31,
      d = ((r[o + 5] - 833) ^ (r[o + 5] - 2497)) >>> 31,
      b = ((r[o + 6] - 833) ^ (r[o + 6] - 2497)) >>> 31,
      w = ((r[o + 7] - 833) ^ (r[o + 7] - 2497)) >>> 31;
    t[i] = f | (s << 1) | (c << 2) | (l << 3) | (u << 4) | (d << 5) | (b << 6) | (w << 7);
  }
}
function Lf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = r + e,
      f = n[i];
    ((t[o] = -(f & 1) & 1665),
      (t[o + 1] = -((f >> 1) & 1) & 1665),
      (t[o + 2] = -((f >> 2) & 1) & 1665),
      (t[o + 3] = -((f >> 3) & 1) & 1665),
      (t[o + 4] = -((f >> 4) & 1) & 1665),
      (t[o + 5] = -((f >> 5) & 1) & 1665),
      (t[o + 6] = -((f >> 6) & 1) & 1665),
      (t[o + 7] = -(f >> 7) & 1665));
  }
}
function kf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = n + e * 5,
      f = ((Math.imul(r[o], 2520) + 131068) >>> 18) & 31,
      s = ((Math.imul(r[o + 1], 2520) + 131068) >>> 18) & 31,
      c = ((Math.imul(r[o + 2], 2520) + 131068) >>> 18) & 31,
      l = ((Math.imul(r[o + 3], 2520) + 131068) >>> 18) & 31,
      u = ((Math.imul(r[o + 4], 2520) + 131068) >>> 18) & 31,
      d = ((Math.imul(r[o + 5], 2520) + 131068) >>> 18) & 31,
      b = ((Math.imul(r[o + 6], 2520) + 131068) >>> 18) & 31,
      w = ((Math.imul(r[o + 7], 2520) + 131068) >>> 18) & 31;
    ((t[i] = f | (s << 5)),
      (t[i + 1] = (s >> 3) | (c << 2) | (l << 7)),
      (t[i + 2] = (l >> 1) | (u << 4)),
      (t[i + 3] = (u >> 4) | (d << 1) | (b << 6)),
      (t[i + 4] = (b >> 2) | (w << 3)));
  }
}
function Uf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = r + e * 5,
      f = n[i],
      s = n[i + 1],
      c = n[i + 2],
      l = n[i + 3],
      u = n[i + 4];
    ((t[o] = (Math.imul(f & 31, z) + 16) >>> 5),
      (t[o + 1] = (Math.imul((f >> 5) | ((s & 3) << 3), z) + 16) >>> 5),
      (t[o + 2] = (Math.imul((s >> 2) & 31, z) + 16) >>> 5),
      (t[o + 3] = (Math.imul((s >> 7) | ((c & 15) << 1), z) + 16) >>> 5),
      (t[o + 4] = (Math.imul((c >> 4) | ((l & 1) << 4), z) + 16) >>> 5),
      (t[o + 5] = (Math.imul((l >> 1) & 31, z) + 16) >>> 5),
      (t[o + 6] = (Math.imul((l >> 6) | ((u & 7) << 2), z) + 16) >>> 5),
      (t[o + 7] = (Math.imul(u >> 3, z) + 16) >>> 5));
  }
}
function de(t) {
  let n = (t << 11) + 1664,
    r = Math.imul(n >> 8, 20158) >> 18;
  return (r + ((3328 - (n - Math.imul(r, z))) >>> 31)) & 2047;
}
function Mf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = n + e * 11,
      f = de(r[o]),
      s = de(r[o + 1]),
      c = de(r[o + 2]),
      l = de(r[o + 3]),
      u = de(r[o + 4]),
      d = de(r[o + 5]),
      b = de(r[o + 6]),
      w = de(r[o + 7]);
    ((t[i] = f),
      (t[i + 1] = (f >> 8) | (s << 3)),
      (t[i + 2] = (s >> 5) | (c << 6)),
      (t[i + 3] = c >> 2),
      (t[i + 4] = (c >> 10) | (l << 1)),
      (t[i + 5] = (l >> 7) | (u << 4)),
      (t[i + 6] = (u >> 4) | (d << 7)),
      (t[i + 7] = d >> 1),
      (t[i + 8] = (d >> 9) | (b << 2)),
      (t[i + 9] = (b >> 6) | (w << 5)),
      (t[i + 10] = w >> 3));
  }
}
function Nf(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 3,
      i = r + e * 11,
      f = n[i],
      s = n[i + 1],
      c = n[i + 2],
      l = n[i + 3],
      u = n[i + 4],
      d = n[i + 5],
      b = n[i + 6],
      w = n[i + 7],
      _ = n[i + 8],
      O = n[i + 9],
      T = n[i + 10];
    ((t[o] = (Math.imul(f | ((s & 7) << 8), z) + 1024) >>> 11),
      (t[o + 1] = (Math.imul((s >> 3) | ((c & 63) << 5), z) + 1024) >>> 11),
      (t[o + 2] = (Math.imul((c >> 6) | (l << 2) | ((u & 1) << 10), z) + 1024) >>> 11),
      (t[o + 3] = (Math.imul((u >> 1) | ((d & 15) << 7), z) + 1024) >>> 11),
      (t[o + 4] = (Math.imul((d >> 4) | ((b & 127) << 4), z) + 1024) >>> 11),
      (t[o + 5] = (Math.imul((b >> 7) | (w << 1) | ((_ & 3) << 9), z) + 1024) >>> 11),
      (t[o + 6] = (Math.imul((_ >> 2) | ((O & 31) << 6), z) + 1024) >>> 11),
      (t[o + 7] = (Math.imul((O >> 5) | (T << 3), z) + 1024) >>> 11));
  }
}
function zn(t) {
  let n = (Math.imul(t, 20159) + 33554432) >> 26,
    r = (t - Math.imul(n, z)) | 0;
  return (r + ((r >> 31) & z)) | 0;
}
function Gn(t) {
  let n = (Math.imul(t >> 14, 20159) + 2048) >> 12,
    r = (t - Math.imul(n, z)) | 0,
    e = (Math.imul(r, 20159) + 33554432) >> 26;
  return (r - Math.imul(e, z)) | 0;
}
function vf(t) {
  let n = Gn(t);
  return (n + ((n >> 31) & z)) | 0;
}
function Pf(t, n, r, e, o) {
  let { gammasMont: i } = Zn;
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = n[r + s],
      l = n[r + s + 1],
      u = e[o + s],
      d = e[o + s + 1],
      b = Math.imul(l, d),
      w = (b - Math.imul((Math.imul(b, mt) << 16) >> 16, z)) >> 16;
    ((t[s] = (t[s] + Math.imul(c, u) + Math.imul(w, i[f])) | 0),
      (t[s + 1] = (t[s + 1] + Math.imul(c, d) + Math.imul(l, u)) | 0));
  }
}
function qi(t, n, r) {
  let { gammasMont: e } = Zn;
  for (let o = 0; o < r; o++) {
    let i = o * Q,
      f = o * 128;
    for (let s = 0; s < 128; s++) {
      let c = Math.imul(t[i + (s << 1) + 1], e[s]);
      n[f + s] = (c - Math.imul((Math.imul(c, mt) << 16) >> 16, z)) >> 16;
    }
  }
}
function zi(t, n, r, e, o, i) {
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = n[s],
      l = n[s + 1],
      u = r[e + s],
      d = r[e + s + 1];
    ((t[s] = (t[s] + Math.imul(c, u) + Math.imul(l, o[i + f])) | 0),
      (t[s + 1] = (t[s + 1] + Math.imul(c, d) + Math.imul(l, u)) | 0));
  }
}
function $i(t, n, r, e, o, i) {
  for (let f = 0; f < 128; f++) {
    let s = f << 1,
      c = 0,
      l = 0;
    for (let u = 0; u < i; u++) {
      let d = r + u * Q + s,
        b = u * Q + s,
        w = n[d],
        _ = n[d + 1],
        O = e[b],
        T = e[b + 1];
      ((c = (c + Math.imul(w, O) + Math.imul(_, o[u * 128 + f])) | 0),
        (l = (l + Math.imul(w, T) + Math.imul(_, O)) | 0));
    }
    ((t[s] = Gn(c)), (t[s + 1] = Gn(l)));
  }
}
function Gi(t) {
  for (let n = 0; n < Q; n++) t[n] = Gn(t[n]);
}
function Me() {
  let t = new Uint8Array(200);
  return { b: t, w: new Uint32Array(t.buffer) };
}
function Xn(t) {
  (Lt(t.w), Fi(t.w), Lt(t.w));
}
function Cf(t, n, r, e) {
  let { b: o } = t;
  (o.fill(0),
    o.set(n, 0),
    (o[32] = r),
    (o[33] = 6),
    (o[71] = 128),
    Xn(t),
    e.set(o.subarray(0, 64)));
}
function $n(t, n, r, e) {
  let { b: o } = t;
  (o.fill(0),
    o.set(n, 0),
    o.set(r, 32),
    (o[64] = 6),
    (o[71] = 128),
    Xn(t),
    e.set(o.subarray(0, 64)));
}
function Xr(t, n, r, e, o, i) {
  let { b: f } = t;
  (f.fill(0), f.set(e, 0), (f[32] = o), (f[33] = i), (f[34] = 31), (f[167] = 128));
  let s = 0;
  while (s < Q) {
    Xn(t);
    let c = 0;
    for (; c < 168 && s < Q - 1; c += 3) {
      let l = f[c],
        u = f[c + 1],
        d = f[c + 2],
        b = l | ((u & 15) << 8),
        w = (u >> 4) | (d << 4);
      ((n[r + s] = b), (s += (b - z) >>> 31), (n[r + s] = w), (s += (w - z) >>> 31));
    }
    for (; c < 168 && s < Q; c += 3) {
      let l = f[c],
        u = f[c + 1],
        d = f[c + 2],
        b = l | ((u & 15) << 8);
      if (b < z) {
        n[r + s++] = b;
        break;
      }
      let w = (u >> 4) | (d << 4);
      if (w < z) n[r + s++] = w;
    }
  }
}
function Df(t, n, r) {
  for (let e = 0; e < 32; e++) {
    let o = e << 2,
      i = n + (e << 3),
      f = r[o] | (r[o + 1] << 8) | (r[o + 2] << 16) | (r[o + 3] << 24),
      s = (f & 1431655765) + ((f >>> 1) & 1431655765);
    ((t[i] = (s & 3) - ((s >>> 2) & 3)),
      (t[i + 1] = ((s >>> 4) & 3) - ((s >>> 6) & 3)),
      (t[i + 2] = ((s >>> 8) & 3) - ((s >>> 10) & 3)),
      (t[i + 3] = ((s >>> 12) & 3) - ((s >>> 14) & 3)),
      (t[i + 4] = ((s >>> 16) & 3) - ((s >>> 18) & 3)),
      (t[i + 5] = ((s >>> 20) & 3) - ((s >>> 22) & 3)),
      (t[i + 6] = ((s >>> 24) & 3) - ((s >>> 26) & 3)),
      (t[i + 7] = ((s >>> 28) & 3) - ((s >>> 30) & 3)));
  }
}
function Wr(t, n, r, e, o) {
  let { b: i } = t;
  (i.fill(0), i.set(e, 0), (i[32] = o), (i[33] = 31), (i[135] = 128), Xn(t), Df(n, r, i));
}
function Zi(t, n, r, e) {
  let o = 0;
  for (let s = 0; s < t.length; s++) o |= t[s] ^ n[s];
  let i = ((o - 1) >> 31) & 255,
    f = new Uint8Array(32);
  for (let s = 0; s < 32; s++) f[s] = e[s] ^ (i & (r[s] ^ e[s]));
  return f;
}
function Ff(t, n) {
  let { K: r, ETA1: e, du: o, dv: i } = t,
    { cPackU: f, uDecompU: s, cPackV: c, uDecompV: l, cbd1: u } = n,
    d = 384 * r,
    b = d + 32,
    w = 2 * d + 96,
    _ = 32 * o,
    O = 32 * i,
    T = r * _ + O,
    B = 32,
    U = 64,
    I = (L, M, S, g, A, x) => {
      let E = new Int32Array(r * Q),
        F = new Int32Array(r * 128),
        k = new Int32Array(Q),
        h = new Int32Array(Q),
        m = M === null ? new Int32Array(Q) : null,
        K = e === 3 ? new Uint8Array(192) : void 0;
      try {
        for (let N = 0; N < r; N++) (u(x, E, N * Q, A, N, K), qn(E, N * Q));
        qi(E, F, r);
        let H = new Uint8Array(T);
        for (let N = 0; N < r; N++) {
          if (M !== null) $i(k, M, N * r * Q, E, F, r);
          else {
            k.fill(0);
            for (let V = 0; V < r; V++) (Xr(x, m, 0, S, N, V), zi(k, m, E, V * Q, F, V * 128));
            Gi(k);
          }
          (Zr(k, 0), Wr(x, h, 0, A, r + N));
          for (let V = 0; V < Q; V++) k[V] = zn((k[V] + h[V]) | 0);
          f(H, N * _, k);
        }
        ($i(k, L, 0, E, F, r), Zr(k, 0), Wr(x, h, 0, A, 2 * r));
        for (let N = 0; N < Q; N++) k[N] = (k[N] + h[N]) | 0;
        Lf(h, g, 0);
        for (let N = 0; N < Q; N++) k[N] = zn((k[N] + h[N]) | 0);
        return (c(H, r * _, k), H);
      } finally {
        if ((E.fill(0), F.fill(0), k.fill(0), h.fill(0), m !== null)) m.fill(0);
        if (K !== void 0) K.fill(0);
      }
    },
    v = (L, M) => {
      let S = new Int32Array(Q),
        g = new Int32Array(Q),
        A = new Int32Array(Q);
      try {
        for (let E = 0; E < r; E++)
          (s(g, L, E * _), qn(g, 0), Vi(A, 0, M, E * 384), Pf(S, A, 0, g, 0));
        (Gi(S), Zr(S, 0), l(g, L, r * _));
        for (let E = 0; E < Q; E++) g[E] = zn((g[E] - S[E]) | 0);
        let x = new Uint8Array(32);
        return (Rf(x, 0, g), x);
      } finally {
        (S.fill(0), g.fill(0), A.fill(0));
      }
    },
    P = Object.freeze({
      secretKey: w,
      publicKey: b,
      cipherText: T,
      seed: 64,
      msg: 32,
      msgRand: 32,
    });
  return Object.freeze({
    info: Object.freeze({ type: 'ml-kem' }),
    lengths: P,
    keygen: (L) => {
      let M = L === void 0,
        S = M ? ne(64) : L,
        g = Me(),
        A = new Uint8Array(64),
        x = new Int32Array(r * Q),
        E = new Int32Array(r * 128),
        F = new Int32Array(Q),
        k = new Int32Array(Q),
        h = new Int32Array(Q),
        m = e === 3 ? new Uint8Array(192) : void 0,
        K;
      try {
        (qt(S, 64, 'seed'), Cf(g, S.subarray(0, 32), r, A));
        let H = A.subarray(0, 32),
          N = A.subarray(32, 64),
          V = new Uint8Array(b),
          p = new Uint8Array(w);
        for (let a = 0; a < r; a++) {
          (u(g, x, a * Q, N, a, m), qn(x, a * Q));
          let y = a * Q;
          for (let R = 0; R < Q; R++) x[y + R] = zn(x[y + R]);
          Hi(p, a * 384, x, y);
        }
        qi(x, E, r);
        for (let a = 0; a < r; a++) {
          (u(g, F, 0, N, r + a, m), qn(F, 0), h.fill(0));
          for (let y = 0; y < r; y++) (Xr(g, k, 0, H, y, a), zi(h, k, x, y * Q, E, y * 128));
          for (let y = 0; y < Q; y++) h[y] = vf((h[y] + F[y]) | 0);
          Hi(V, a * 384, h, 0);
        }
        return (
          V.set(H, d),
          (K = ge(V)),
          p.set(V, d),
          p.set(K, d + b),
          p.set(S.subarray(32, 64), w - 32),
          { publicKey: V, secretKey: p }
        );
      } finally {
        if (
          (g.b.fill(0),
          A.fill(0),
          x.fill(0),
          E.fill(0),
          F.fill(0),
          k.fill(0),
          h.fill(0),
          m !== void 0)
        )
          m.fill(0);
        if (K !== void 0) K.fill(0);
        if (M) S.fill(0);
      }
    },
    getPublicKey: (L) => (qt(L, w, 'secretKey'), Uint8Array.from(L.subarray(d, d + b))),
    encapsulate: (L, M) => {
      let S = M === void 0,
        g = S ? ne(32) : M,
        A = Me(),
        x = new Uint8Array(64),
        E = new Int32Array(r * Q);
      try {
        ((L = Pt(qt(L, b, 'publicKey'))), qt(g, 32, 'message'));
        for (let k = 0; k < r; k++) Yi(E, k * Q, L, k * 384, 'encapsulate');
        return (
          $n(A, g, ge(L), x),
          {
            cipherText: I(E, null, L.subarray(d), g, x.subarray(32, 64), A),
            sharedSecret: Pt(x.subarray(0, 32)),
          }
        );
      } finally {
        if ((A.b.fill(0), x.fill(0), E.fill(0), S)) g.fill(0);
      }
    },
    decapsulate: (L, M) => {
      (qt(M, w, 'secretKey'), (L = Pt(qt(L, T, 'cipherText'))));
      let S = M.subarray(d, d + b),
        g = M.subarray(d + b, w - 32);
      if (!Yn(ge(S), g)) throw Error('invalid secretKey: hash check failed');
      let A = M.subarray(w - 32, w),
        x = Me(),
        E = new Uint8Array(64),
        F = new Int32Array(r * Q),
        k,
        h,
        m;
      try {
        ((k = v(L, M)), $n(x, k, g, E));
        for (let K = 0; K < r; K++) Vi(F, K * Q, S, K * 384);
        return (
          (h = I(F, null, S.subarray(d), k, E.subarray(32, 64), x)),
          (m = nn.create({ dkLen: 32 }).update(A).update(L).digest()),
          Zi(L, h, E.subarray(0, 32), m)
        );
      } finally {
        if ((x.b.fill(0), E.fill(0), F.fill(0), k !== void 0)) k.fill(0);
        if (h !== void 0) h.fill(0);
        if (m !== void 0) m.fill(0);
      }
    },
    prepare: (L) => {
      qt(L, b, 'publicKey');
      let M = Pt(L),
        S = new Int32Array(r * Q);
      for (let k = 0; k < r; k++) Yi(S, k * Q, M, k * 384, 'prepare');
      let g = ge(M),
        A = new Int32Array(r * r * Q),
        x = M.subarray(d),
        E = Me();
      try {
        for (let k = 0; k < r; k++) for (let h = 0; h < r; h++) Xr(E, A, (k * r + h) * Q, x, k, h);
      } finally {
        E.b.fill(0);
      }
      let F = !1;
      return Object.freeze({
        publicKey: M,
        encapsulate: (k) => {
          if (F) throw Error('ML-KEM.encapsulate: prepared key used after clean()');
          let h = k === void 0,
            m = h ? ne(32) : k,
            K = Me(),
            H = new Uint8Array(64);
          try {
            return (
              qt(m, 32, 'message'),
              $n(K, m, g, H),
              {
                cipherText: I(S, A, null, m, H.subarray(32, 64), K),
                sharedSecret: Pt(H.subarray(0, 32)),
              }
            );
          } finally {
            if ((K.b.fill(0), H.fill(0), h)) m.fill(0);
          }
        },
        decapsulate: (k, h) => {
          if (F) throw Error('ML-KEM.decapsulate: prepared key used after clean()');
          (qt(h, w, 'secretKey'), (k = Pt(qt(k, T, 'cipherText'))));
          let m = h.subarray(d, d + b),
            K = h.subarray(d + b, w - 32);
          if (!Yn(m, M) || !Yn(K, g))
            throw Error('ML-KEM.decapsulate: secretKey does not match prepared publicKey');
          let H = h.subarray(w - 32, w),
            N = Me(),
            V = new Uint8Array(64),
            p,
            a,
            y;
          try {
            return (
              (p = v(k, h)),
              $n(N, p, g, V),
              (a = I(S, A, null, p, V.subarray(32, 64), N)),
              (y = nn.create({ dkLen: 32 }).update(H).update(k).digest()),
              Zi(k, a, V.subarray(0, 32), y)
            );
          } finally {
            if ((N.b.fill(0), V.fill(0), p !== void 0)) p.fill(0);
            if (a !== void 0) a.fill(0);
            if (y !== void 0) y.fill(0);
          }
        },
        clean: () => {
          if (!F) (S.fill(0), A.fill(0), (F = !0));
        },
      });
    },
  });
}
var Xi = (() => Ff(Tf[1024], { cPackU: Mf, uDecompU: Nf, cPackV: kf, uDecompV: Uf, cbd1: Wr }))();
/*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) */ var jf = (t, n) => {
  let r = Gr(t, n);
  return (
    Gr(r.lengths, `${n}.lengths`),
    Dt(r.keygen, `${n}.keygen`),
    Dt(r.getPublicKey, `${n}.getPublicKey`),
    Dt(r.encapsulate, `${n}.encapsulate`),
    Dt(r.decapsulate, `${n}.decapsulate`),
    r
  );
};
function Ne(t, n) {
  let r = et(t, n);
  if (r === 0) throw RangeError(`"${n}" expected integer greater than 0, got 0`);
  return r;
}
function rn(t, n) {
  let r = ji(
    n,
    ...t.map((e) => {
      if (typeof e.lengths[n] !== 'number') throw Error('wrong length: ' + n);
      return Ne(e.lengths[n], n);
    }),
  );
  return (Ne(r.bytesLen, n), r);
}
function Kf(t, n, ...r) {
  let e = n,
    o = r,
    i = rn(o, 'seed'),
    f = rn(o, 'publicKey'),
    s = Ne(t === void 0 ? i.bytesLen : t, 'realSeedLen');
  function c(u) {
    nt(u, s);
    let d = e(u, i.bytesLen),
      b = d.buffer === u.buffer ? Pt(d) : d,
      w = [],
      _ = [],
      O = [],
      T = [],
      B = !1;
    try {
      for (let U of i.decode(b)) w.push(Pt(U));
      for (let U = 0; U < o.length; U++) {
        let I = o[U].keygen(w[U]);
        (_.push(I.secretKey), O.push(Pt(I.secretKey)), T.push(I.publicKey));
      }
      return ((B = !0), { secretKey: O, publicKey: T });
    } finally {
      if ((Gt(b, w, _), !B)) Gt(O);
    }
  }
  let l = (u) => {
    let d = u === void 0 ? ne(s) : Pt(u),
      b;
    try {
      let { publicKey: w, secretKey: _ } = c(d);
      try {
        b = { secretKey: d, publicKey: f.encode(w) };
      } finally {
        Gt(w, _);
      }
      return b;
    } finally {
      if (!b) Gt(d);
    }
  };
  return {
    info: { lengths: { seed: s, publicKey: f.bytesLen, secretKey: s } },
    getPublicKey: (u) => {
      nt(u, s, 'secretKey');
      let d = l(u);
      return (Gt(d.secretKey), d.publicKey);
    },
    keygen: l,
    expandDecapsulationKey: c,
    realSeedLen: s,
  };
}
function Hf(t, n, r, e, ...o) {
  if (t !== void 0) Ne(t, 'realSeedLen');
  if (n !== void 0) Ne(n, 'realMsgLen');
  if (typeof r !== 'function')
    throw TypeError('"expandSeed" expected function, got type=' + typeof r);
  if (typeof e !== 'function')
    throw TypeError('"combiner" expected function, got type=' + typeof e);
  let i = e,
    f = o;
  if (f.length === 0) throw RangeError('combineKEMS requires at least one KEM');
  for (let _ = 0; _ < f.length; _++) jf(f[_], `kems[${_}]`);
  let s = Kf(t, r, ...f),
    c = rn(f, 'cipherText'),
    l = rn(f, 'publicKey'),
    u = rn(f, 'msg'),
    d = Ne(n === void 0 ? u.bytesLen : n, 'realMsgLen'),
    b = Object.freeze({ ...s.info.lengths, msg: d, msgRand: u.bytesLen, cipherText: c.bytesLen }),
    w = (_, O, T) => {
      let B = i(_, O, T);
      try {
        return Pt(nt(B, d, 'sharedSecret'));
      } catch (U) {
        if (ye(B)) {
          let I = (P) =>
            B.buffer === P.buffer &&
            B.byteOffset < P.byteOffset + P.byteLength &&
            P.byteOffset < B.byteOffset + B.byteLength;
          if (!(_.some(I) || O.some(I))) Gt(B);
        }
        throw U;
      }
    };
  return Object.freeze({
    lengths: b,
    getPublicKey: s.getPublicKey,
    keygen: s.keygen,
    encapsulate(_, O = ne(u.bytesLen)) {
      let T = l.decode(_),
        B = u.decode(O),
        U = [],
        I = [];
      try {
        for (let P = 0; P < f.length; P++) {
          let L = f[P].encapsulate(T[P], B[P]);
          (U.push(L.sharedSecret), I.push(L.cipherText));
        }
        let v = c.encode(I);
        return { sharedSecret: w(T, I, U), cipherText: v };
      } finally {
        Gt(U, I);
      }
    },
    decapsulate(_, O) {
      let T = c.decode(_),
        { publicKey: B, secretKey: U } = s.expandDecapsulationKey(O),
        I = [];
      try {
        for (let v = 0; v < f.length; v++) I.push(f[v].decapsulate(T[v], U[v]));
        return w(B, T, I);
      } finally {
        Gt(U, I);
      }
    },
  });
}
function Vf(t, n, r, e) {
  let o = t.Point.Fn;
  if (!o) throw Error('no Point.Fn');
  function i(s) {
    let c;
    for (let d = 0, b = n; ; d = b, b += n) {
      if (b > s.length) throw Error('rejection sampling failed');
      if (((c = o.fromBytes(s.subarray(d, b), !0)), o.isValidNot0(c))) break;
    }
    let l = o.toBytes(o.create(c)),
      u = t.getPublicKey(l, !1);
    return { secretKey: l, publicKey: u };
  }
  let f = (s, c) => t.getSharedSecret(c, s).subarray(1);
  return {
    lengths: { secretKey: n, publicKey: r, seed: e, msg: e, cipherText: r },
    keygen(s = ne(e)) {
      return (nt(s, e, 'seed'), i(s));
    },
    getPublicKey(s) {
      return t.getPublicKey(s, !1);
    },
    encapsulate(s, c = ne(e)) {
      nt(c, e, 'rand');
      let l = void 0;
      try {
        l = i(c).secretKey;
        let u = f(s, l),
          d = t.getPublicKey(l, !1);
        return { sharedSecret: u, cipherText: d };
      } finally {
        if (l) Gt(l);
      }
    },
    decapsulate: f,
  };
}
function Yf(t, n, r, e) {
  let { secretKey: o, publicKeyUncompressed: i } = r.lengths;
  if (!o || !i) throw Error('wrong curve');
  let f = Vf(r, o, i, e),
    c = 64 + e;
  return Hf(
    32,
    32,
    (l) => (nt(l, 32), nn(l, { dkLen: c })),
    (l, u, d) => ge(Ht(d[0], d[1], u[1], l[1], si(t))),
    n,
    f,
  );
}
var ve = (() => Yf('MLKEM1024-P384', Xi, vi, 48))();
var Wi = (() => {
  let t =
      '0123456789abcdefea489fd61c02b753b8c052fdae3671947931dcbe265a40f8905724afe1bc683d2c6a0b834d75fe19c51fed4a0763928bdb7ec13950f4862a6fe9b308c2d714a5a2847615fb9e3cd0',
    n = new Uint8Array(256);
  for (let r = 0; r < 256; r++) n[r] = parseInt(t[r % 160], 16);
  return n;
})();
var qf = ['dkLen', 'key', 'salt', 'personalization'],
  At = Int32Array.from([
    4089235720, 1779033703, 2227873595, 3144134277, 4271175723, 1013904242, 1595750129, 2773480762,
    2917565137, 1359893119, 725511199, 2600822924, 4215389547, 528734635, 327033209, 1541459225,
  ]),
  zf = (() => {
    let t = new Uint8Array(192);
    for (let n = 0; n < 192; n++) t[n] = Wi[n] << 1;
    return t;
  })(),
  Pe = Lt;
function $f(t, n = {}, r, e, o) {
  if ((et(r), t <= 0 || t > r)) throw Error('"dkLen" must be 1..' + r + ', got ' + t);
  let { key: i, salt: f, personalization: s } = n;
  if (i !== void 0 && (i.length < 1 || i.length > r))
    throw Error('"key" expected to be undefined or of length=1..' + r);
  if (f !== void 0) nt(f, e, 'salt');
  if (s !== void 0) nt(s, o, 'personalization');
}
class Qi {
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
  constructor(t, n, r) {
    (et(t),
      et(n),
      (this.blockLen = t),
      (this.outputLen = n),
      (this.buffer = new Uint8Array(t)),
      (this.words = r || Uint32Array),
      (this.buffer32 = new this.words(this.buffer.buffer, 0, t >>> 2)));
  }
  update(t) {
    (_t(this), nt(t));
    let { blockLen: n, buffer: r, buffer32: e } = this,
      { length: o, byteOffset: i, buffer: f } = t;
    for (let s = 0; s < o;) {
      if (this.pos === n) (Pe(e), this.compress(e, 0, !1), Pe(e), (this.pos = 0));
      let c = Math.min(n - this.pos, o - s),
        l = i + s;
      if (c === n && !(l % 4) && s + c < o) {
        let u = new this.words(f, l, Math.floor((o - s) / 4));
        Pe(u);
        for (let d = 0; s + n < o; d += e.length, s += n)
          ((this.length += n), this.compress(u, d, !1));
        Pe(u);
        continue;
      }
      (r.set(s === 0 && c === o ? t : t.subarray(s, s + c), this.pos),
        (this.pos += c),
        (this.length += c),
        (s += c));
    }
    return this;
  }
  digestInto(t) {
    if ((_t(this), Jt(t, this), t.byteOffset & 3))
      throw RangeError('"output" expected 4-byte aligned byteOffset, got ' + t.byteOffset);
    let { pos: n, buffer32: r } = this;
    ((this.finished = !0), this.buffer.fill(0, n), Pe(r), this.compress(r, 0, !0), Pe(r));
    let e = this.get(),
      o = t === this.buffer ? r : Ee(t),
      i = Math.floor(this.outputLen / 4);
    for (let l = 0; l < i; l++) o[l] = zt(e[l]);
    let f = this.outputLen % 4;
    if (!f) return;
    let s = i * 4,
      c = e[i];
    for (let l = 0; l < f; l++) t[s + l] = c >>> (8 * l);
  }
  digest() {
    let { buffer: t, outputLen: n } = this;
    this.digestInto(t);
    let r = t.slice(0, n);
    return (this.destroy(), r);
  }
  _cloneInto(t) {
    let { buffer: n, length: r, finished: e, destroyed: o, outputLen: i, pos: f } = this;
    if (((t ||= new this.constructor({ dkLen: i })), this.S)) t.S.set(this.S);
    return (
      t.buffer.set(n),
      (t.destroyed = o),
      (t.finished = e),
      (t.length = r),
      (t.pos = f),
      (t.outputLen = i),
      t
    );
  }
  clone() {
    return this._cloneInto();
  }
}
class Ji extends Qi {
  S = At.slice();
  constructor(t = {}) {
    t = _e({}, t, 'opts', qf);
    let n = t.dkLen === void 0 ? 64 : t.dkLen;
    super(128, n, Int32Array);
    $f(n, t, 64, 16, 16);
    let { key: r, personalization: e, salt: o } = t,
      i = 0;
    if (r !== void 0) (nt(r, void 0, 'key'), (i = r.length));
    let f = this.S;
    if (((f[0] ^= this.outputLen | (i << 8) | 65536 | 16777216), o !== void 0)) {
      let s = Ee(fr(o));
      for (let c = 0; c < 4; c++) f[8 + c] ^= zt(s[c]);
    }
    if (e !== void 0) {
      let s = Ee(fr(e));
      for (let c = 0; c < 4; c++) f[12 + c] ^= zt(s[c]);
    }
    if (r !== void 0) {
      let s = new Uint8Array(this.blockLen);
      (s.set(r), this.update(s), ct(s));
    }
  }
  get() {
    return this.S;
  }
  compress(t, n, r) {
    let e = this.length,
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
      O = o[10],
      T = o[11],
      B = o[12],
      U = o[13],
      I = o[14],
      v = o[15],
      P = At[0],
      L = At[1],
      M = At[2],
      S = At[3],
      g = At[4],
      A = At[5],
      x = At[6],
      E = At[7],
      F = At[8] ^ (e | 0),
      k = At[9] ^ ((e / 4294967296) | 0),
      h = At[10],
      m = At[11],
      K = r ? ~At[12] : At[12],
      H = r ? ~At[13] : At[13],
      N = At[14],
      V = At[15],
      p = 0,
      a = 0,
      y = 0,
      R = zf;
    for (let D = 0; D < 192; D += 16)
      ((y = R[D]),
        (a = (i + w) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + t[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + _) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = k ^ f),
        (a = F ^ i),
        (k = a),
        (F = p),
        (a = (P + F) | 0),
        (L = (((L + k) | 0) + +(a >>> 0 < P >>> 0)) | 0),
        (P = a),
        (p = _ ^ L),
        (a = w ^ P),
        (_ = (p >>> 24) | (a << 8)),
        (w = (p << 8) | (a >>> 24)),
        (y = R[D + 1]),
        (a = (i + w) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + t[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + _) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = k ^ f),
        (a = F ^ i),
        (k = (p >>> 16) | (a << 16)),
        (F = (p << 16) | (a >>> 16)),
        (a = (P + F) | 0),
        (L = (((L + k) | 0) + +(a >>> 0 < P >>> 0)) | 0),
        (P = a),
        (p = _ ^ L),
        (a = w ^ P),
        (_ = (p << 1) | (a >>> 31)),
        (w = (p >>> 31) | (a << 1)),
        (y = R[D + 2]),
        (a = (s + O) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + t[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + T) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = m ^ c),
        (a = h ^ s),
        (m = a),
        (h = p),
        (a = (M + h) | 0),
        (S = (((S + m) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = T ^ S),
        (a = O ^ M),
        (T = (p >>> 24) | (a << 8)),
        (O = (p << 8) | (a >>> 24)),
        (y = R[D + 3]),
        (a = (s + O) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + t[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + T) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = m ^ c),
        (a = h ^ s),
        (m = (p >>> 16) | (a << 16)),
        (h = (p << 16) | (a >>> 16)),
        (a = (M + h) | 0),
        (S = (((S + m) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = T ^ S),
        (a = O ^ M),
        (T = (p << 1) | (a >>> 31)),
        (O = (p >>> 31) | (a << 1)),
        (y = R[D + 4]),
        (a = (l + B) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + t[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + U) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = H ^ u),
        (a = K ^ l),
        (H = a),
        (K = p),
        (a = (g + K) | 0),
        (A = (((A + H) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = U ^ A),
        (a = B ^ g),
        (U = (p >>> 24) | (a << 8)),
        (B = (p << 8) | (a >>> 24)),
        (y = R[D + 5]),
        (a = (l + B) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + t[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + U) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = H ^ u),
        (a = K ^ l),
        (H = (p >>> 16) | (a << 16)),
        (K = (p << 16) | (a >>> 16)),
        (a = (g + K) | 0),
        (A = (((A + H) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = U ^ A),
        (a = B ^ g),
        (U = (p << 1) | (a >>> 31)),
        (B = (p >>> 31) | (a << 1)),
        (y = R[D + 6]),
        (a = (d + I) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + t[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + v) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = V ^ b),
        (a = N ^ d),
        (V = a),
        (N = p),
        (a = (x + N) | 0),
        (E = (((E + V) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = v ^ E),
        (a = I ^ x),
        (v = (p >>> 24) | (a << 8)),
        (I = (p << 8) | (a >>> 24)),
        (y = R[D + 7]),
        (a = (d + I) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + t[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + v) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = V ^ b),
        (a = N ^ d),
        (V = (p >>> 16) | (a << 16)),
        (N = (p << 16) | (a >>> 16)),
        (a = (x + N) | 0),
        (E = (((E + V) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = v ^ E),
        (a = I ^ x),
        (v = (p << 1) | (a >>> 31)),
        (I = (p >>> 31) | (a << 1)),
        (y = R[D + 8]),
        (a = (i + O) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + t[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + T) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = V ^ f),
        (a = N ^ i),
        (V = a),
        (N = p),
        (a = (g + N) | 0),
        (A = (((A + V) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = T ^ A),
        (a = O ^ g),
        (T = (p >>> 24) | (a << 8)),
        (O = (p << 8) | (a >>> 24)),
        (y = R[D + 9]),
        (a = (i + O) | 0),
        (p = +(a >>> 0 < i >>> 0)),
        (i = (a + t[n + y]) | 0),
        (p = (p + +(i >>> 0 < a >>> 0)) | 0),
        (f = (((((f + T) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = V ^ f),
        (a = N ^ i),
        (V = (p >>> 16) | (a << 16)),
        (N = (p << 16) | (a >>> 16)),
        (a = (g + N) | 0),
        (A = (((A + V) | 0) + +(a >>> 0 < g >>> 0)) | 0),
        (g = a),
        (p = T ^ A),
        (a = O ^ g),
        (T = (p << 1) | (a >>> 31)),
        (O = (p >>> 31) | (a << 1)),
        (y = R[D + 10]),
        (a = (s + B) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + t[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + U) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = k ^ c),
        (a = F ^ s),
        (k = a),
        (F = p),
        (a = (x + F) | 0),
        (E = (((E + k) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = U ^ E),
        (a = B ^ x),
        (U = (p >>> 24) | (a << 8)),
        (B = (p << 8) | (a >>> 24)),
        (y = R[D + 11]),
        (a = (s + B) | 0),
        (p = +(a >>> 0 < s >>> 0)),
        (s = (a + t[n + y]) | 0),
        (p = (p + +(s >>> 0 < a >>> 0)) | 0),
        (c = (((((c + U) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = k ^ c),
        (a = F ^ s),
        (k = (p >>> 16) | (a << 16)),
        (F = (p << 16) | (a >>> 16)),
        (a = (x + F) | 0),
        (E = (((E + k) | 0) + +(a >>> 0 < x >>> 0)) | 0),
        (x = a),
        (p = U ^ E),
        (a = B ^ x),
        (U = (p << 1) | (a >>> 31)),
        (B = (p >>> 31) | (a << 1)),
        (y = R[D + 12]),
        (a = (l + I) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + t[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + v) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = m ^ u),
        (a = h ^ l),
        (m = a),
        (h = p),
        (a = (P + h) | 0),
        (L = (((L + m) | 0) + +(a >>> 0 < P >>> 0)) | 0),
        (P = a),
        (p = v ^ L),
        (a = I ^ P),
        (v = (p >>> 24) | (a << 8)),
        (I = (p << 8) | (a >>> 24)),
        (y = R[D + 13]),
        (a = (l + I) | 0),
        (p = +(a >>> 0 < l >>> 0)),
        (l = (a + t[n + y]) | 0),
        (p = (p + +(l >>> 0 < a >>> 0)) | 0),
        (u = (((((u + v) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = m ^ u),
        (a = h ^ l),
        (m = (p >>> 16) | (a << 16)),
        (h = (p << 16) | (a >>> 16)),
        (a = (P + h) | 0),
        (L = (((L + m) | 0) + +(a >>> 0 < P >>> 0)) | 0),
        (P = a),
        (p = v ^ L),
        (a = I ^ P),
        (v = (p << 1) | (a >>> 31)),
        (I = (p >>> 31) | (a << 1)),
        (y = R[D + 14]),
        (a = (d + w) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + t[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + _) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = H ^ b),
        (a = K ^ d),
        (H = a),
        (K = p),
        (a = (M + K) | 0),
        (S = (((S + H) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = _ ^ S),
        (a = w ^ M),
        (_ = (p >>> 24) | (a << 8)),
        (w = (p << 8) | (a >>> 24)),
        (y = R[D + 15]),
        (a = (d + w) | 0),
        (p = +(a >>> 0 < d >>> 0)),
        (d = (a + t[n + y]) | 0),
        (p = (p + +(d >>> 0 < a >>> 0)) | 0),
        (b = (((((b + _) | 0) + t[n + y + 1]) | 0) + p) | 0),
        (p = H ^ b),
        (a = K ^ d),
        (H = (p >>> 16) | (a << 16)),
        (K = (p << 16) | (a >>> 16)),
        (a = (M + K) | 0),
        (S = (((S + H) | 0) + +(a >>> 0 < M >>> 0)) | 0),
        (M = a),
        (p = _ ^ S),
        (a = w ^ M),
        (_ = (p << 1) | (a >>> 31)),
        (w = (p >>> 31) | (a << 1)));
    ((o[0] ^= i ^ P),
      (o[1] ^= f ^ L),
      (o[2] ^= s ^ M),
      (o[3] ^= c ^ S),
      (o[4] ^= l ^ g),
      (o[5] ^= u ^ A),
      (o[6] ^= d ^ x),
      (o[7] ^= b ^ E),
      (o[8] ^= w ^ F),
      (o[9] ^= _ ^ k),
      (o[10] ^= O ^ h),
      (o[11] ^= T ^ m),
      (o[12] ^= B ^ K),
      (o[13] ^= U ^ H),
      (o[14] ^= I ^ N),
      (o[15] ^= v ^ V));
  }
  destroy() {
    ((this.destroyed = !0), ct(this.buffer32, this.S));
  }
}
var Ce = Be((t) => new Ji(t));
var Wn = { Argon2d: 0, Argon2i: 1, Argon2id: 2 },
  sn = 4,
  ts = (t, n = '') => {
    if (t === void 0) return Uint8Array.of();
    return yn(t, n);
  },
  j = new Int32Array(768),
  It = (t, n, r) =>
    (((t >>> 0) + 0.5) * 0.0000000004656612873077393 * ((n >>> 0) + 0.5) -
      (r ^ -2147483648) * 0.00000000023283064365386963) |
    0;
function Ot(t, n) {
  ((t &= 511), (n &= 1023));
  let r = 0,
    e = 0,
    o = 0,
    i = j[t],
    f = j[t + 1],
    s = j[t + 2],
    c = j[t + 3],
    l = j[t + 4],
    u = j[t + 5],
    d = j[t + 6],
    b = j[t + 7],
    w = j[t + 8],
    _ = j[t + 9],
    O = j[t + 10],
    T = j[t + 11],
    B = j[t + 12],
    U = j[t + 13],
    I = j[t + 14],
    v = j[t + 15],
    P = j[t + 16],
    L = j[t + 17],
    M = j[t + 18],
    S = j[t + 19],
    g = j[t + 20],
    A = j[t + 21],
    x = j[t + 22],
    E = j[t + 23],
    F = j[t + 24],
    k = j[t + 25],
    h = j[t + 26],
    m = j[t + 27],
    K = j[t + 28],
    H = j[t + 29],
    N = j[t + 30],
    V = j[t + 31];
  for (let p = 0; ; p++) {
    if (
      ((r = (((i + w) | 0) + (Math.imul(i, w) << 1)) | 0),
      (f = (((f + _) | 0) + It(i, w, r)) | 0),
      (i = r),
      (o = k ^ f),
      (k = F ^ i),
      (F = o),
      (r = (((s + O) | 0) + (Math.imul(s, O) << 1)) | 0),
      (c = (((c + T) | 0) + It(s, O, r)) | 0),
      (s = r),
      (o = m ^ c),
      (m = h ^ s),
      (h = o),
      (r = (((l + B) | 0) + (Math.imul(l, B) << 1)) | 0),
      (u = (((u + U) | 0) + It(l, B, r)) | 0),
      (l = r),
      (o = H ^ u),
      (H = K ^ l),
      (K = o),
      (r = (((d + I) | 0) + (Math.imul(d, I) << 1)) | 0),
      (b = (((b + v) | 0) + It(d, I, r)) | 0),
      (d = r),
      (o = V ^ b),
      (V = N ^ d),
      (N = o),
      (r = (((P + F) | 0) + (Math.imul(P, F) << 1)) | 0),
      (L = (((L + k) | 0) + It(P, F, r)) | 0),
      (P = r),
      (o = _ ^ L),
      (e = w ^ P),
      (_ = (o >>> 24) | (e << 8)),
      (w = (o << 8) | (e >>> 24)),
      (r = (((M + h) | 0) + (Math.imul(M, h) << 1)) | 0),
      (S = (((S + m) | 0) + It(M, h, r)) | 0),
      (M = r),
      (o = T ^ S),
      (e = O ^ M),
      (T = (o >>> 24) | (e << 8)),
      (O = (o << 8) | (e >>> 24)),
      (r = (((g + K) | 0) + (Math.imul(g, K) << 1)) | 0),
      (A = (((A + H) | 0) + It(g, K, r)) | 0),
      (g = r),
      (o = U ^ A),
      (e = B ^ g),
      (U = (o >>> 24) | (e << 8)),
      (B = (o << 8) | (e >>> 24)),
      (r = (((x + N) | 0) + (Math.imul(x, N) << 1)) | 0),
      (E = (((E + V) | 0) + It(x, N, r)) | 0),
      (x = r),
      (o = v ^ E),
      (e = I ^ x),
      (v = (o >>> 24) | (e << 8)),
      (I = (o << 8) | (e >>> 24)),
      (r = (((i + w) | 0) + (Math.imul(i, w) << 1)) | 0),
      (f = (((f + _) | 0) + It(i, w, r)) | 0),
      (i = r),
      (o = k ^ f),
      (e = F ^ i),
      (k = (o >>> 16) | (e << 16)),
      (F = (o << 16) | (e >>> 16)),
      (r = (((s + O) | 0) + (Math.imul(s, O) << 1)) | 0),
      (c = (((c + T) | 0) + It(s, O, r)) | 0),
      (s = r),
      (o = m ^ c),
      (e = h ^ s),
      (m = (o >>> 16) | (e << 16)),
      (h = (o << 16) | (e >>> 16)),
      (r = (((l + B) | 0) + (Math.imul(l, B) << 1)) | 0),
      (u = (((u + U) | 0) + It(l, B, r)) | 0),
      (l = r),
      (o = H ^ u),
      (e = K ^ l),
      (H = (o >>> 16) | (e << 16)),
      (K = (o << 16) | (e >>> 16)),
      (r = (((d + I) | 0) + (Math.imul(d, I) << 1)) | 0),
      (b = (((b + v) | 0) + It(d, I, r)) | 0),
      (d = r),
      (o = V ^ b),
      (e = N ^ d),
      (V = (o >>> 16) | (e << 16)),
      (N = (o << 16) | (e >>> 16)),
      (r = (((P + F) | 0) + (Math.imul(P, F) << 1)) | 0),
      (L = (((L + k) | 0) + It(P, F, r)) | 0),
      (P = r),
      (o = _ ^ L),
      (e = w ^ P),
      (_ = (o << 1) | (e >>> 31)),
      (w = (o >>> 31) | (e << 1)),
      (r = (((M + h) | 0) + (Math.imul(M, h) << 1)) | 0),
      (S = (((S + m) | 0) + It(M, h, r)) | 0),
      (M = r),
      (o = T ^ S),
      (e = O ^ M),
      (T = (o << 1) | (e >>> 31)),
      (O = (o >>> 31) | (e << 1)),
      (r = (((g + K) | 0) + (Math.imul(g, K) << 1)) | 0),
      (A = (((A + H) | 0) + It(g, K, r)) | 0),
      (g = r),
      (o = U ^ A),
      (e = B ^ g),
      (U = (o << 1) | (e >>> 31)),
      (B = (o >>> 31) | (e << 1)),
      (r = (((x + N) | 0) + (Math.imul(x, N) << 1)) | 0),
      (E = (((E + V) | 0) + It(x, N, r)) | 0),
      (x = r),
      (o = v ^ E),
      (e = I ^ x),
      (v = (o << 1) | (e >>> 31)),
      (I = (o >>> 31) | (e << 1)),
      p)
    )
      break;
    ((e = w),
      (w = O),
      (O = B),
      (B = I),
      (I = e),
      (o = _),
      (_ = T),
      (T = U),
      (U = v),
      (v = o),
      (e = P),
      (P = g),
      (g = e),
      (e = M),
      (M = x),
      (x = e),
      (o = L),
      (L = A),
      (A = o),
      (o = S),
      (S = E),
      (E = o),
      (e = N),
      (N = K),
      (K = h),
      (h = F),
      (F = e),
      (o = V),
      (V = H),
      (H = m),
      (m = k),
      (k = o));
  }
  ((j[n] = i),
    (j[n + 1] = f),
    (j[n + 2] = s),
    (j[n + 3] = c),
    (j[n + 32] = l),
    (j[n + 33] = u),
    (j[n + 34] = d),
    (j[n + 35] = b),
    (j[n + 64] = I),
    (j[n + 65] = v),
    (j[n + 66] = w),
    (j[n + 67] = _),
    (j[n + 96] = O),
    (j[n + 97] = T),
    (j[n + 98] = B),
    (j[n + 99] = U),
    (j[n + 128] = g),
    (j[n + 129] = A),
    (j[n + 130] = x),
    (j[n + 131] = E),
    (j[n + 160] = P),
    (j[n + 161] = L),
    (j[n + 162] = M),
    (j[n + 163] = S),
    (j[n + 192] = h),
    (j[n + 193] = m),
    (j[n + 194] = K),
    (j[n + 195] = H),
    (j[n + 224] = N),
    (j[n + 225] = V),
    (j[n + 226] = F),
    (j[n + 227] = k));
}
function on(t, n, r, e, o) {
  ((n &= 1073741823), (r &= 1073741823), (e &= 1073741823));
  for (let i = 0; i < 256; i += 4)
    ((j[i] = t[n + i] ^ t[r + i]),
      (j[i + 1] = t[n + i + 1] ^ t[r + i + 1]),
      (j[i + 2] = t[n + i + 2] ^ t[r + i + 2]),
      (j[i + 3] = t[n + i + 3] ^ t[r + i + 3]));
  if (
    (Ot(0, 256),
    Ot(32, 260),
    Ot(64, 264),
    Ot(96, 268),
    Ot(128, 272),
    Ot(160, 276),
    Ot(192, 280),
    Ot(224, 284),
    Ot(256, 512),
    Ot(288, 516),
    Ot(320, 520),
    Ot(352, 524),
    Ot(384, 528),
    Ot(416, 532),
    Ot(448, 536),
    Ot(480, 540),
    o)
  )
    for (let i = 0; i < 256; i += 4)
      ((t[e + i] ^= j[i] ^ j[512 + i]),
        (t[e + i + 1] ^= j[i + 1] ^ j[513 + i]),
        (t[e + i + 2] ^= j[i + 2] ^ j[514 + i]),
        (t[e + i + 3] ^= j[i + 3] ^ j[515 + i]));
  else
    for (let i = 0; i < 256; i += 4)
      ((t[e + i] = j[i] ^ j[512 + i]),
        (t[e + i + 1] = j[i + 1] ^ j[513 + i]),
        (t[e + i + 2] = j[i + 2] ^ j[514 + i]),
        (t[e + i + 3] = j[i + 3] ^ j[515 + i]));
}
function es(t, n) {
  let r = je(t),
    e = new Uint32Array(1),
    o = je(e);
  e[0] = zt(n);
  let i = Ce.create({ dkLen: Math.min(n, 64) }),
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
      l = Ce.create(),
      u = Ce.create();
    try {
      for (; n - c > 64; c += 32)
        (l._cloneInto(u).update(f).digestInto(f), s.set(f.subarray(0, 32), c));
    } finally {
      (u.destroy(), l.destroy());
    }
    let d = Ce.create({ dkLen: n - c });
    try {
      d.update(f).digestInto(s.subarray(c));
    } finally {
      d.destroy();
    }
    return s;
  } catch (c) {
    if (s) ct(s);
    throw c;
  } finally {
    ct(f, e);
  }
}
function Gf(t, n, r, e, o, i, f = !1) {
  let s;
  if (t === 0)
    if (n === 0) s = o - 1;
    else if (f) s = n * e + o - 1;
    else s = n * e + (o == 0 ? -1 : 0);
  else if (f) s = r - e + o - 1;
  else s = r - e + (o == 0 ? -1 : 0);
  let c = t !== 0 && n !== sn - 1 ? (n + 1) * e : 0,
    l = Math.imul(i, i),
    u = ((i * i - (l >>> 0)) * 0.00000000023283064365386963 + 0.5) >>> 0,
    d = Math.imul(s, u),
    b = ((s * u - (d >>> 0)) * 0.00000000023283064365386963 + 0.5) | 0,
    w = c + (s - 1 - b);
  return w >= r ? w - r : w;
}
var Zf = 4294967296,
  Xf = 1048576,
  Wf = 1073741824;
function Zt(t) {
  return Number.isSafeInteger(t) && t >= 0 && t < Zf;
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
function Jf(t = {}) {
  t = _e({}, t, 'opts', Qf);
  let n = Object.assign(Object.create(null), {
    t: 3,
    m: Xf,
    p: 1,
    version: 19,
    dkLen: 32,
    maxmem: Wf,
    asyncTick: 10,
  });
  for (let [l, u] of Object.entries(t)) if (u !== void 0) n[l] = u;
  let { dkLen: r, p: e, m: o, t: i, version: f, onProgress: s, asyncTick: c } = n;
  if ((et(r, 'dkLen'), et(e, 'p'), et(o, 'm'), et(i, 't'), !Zt(r) || r < 4))
    throw RangeError('"dkLen" must be 4..');
  if ((se(r, 'dkLen'), !Zt(e) || e < 1 || e >= Math.pow(2, 24)))
    throw RangeError('"p" must be 1..2^24');
  if (!Zt(o)) throw RangeError('"m" must be 0..2^32');
  if (!Zt(i) || i < 1) throw RangeError('"t" (iterations) must be 1..2^32');
  if (s !== void 0 && typeof s !== 'function') throw TypeError('"onProgress" must be a function');
  if ((et(c, 'asyncTick'), !Zt(o) || o < 8 * e))
    throw RangeError('"m" (memory) must be at least 8*p bytes');
  if ((et(f, 'version'), f !== 16 && f !== 19))
    throw RangeError('"version" must be 0x10 or 0x13, got ' + f);
  return n;
}
function tc(t, n, r, e) {
  let o = [],
    i = new Uint32Array(1),
    f = je(i),
    s,
    c,
    l = !1,
    u = (d, b) => {
      if (typeof d === 'string') o.push(b);
      return b;
    };
  try {
    let d = u(t, yn(t, 'password')),
      b = u(n, yn(n, 'salt'));
    if (!Zt(d.length)) throw RangeError('"password" must be less of length 1..4Gb');
    if (!Zt(b.length) || b.length < 8) throw RangeError('"salt" must be of length 8..4Gb');
    if (!Object.values(Wn).includes(r)) throw Error('"type" was invalid');
    let {
        p: w,
        dkLen: _,
        m: O,
        t: T,
        version: B,
        key: U,
        personalization: I,
        maxmem: v,
        onProgress: P,
        asyncTick: L,
      } = Jf(e),
      M = U;
    U = u(M, ts(M, 'key'));
    let S = I;
    if (((I = u(S, ts(S, 'personalization'))), !Zt(U.length)))
      throw RangeError('"key" must be of length 0..4Gb');
    if (!Zt(I.length)) throw RangeError('"personalization" must be of length 0..4Gb');
    s = Ce.create();
    for (let g of [w, _, O, T, B, r]) ((i[0] = zt(g)), s.update(f));
    for (let g of [d, b, U, I]) ((i[0] = zt(g.length)), s.update(f).update(g));
    return (
      (c = new Uint32Array(18)),
      s.digestInto(je(c)),
      (l = !0),
      { H0: c, p: w, dkLen: _, m: O, t: T, version: B, maxmem: v, onProgress: P, asyncTick: L }
    );
  } finally {
    if (s) s.destroy();
    if ((ct(i, ...o), !l && c)) ct(c);
  }
}
function ec(t, n, r, e) {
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
    } = tc(t, n, r, e),
    w;
  try {
    let _ = i,
      O = 4 * i * Math.floor(s / (sn * i)),
      T = Math.floor(O / i),
      B = Math.floor(T / sn),
      U = O * 1024;
    if ((et(u, 'maxmem'), !Zt(u))) throw RangeError('"maxmem" expected <2**32, got ' + u);
    if (U > u) throw RangeError('"maxmem" limit was hit: memUsed(mP*1024)=' + U + ', maxmem=' + u);
    if (f > u) throw RangeError('"maxmem" limit was hit: dkLen=' + f + ', maxmem=' + u);
    w = new Int32Array(U / 4);
    for (let v = 0; v < i; v++) {
      let P = 256 * T * v;
      o[17] = zt(v);
      for (let L = 0; L < 2; L++) {
        o[16] = zt(L);
        let M = es(o, 1024);
        try {
          w.set(Lt(Ee(M)), P + L * 256);
        } finally {
          ct(M);
        }
      }
    }
    let I;
    if (d) {
      let v = c * sn * i * B - 2 * i,
        P = Math.max(Math.floor(v / 1e4), 1),
        L = 0;
      I = () => {
        if ((L++, d && (!(L % P) || L === v))) d(L / v);
      };
    }
    return {
      type: r,
      mP: O,
      p: i,
      t: c,
      version: l,
      B: w,
      laneLen: T,
      lanes: _,
      segmentLen: B,
      dkLen: f,
      perBlock: I,
      asyncTick: b,
    };
  } catch (_) {
    if (w) ct(w);
    throw _;
  } finally {
    ct(o);
  }
}
function nc(t, n, r, e) {
  let o = new Uint32Array(256);
  try {
    for (let i = 0; i < n; i++) for (let f = 0; f < 256; f++) o[f] ^= t[256 * (r * i + r - 1) + f];
    return es(Lt(o), e);
  } finally {
    ct(o);
  }
}
async function rc(t, n, r, e) {
  let o = new Int32Array(1024),
    i = ec(n, r, t, e),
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
      asyncTick: O,
    } = i;
  try {
    ((o[262] = f), (o[264] = c), (o[266] = t));
    let T = Date.now();
    for (let B = 0; B < c; B++) {
      let U = B > 0 && l === 19;
      o[256] = B;
      for (let I = 0; I < sn; I++) {
        o[260] = I;
        let v = t == Wn.Argon2i || (t == Wn.Argon2id && B === 0 && I < 2);
        for (let P = 0; P < s; P++) {
          ((o[258] = P), (o[268] = 0));
          let L = 0;
          if (B === 0 && I === 0) {
            if (((L = 2), v)) (o[268]++, on(o, 256, 512, 768, !1), on(o, 768, 512, 0, !1));
          }
          let M = P * d,
            S = M + d - 1,
            g = M + I * w + L,
            A = g === M ? S : g - 1;
          for (let x = L; x < w; x++, g++) {
            if (_) (ct(j), _());
            let E, F;
            if (v) {
              let H = x & 127;
              if (H === 0) (o[268]++, on(o, 256, 512, 768, !1), on(o, 768, 512, 0, !1));
              ((E = o[2 * H] >>> 0), (F = o[2 * H + 1] >>> 0));
            } else {
              let H = 256 * A;
              ((E = u[H] >>> 0), (F = u[H + 1] >>> 0));
            }
            let k = B === 0 && I === 0 ? P : b === 1 ? 0 : F % b,
              h = Gf(B, I, d, w, x, E, k === P),
              m = d * k + h;
            (on(u, 256 * A, 256 * m, g * 256, U), (A = g));
            let K = Date.now() - T;
            if (K >= 0 && K < O) continue;
            (ct(j), await Ro(), (T = Date.now()));
          }
        }
      }
    }
    return nc(u, s, d, i.dkLen);
  } finally {
    ct(j, o, u);
  }
}
var ns = (t, n, r = {}) => rc(Wn.Argon2id, t, n, r);
async function Qr(t, n) {
  if (!Qn(t)) throw RangeError('Password must not be empty');
  return ns(t, n, { m: 65536, dkLen: 32, t: 3, p: 1 });
}
function fn(t) {
  let n = new TextEncoder().encode('paslaptis-hpq-file-key');
  return ze(be, t, void 0, n, 32);
}
function Qn(t) {
  return typeof t === 'string' && t.length > 0;
}
function rs(t) {
  try {
    let n = Uint8Array.fromBase64(t.trim());
    return n.length === ve.lengths.publicKey ? n : void 0;
  } catch {
    return;
  }
}
function os(t) {
  try {
    let n = Uint8Array.fromBase64(t.trim());
    if (n.length !== ve.lengths.secretKey) {
      n.fill(0);
      return;
    }
    return n;
  } catch {
    return;
  }
}
var me = globalThis,
  oc = `${me.location.origin}/file`,
  to = new TextEncoder(),
  ic = new TextDecoder(),
  sc = new TextDecoder('utf-8', { fatal: !0 }),
  is = Ie + Sr,
  rt = {};
me.addEventListener('install', (t) => {
  t.waitUntil(me.skipWaiting());
});
me.addEventListener('activate', (t) => {
  t.waitUntil(me.clients.claim());
});
me.addEventListener('fetch', (t) => {
  if (!t.request.url.startsWith(oc)) return;
  let n,
    r = new ReadableStream({
      start(o) {
        ((n = o), (rt.controller = o));
      },
      cancel() {
        if (rt.controller === n) rt.controller = void 0;
      },
    }),
    e = new Response(r, { headers: { 'Content-Disposition': Ic(rt.filename) } });
  t.respondWith(e);
});
me.addEventListener('message', (t) => {
  let n = fc(t);
  if (n) t.waitUntil(n);
  return;
});
function fc(t) {
  let n = Ac(t);
  if (!n || !Ec(t.data)) return;
  let r = t.data;
  switch (r.cmd) {
    case 'INIT_ASYMMETRIC_ENCRYPTION':
      return Rn(_n, () => {
        uc(n, r.remotePublicKey, r.chunk, r.last);
      });
    case 'INIT_SYMMETRIC_ENCRYPTION':
      return Rn(_n, () => dc(n, r.password, r.chunk, r.last));
    case 'PROCEED_ENCRYPTION':
      hc(n, r.chunk, r.last);
      return;
    case 'PREPARE_FILE_NAME_ENCRYPTION':
      cc(n, r.filename);
      return;
    case 'PREPARE_FILE_NAME_DECRYPTION':
      ac(n, r.filename, r.prefix);
      return;
    case 'CHECK_FILE':
      bc(n, r.prefix);
      return;
    case 'TEST_SYMMETRIC_DECRYPTION':
      return wc(n, r.password, r.fileHeader, r.chunk, r.last);
    case 'TEST_ASYMMETRIC_DECRYPTION':
      gc(n, r.secretKey, r.fileHeader, r.chunk, r.last);
      return;
    case 'INIT_SYMMETRIC_DECRYPTION':
      return mc(n, r.password, r.fileHeader, r.chunk, r.last);
    case 'INIT_ASYMMETRIC_DECRYPTION':
      return Rn(_n, () => {
        xc(n, r.secretKey, r.fileHeader, r.chunk, r.last);
      });
    case 'PROCEED_DECRYPTION':
      bs(n, r.chunk, r.last);
      return;
    case 'PING':
      return;
  }
}
function Jn() {
  let t = rt.controller;
  if (t) return t;
  throw TypeError('stream does not exist');
}
function ss(t) {
  let n = rt.state;
  if (!n) throw Error('Secret stream is not initialized');
  if (n.direction !== t) throw Error('Incorrect stream state');
  return n;
}
function cc(t, n) {
  let { stem: r, extension: e } = ei(n);
  ((rt.filename = `${r}${Ze}`), (rt.extension = e), Ct(t, 'FILE_PREPARED_ENCRYPTION'));
}
function ac(t, n, r) {
  let e = ro(r);
  if (e.error) {
    ((rt.filename = void 0), Ct(t, e.error));
    return;
  }
  ((rt.filename = Oc(n, e.extension)), Ct(t, 'FILE_PREPARED_DECRYPTION'));
}
function lc(t) {
  return t ? $e : Sn;
}
function eo(t, n) {
  if (rt.state) Ge(rt.state);
  ((rt.state = t), (rt.aad = n));
}
function fs() {
  if (rt.state) (Ge(rt.state), (rt.state = void 0));
  ((rt.aad = void 0), (rt.extension = void 0));
}
function no(t, n, r) {
  let e = Ho(ss('push'), Xe(n), lc(r), rt.aad),
    o = Jn();
  if ((o.enqueue(e), r)) {
    (o.close(),
      (rt.controller = void 0),
      (rt.state = void 0),
      (rt.aad = void 0),
      (rt.extension = void 0),
      Ct(t, 'ENCRYPTION_FINISHED'));
    return;
  }
  Ct(t, 'ENCRYPTION_CONTINUE');
}
function uc(t, n, r, e) {
  let o = rs(n);
  if (!o) {
    Jr(t, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }
  let i;
  try {
    i = ve.encapsulate(o);
  } catch {
    Jr(t, 'INVALID_REMOTE_PUBLIC_KEY');
    return;
  }
  let { cipherText: f, sharedSecret: s } = i,
    c;
  try {
    c = fn(s);
    let l = Jn(),
      u = cs('asymmetric', rt.extension ?? ''),
      { state: d, header: b } = xr(c);
    (eo(d, u.slice()), l.enqueue(u), l.enqueue(f), l.enqueue(b), no(t, r, e));
  } finally {
    if ((dt(s), c)) dt(c);
  }
}
async function dc(t, n, r, e) {
  if (!Qn(n)) {
    Jr(t, 'INVALID_PASSWORD');
    return;
  }
  let o = De(Er),
    i = await Qr(n, o),
    f;
  try {
    f = fn(i);
    let s = Jn(),
      c = cs('symmetric', rt.extension ?? ''),
      { state: l, header: u } = xr(f);
    (eo(l, c.slice()), s.enqueue(c), s.enqueue(o), s.enqueue(u), no(t, r, e));
  } finally {
    if ((dt(i), f)) dt(f);
  }
}
function hc(t, n, r) {
  no(t, n, r);
}
function Jr(t, n) {
  (rt.controller?.error(Error('Encryption failed')), (rt.controller = void 0), fs(), Ct(t, n));
}
function pc(t) {
  let n = new Uint8Array(Oe);
  if (!t) return n;
  if (!Tn(t)) throw RangeError('Invalid file extension');
  return (n.set(to.encode(t), 0), n);
}
function yc(t) {
  if (t.byteLength !== Oe) return;
  let n = t.indexOf(0);
  if (n !== -1) {
    for (let o = n + 1; o < t.byteLength; o++) if (t[o] !== 0) return;
  }
  let r = n === -1 ? t : t.subarray(0, n);
  if (r.byteLength === 0) return '';
  let e;
  try {
    e = sc.decode(r);
  } catch {
    return;
  }
  return Tn(e) ? e : void 0;
}
function cs(t, n = '') {
  let r = new Uint8Array(fe);
  return (r.set(to.encode(Bn[t]), 0), (r[Ie] = Ar), r.set(pc(n), is), r);
}
function ro(t) {
  if (!gs(t)) return { error: 'INVALID_FILE' };
  let n = Xe(t),
    r = Sc(n.subarray(0, Ie));
  if (!r) return { error: 'INVALID_FILE' };
  if (n[Ie] !== Ar) return { error: 'UNSUPPORTED_FILE_VERSION' };
  if (n.byteLength < fe) return { error: 'INVALID_FILE' };
  let e = yc(n.subarray(is, fe));
  if (e === void 0) return { error: 'INVALID_FILE' };
  return { kind: r, extension: e, prefixBytes: n.subarray(0, fe) };
}
function bc(t, n) {
  let r = ro(n);
  if (r.error) {
    Ct(t, r.error);
    return;
  }
  Ct(t, r.kind === 'symmetric' ? 'SYMMETRIC_FILE' : 'ASYMMETRIC_FILE');
}
function as(t, n) {
  if (!gs(t)) return;
  let r = Xe(t),
    e = n === 'symmetric' ? Qo : Jo;
  if (r.length !== e) return;
  let o = ro(r);
  if (o.error || o.kind !== n) return;
  let i = e - In;
  return {
    keyMaterial: r.subarray(fe, i),
    streamHeader: r.subarray(i),
    aad: o.prefixBytes.slice(),
  };
}
function ls(t, n, r) {
  return { state: Ko(n, t), aad: r };
}
async function us(t, n) {
  if (!Qn(t)) return { error: 'INVALID_PASSWORD' };
  let r = as(n, 'symmetric');
  if (!r) return { error: 'INVALID_FILE' };
  let e = await Qr(t, r.keyMaterial),
    o;
  try {
    return ((o = fn(e)), ls(o, r.streamHeader, r.aad));
  } finally {
    if ((dt(e), o)) dt(o);
  }
}
function ds(t, n) {
  let r = os(t);
  if (!r) return { error: 'INVALID_SECRET_KEY' };
  let e, o;
  try {
    let i = as(n, 'asymmetric');
    if (!i) return { error: 'INVALID_FILE' };
    try {
      e = ve.decapsulate(i.keyMaterial, r);
    } catch {
      return { error: 'INVALID_FILE' };
    }
    return ((o = fn(e)), ls(o, i.streamHeader, i.aad));
  } finally {
    if ((dt(r), e)) dt(e);
    if (o) dt(o);
  }
}
function hs(t, n, r, e) {
  let o;
  try {
    o = Vo(t, Xe(n), e);
  } catch {
    return;
  }
  if (!o) return;
  if ((o.tag === $e) !== r) {
    dt(o.message);
    return;
  }
  return o.message;
}
function ps(t, n, r, e, o) {
  if (n.error) {
    Ct(t, n.error);
    return;
  }
  let i;
  try {
    ((i = hs(n.state, r, e, n.aad)), Ct(t, i ? 'DECRYPTION_TEST_PASSED' : o));
  } finally {
    if (i) dt(i);
    Ge(n.state);
  }
}
async function wc(t, n, r, e, o) {
  let i = await us(n, r);
  ps(t, i, e, o, 'WRONG_PASSWORD');
}
function gc(t, n, r, e, o) {
  let i = ds(n, r);
  ps(t, i, e, o, 'WRONG_SECRET_KEY');
}
function ys(t, n, r, e) {
  if (n.error) {
    ws(t, n.error);
    return;
  }
  (eo(n.state, n.aad), bs(t, r, e));
}
async function mc(t, n, r, e, o) {
  let i = await us(n, r);
  ys(t, i, e, o);
}
function xc(t, n, r, e, o) {
  let i = ds(n, r);
  ys(t, i, e, o);
}
function bs(t, n, r) {
  let e = hs(ss('pull'), n, r, rt.aad);
  if (!e) {
    ws(t, 'DECRYPTION_FAILED');
    return;
  }
  let o = Jn();
  if ((o.enqueue(e), r)) {
    (o.close(),
      (rt.controller = void 0),
      (rt.state = void 0),
      (rt.aad = void 0),
      Ct(t, 'DECRYPTION_FINISHED'));
    return;
  }
  Ct(t, 'DECRYPTION_CONTINUE');
}
function ws(t, n) {
  (rt.controller?.error(Error('Decryption failed')), (rt.controller = void 0), fs(), Ct(t, n));
}
function Ct(t, n) {
  t.postMessage({ reply: n });
}
function Ec(t) {
  return typeof t === 'object' && t !== null && 'cmd' in t && typeof t.cmd === 'string';
}
function Ac(t) {
  let n = t.source;
  if (n && 'id' in n && 'postMessage' in n) return n;
  return null;
}
function gs(t) {
  return t instanceof ArrayBuffer || ArrayBuffer.isView(t);
}
function Sc(t) {
  let n = ic.decode(t);
  if (n === Bn.symmetric) return 'symmetric';
  if (n === Bn.asymmetric) return 'asymmetric';
  return;
}
var _c = new Set(
  Array.from('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$&+-.^_`|~', (t) =>
    t.charCodeAt(0),
  ),
);
function Bc(t) {
  let n = "UTF-8''";
  for (let r of to.encode(t))
    n += _c.has(r) ? String.fromCharCode(r) : `%${r.toString(16).toUpperCase().padStart(2, '0')}`;
  return n;
}
function Ic(t) {
  let n = On(t),
    r = '';
  for (let e of n) {
    let o = e.charCodeAt(0),
      i = o >= 32 && o <= 126 && e !== '"' && e !== '\\' && e !== ';';
    r += i ? e : '_';
  }
  if (r === n) return `attachment; filename="${r}"`;
  return `attachment; filename="${r}"; filename*=${Bc(n)}`;
}
function Oc(t, n) {
  let r = On(t),
    e = r.toLowerCase().endsWith(Ze) ? r.slice(0, -Ze.length) : r,
    o = !e || !e.trim() || e === '.' || e === '..' ? 'download' : e;
  return n ? `${o}.${n}` : o;
}
