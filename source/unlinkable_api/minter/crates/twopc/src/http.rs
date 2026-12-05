//! One-bit HTTP/1.1 response completeness check inside 2PC.
//!
//! Used by X1 (`POST /api/v1/keys`) so Leader and Follower can detect when a
//! keep-alive HTTP/1.1 response has finished arriving without opening any byte
//! past the 12-byte status prefix (spec section 7.7, rule R2).

// --- TUNABLE PARAMETERS ---
/// Maximum response size accepted by the in-circuit completeness check.
pub const MAX_HTTP_CHECK_BYTES: usize = 64 * 1024;
/// Bit width of the in-circuit `Content-Length` and body byte counters.
const LEN_BITS: usize = 20;

use std::sync::Arc;

use mpz_circuits::{Circuit, CircuitBuilder, Feed, Node};
use mpz_common::Context;
use mpz_memory_core::binary::U8;
use mpz_vm_core::Call;

use crate::{TwoPcError, session::Session};

type Wire = Node<Feed>;

fn xor(b: &mut CircuitBuilder, x: Wire, y: Wire) -> Wire {
    b.add_xor_gate(x, y)
}

fn and(b: &mut CircuitBuilder, x: Wire, y: Wire) -> Wire {
    b.add_and_gate(x, y)
}

fn inv(b: &mut CircuitBuilder, x: Wire) -> Wire {
    b.add_inv_gate(x)
}

fn or(b: &mut CircuitBuilder, x: Wire, y: Wire) -> Wire {
    let xy_xor = xor(b, x, y);
    let xy_and = and(b, x, y);
    xor(b, xy_xor, xy_and)
}

fn mux(b: &mut CircuitBuilder, cond: Wire, if_true: Wire, if_false: Wire) -> Wire {
    let diff = xor(b, if_true, if_false);
    let gated = and(b, cond, diff);
    xor(b, if_false, gated)
}

fn eq_const(b: &mut CircuitBuilder, bits: &[Wire; 8], target: u8) -> Wire {
    let mut eq = [bits[0]; 8];
    for (idx, &wire) in bits.iter().enumerate() {
        let want_one = ((target >> idx) & 1) == 1;
        eq[idx] = if want_one { wire } else { inv(b, wire) };
    }
    let a0 = and(b, eq[0], eq[1]);
    let a1 = and(b, eq[2], eq[3]);
    let a2 = and(b, eq[4], eq[5]);
    let a3 = and(b, eq[6], eq[7]);
    let p0 = and(b, a0, a1);
    let p1 = and(b, a2, a3);
    and(b, p0, p1)
}

fn eq_ascii_lower(b: &mut CircuitBuilder, bits: &[Wire; 8], lower_ascii: u8, one: Wire) -> Wire {
    debug_assert!(lower_ascii.is_ascii_lowercase());
    let mut folded = *bits;
    // Bit 5 (0x20) forced to 1 maps ASCII 'A'..'Z' to 'a'..'z' without colliding with other ASCII bytes.
    folded[5] = one;
    eq_const(b, &folded, lower_ascii)
}

fn is_ascii_digit(b: &mut CircuitBuilder, bits: &[Wire; 8]) -> Wire {
    // '0'..'9' is 0x30..0x39: upper nibble == 0b0011, and not (b3 & (b2 | b1)).
    let b7z = inv(b, bits[7]);
    let b6z = inv(b, bits[6]);
    let hi76 = and(b, b7z, b6z);
    let hi54 = and(b, bits[5], bits[4]);
    let high_ok = and(b, hi76, hi54);
    let b1_or_b2 = or(b, bits[1], bits[2]);
    let gt9 = and(b, bits[3], b1_or_b2);
    let le9 = inv(b, gt9);
    and(b, high_ok, le9)
}

fn add_u20(
    b: &mut CircuitBuilder,
    zero: Wire,
    x: &[Wire; LEN_BITS],
    y: &[Wire; LEN_BITS],
) -> [Wire; LEN_BITS] {
    let mut out = [x[0]; LEN_BITS];
    let mut carry = zero;
    for i in 0..LEN_BITS {
        let ax = xor(b, x[i], y[i]);
        out[i] = xor(b, ax, carry);
        let c1 = and(b, x[i], y[i]);
        let c2 = and(b, carry, ax);
        carry = xor(b, c1, c2);
    }
    out
}

fn inc_if(b: &mut CircuitBuilder, x: &[Wire; LEN_BITS], cond: Wire) -> [Wire; LEN_BITS] {
    let mut out = [x[0]; LEN_BITS];
    let mut carry = cond;
    for i in 0..LEN_BITS {
        out[i] = xor(b, x[i], carry);
        carry = and(b, x[i], carry);
    }
    out
}

fn eq_u20(b: &mut CircuitBuilder, zero: Wire, x: &[Wire; LEN_BITS], y: &[Wire; LEN_BITS]) -> Wire {
    let mut any_diff = zero;
    for i in 0..LEN_BITS {
        let d = xor(b, x[i], y[i]);
        any_diff = or(b, any_diff, d);
    }
    inv(b, any_diff)
}

fn match_header_name(
    b: &mut CircuitBuilder,
    bits: &[Wire; 8],
    one: Wire,
    line_start: Wire,
    in_headers: Wire,
    state: &mut [Wire],
    pattern: &[u8],
) -> Wire {
    let n = pattern.len();
    let mut next = vec![one; n];
    for (k, &pat_ch) in pattern.iter().enumerate() {
        let ch_eq = if pat_ch.is_ascii_lowercase() {
            eq_ascii_lower(b, bits, pat_ch, one)
        } else {
            eq_const(b, bits, pat_ch)
        };
        let prev = if k == 0 {
            and(b, line_start, in_headers)
        } else {
            and(b, state[k - 1], in_headers)
        };
        next[k] = and(b, prev, ch_eq);
    }
    state.copy_from_slice(&next);
    state[n - 1]
}

/// Builds a boolean circuit taking `len` plaintext bytes and outputting `u8`
/// (`1` iff the buffer holds a complete HTTP/1.1 response, `0` otherwise).
pub fn http_response_complete_circuit(len: usize) -> Arc<Circuit> {
    assert!(len > 0, "http_response_complete_circuit requires len > 0");
    let mut b = CircuitBuilder::new();
    let mut inputs: Vec<[Wire; 8]> = Vec::with_capacity(len);
    for _ in 0..len {
        let byte: [Wire; 8] = std::array::from_fn(|_| b.add_input());
        inputs.push(byte);
    }

    let zero = xor(&mut b, inputs[0][0], inputs[0][0]);
    let one = inv(&mut b, zero);

    if len < 16 {
        for _ in 0..8 {
            let z = b.add_id_gate(zero);
            b.add_output(z);
        }
        return Arc::new(b.build().expect("empty http completeness circuit"));
    }

    let mut s1_cr = zero;
    let mut s2_crlf = zero;
    let mut s3_crlfcr = zero;
    let mut line_start = zero;
    let mut header_end = zero;

    let mut cl_prefix = [zero; 15];
    let mut cl_zone = zero;
    let mut saw_cl = zero;
    let mut cl_val = [zero; LEN_BITS];

    let mut te_prefix = [zero; 18];
    let mut te_zone = zero;
    let mut chk_pat = [zero; 7];
    let mut has_chunked = zero;

    let mut body_len = [zero; LEN_BITS];

    const CL_PAT: &[u8; 15] = b"content-length:";
    const TE_PAT: &[u8; 18] = b"transfer-encoding:";
    const CHK_PAT: &[u8; 7] = b"chunked";

    for byte in &inputs {
        let is_cr = eq_const(&mut b, byte, b'\r');
        let is_lf = eq_const(&mut b, byte, b'\n');
        let not_cr = inv(&mut b, is_cr);
        let in_headers = inv(&mut b, header_end);

        // Count body bytes strictly after `\r\n\r\n`.
        body_len = inc_if(&mut b, &body_len, header_end);

        // Parse Content-Length header value.
        let is_digit = is_ascii_digit(&mut b, byte);
        let in_cl = and(&mut b, in_headers, cl_zone);
        let update_cl = and(&mut b, in_cl, is_digit);
        saw_cl = or(&mut b, saw_cl, update_cl);

        // cl_val * 10 = (cl_val << 3) + (cl_val << 1)
        let mut shl1 = [zero; LEN_BITS];
        let mut shl3 = [zero; LEN_BITS];
        shl1[1..LEN_BITS].copy_from_slice(&cl_val[..(LEN_BITS - 1)]);
        shl3[3..LEN_BITS].copy_from_slice(&cl_val[..(LEN_BITS - 3)]);
        let times10 = add_u20(&mut b, zero, &shl3, &shl1);
        let mut digit_vec = [zero; LEN_BITS];
        digit_vec[..4].copy_from_slice(&byte[..4]);
        let next_cl_val = add_u20(&mut b, zero, &times10, &digit_vec);
        for bit_i in 0..LEN_BITS {
            cl_val[bit_i] = mux(&mut b, update_cl, next_cl_val[bit_i], cl_val[bit_i]);
        }

        let matched_cl = match_header_name(
            &mut b,
            byte,
            one,
            line_start,
            in_headers,
            &mut cl_prefix,
            CL_PAT,
        );
        let cl_zone_kept = and(&mut b, cl_zone, not_cr);
        cl_zone = or(&mut b, cl_zone_kept, matched_cl);

        // Track Transfer-Encoding: chunked.
        let in_te = and(&mut b, in_headers, te_zone);
        let mut next_chk = [zero; 7];
        for (k, &pat_ch) in CHK_PAT.iter().enumerate() {
            let eq = eq_ascii_lower(&mut b, byte, pat_ch, one);
            next_chk[k] = if k == 0 {
                and(&mut b, in_te, eq)
            } else {
                let prev = and(&mut b, in_te, chk_pat[k - 1]);
                and(&mut b, prev, eq)
            };
        }
        chk_pat = next_chk;
        has_chunked = or(&mut b, has_chunked, chk_pat[6]);

        let matched_te = match_header_name(
            &mut b,
            byte,
            one,
            line_start,
            in_headers,
            &mut te_prefix,
            TE_PAT,
        );
        let te_zone_kept = and(&mut b, te_zone, not_cr);
        te_zone = or(&mut b, te_zone_kept, matched_te);

        // Advance `\r\n\r\n` detector and lock `header_end`.
        let hit_hdr_end = and(&mut b, s3_crlfcr, is_lf);
        let new_hdr_end = and(&mut b, in_headers, hit_hdr_end);
        header_end = or(&mut b, header_end, new_hdr_end);

        let next_s3 = and(&mut b, s2_crlf, is_cr);
        let next_s2 = and(&mut b, s1_cr, is_lf);
        s1_cr = is_cr;
        s2_crlf = next_s2;
        s3_crlfcr = next_s3;
        line_start = next_s2;
    }

    // Content-Length match (active when not chunked).
    let cl_len_eq = eq_u20(&mut b, zero, &body_len, &cl_val);
    let cl_ok = and(&mut b, saw_cl, cl_len_eq);

    // Chunked framing check: body_len >= 5 and trailing 5 bytes == "0\r\n\r\n".
    let tail = &inputs[(len - 5)..];
    let t0 = eq_const(&mut b, &tail[0], b'0');
    let t1 = eq_const(&mut b, &tail[1], b'\r');
    let t2 = eq_const(&mut b, &tail[2], b'\n');
    let t3 = eq_const(&mut b, &tail[3], b'\r');
    let t4 = eq_const(&mut b, &tail[4], b'\n');
    let t01 = and(&mut b, t0, t1);
    let t23 = and(&mut b, t2, t3);
    let t234 = and(&mut b, t23, t4);
    let tail_eq = and(&mut b, t01, t234);

    let mut hi_ge8 = zero;
    for &bit in &body_len[3..LEN_BITS] {
        hi_ge8 = or(&mut b, hi_ge8, bit);
    }
    let lo_0_or_1 = or(&mut b, body_len[1], body_len[0]);
    let lo_5_7 = and(&mut b, body_len[2], lo_0_or_1);
    let body_ge5 = or(&mut b, hi_ge8, lo_5_7);
    let chunk_ok = and(&mut b, body_ge5, tail_eq);

    let framed_ok = mux(&mut b, has_chunked, chunk_ok, cl_ok);
    let complete = and(&mut b, header_end, framed_ok);

    b.add_output(complete);
    for _ in 1..8 {
        let z = b.add_id_gate(zero);
        b.add_output(z);
    }
    Arc::new(b.build().expect("http completeness circuit valid"))
}

/// Evaluates whether the shared HTTP/1.1 response buffer `share` is complete,
/// revealing only that single bit to both parties.
pub async fn is_http_response_complete(
    session: &mut Session,
    ctx: &mut Context,
    share: &[u8],
) -> Result<bool, TwoPcError> {
    if share.is_empty() {
        return Ok(false);
    }
    if share.len() > MAX_HTTP_CHECK_BYTES {
        return Err(TwoPcError::InvalidArg("HTTP buffer exceeds max 2PC check size"));
    }
    let buf_wire = session.input_shared_vec(share)?;
    let circ = http_response_complete_circuit(share.len());
    let bit: U8 = session.call(Call::builder(circ).arg(buf_wire).build()?)?;
    let mut fut = session.output_public(bit)?;
    session.execute_all(ctx).await?;
    let val = fut
        .try_recv()?
        .ok_or(TwoPcError::InvalidArg("HTTP completeness bit not decoded"))?;
    Ok((val & 1) == 1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_common::context::test_st_context;
    use rand::{Rng, SeedableRng, rngs::StdRng};

    async fn run_check(plain: &[u8]) -> bool {
        let mut rng_l = StdRng::seed_from_u64(11);
        let mut rng_f = StdRng::seed_from_u64(22);
        let mut share_l = vec![0u8; plain.len()];
        rng_l.fill_bytes(&mut share_l);
        let share_f: Vec<u8> = plain
            .iter()
            .zip(share_l.iter())
            .map(|(p, l)| p ^ l)
            .collect();

        let (mut ctx_l, mut ctx_f) = test_st_context(4 * 1024 * 1024);
        let mut s_l = Session::new_leader(&mut rng_l);
        let mut s_f = Session::new_follower(&mut rng_f);

        let (r_l, r_f) = futures::join!(
            is_http_response_complete(&mut s_l, &mut ctx_l, &share_l),
            is_http_response_complete(&mut s_f, &mut ctx_f, &share_f),
        );
        let r_l = r_l.unwrap();
        let r_f = r_f.unwrap();
        assert_eq!(r_l, r_f);
        r_l
    }

    #[tokio::test]
    async fn content_length_partial_and_complete() {
        let full = b"HTTP/1.1 201 Created\r\nContent-Type: application/json\r\nContent-Length: 27\r\n\r\n{\"key\":\"sk-or-v1-test1234\"}";
        assert!(!run_check(&full[..12]).await);
        assert!(!run_check(&full[..75]).await);
        assert!(!run_check(&full[..full.len() - 1]).await);
        assert!(run_check(full).await);
    }

    #[tokio::test]
    async fn content_length_zero_and_mixed_case() {
        let resp = b"HTTP/1.1 204 No Content\r\ncOnTeNt-LeNgTh:   0\r\n\r\n";
        assert!(!run_check(&resp[..resp.len() - 1]).await);
        assert!(run_check(resp).await);
    }

    #[tokio::test]
    async fn chunked_partial_and_complete() {
        let full = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\na\r\n{\"key\":\"1\"5\r\n,\"a\":\r\n0\r\n\r\n";
        assert!(!run_check(&full[..45]).await);
        assert!(!run_check(&full[..full.len() - 2]).await);
        assert!(run_check(full).await);
    }
}
