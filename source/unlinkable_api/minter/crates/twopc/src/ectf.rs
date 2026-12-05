//! Two-party EC-to-Field (ECtF) share conversion over P-256
//! (spec section 7.4 H4 and Appendix A.4-A.6).
//!
//! Converts curve-point shares `Z_L = (x_L, y_L)` and `Z_F = (x_F, y_F)` into
//! additive shares `s_L, s_F` modulo the P-256 base field prime `p` such that
//! `s_L + s_F = (Z_L + Z_F).x (mod p)`.

// --- TUNABLE PARAMETERS ---
/// Total share conversions per ECtF run: 2 A2Ms (`dx`, `dy`) + 1 M2A (`lambda^2`).
const CONVERSIONS_PER_ECTF: usize = 3;
/// Byte length of a P-256 field element.
pub const P256_FIELD_BYTES: usize = 32;

use mpz_common::{Context, Flush, future::Output};
use mpz_core::Block;
use mpz_fields::{Field, p256::P256};
use mpz_ole as ole;
use mpz_ot::{
    chou_orlandi, kos,
    rot::{
        any::{AnyReceiver, AnySender},
        randomize::{RandomizeRCOTReceiver, RandomizeRCOTSender},
    },
};
use mpz_share_conversion::{
    AdditiveToMultiplicative, MultiplicativeToAdditive, ShareConversionReceiver,
    ShareConversionSender,
};
use rand::CryptoRng;
use serio::{SinkExt, stream::IoStreamExt};
use zeroize::{Zeroize, Zeroizing};

use crate::{Role, TwoPcError};

/// One party's additive share (mod `p`) of the P-256 pre-master secret,
/// stored in TLS big-endian byte order and zeroized on drop.
#[derive(Clone)]
pub struct PmsShare(Zeroizing<[u8; P256_FIELD_BYTES]>);

impl PmsShare {
    /// Wraps big-endian bytes as a pre-master secret share.
    pub fn from_be_bytes(bytes: [u8; P256_FIELD_BYTES]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Wraps little-endian bytes (reversing to canonical big-endian storage).
    pub fn from_le_bytes(mut bytes: [u8; P256_FIELD_BYTES]) -> Self {
        bytes.reverse();
        Self(Zeroizing::new(bytes))
    }

    /// Returns the big-endian bytes of this share (mod `p`).
    pub fn as_be_bytes(&self) -> &[u8; P256_FIELD_BYTES] {
        &self.0
    }

    /// Returns a zeroized little-endian copy for LSB0 arithmetic circuits.
    pub fn to_le_bytes(&self) -> Zeroizing<[u8; P256_FIELD_BYTES]> {
        let mut le = Zeroizing::new(*self.0);
        le.reverse();
        le
    }
}

impl std::fmt::Debug for PmsShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PmsShare([REDACTED])")
    }
}

/// Converts big-endian P-256 base-field coordinates `(x_be, y_be)` into an
/// `mpz_fields::p256::P256` field pair.
fn coords_from_be(
    x_be: &[u8; P256_FIELD_BYTES],
    y_be: &[u8; P256_FIELD_BYTES],
) -> Result<(P256, P256), TwoPcError> {
    let mut x_le = Zeroizing::new(*x_be);
    x_le.reverse();
    let x = P256::try_from(*x_le).map_err(|_| TwoPcError::DegeneratePoints)?;

    let mut y_le = Zeroizing::new(*y_be);
    y_le.reverse();
    let y = P256::try_from(*y_le).map_err(|_| TwoPcError::DegeneratePoints)?;

    Ok((x, y))
}

fn p256_to_pms_share(val: P256) -> PmsShare {
    let be = Zeroizing::new(val.to_be_bytes());
    let mut arr = [0u8; P256_FIELD_BYTES];
    arr.copy_from_slice(&be);
    PmsShare(Zeroizing::new(arr))
}

fn random_block<R: CryptoRng + ?Sized>(rng: &mut R) -> Block {
    let mut bytes = Zeroizing::new([0u8; 16]);
    rng.fill_bytes(&mut *bytes);
    Block::from(*bytes)
}

type LeaderConv = ShareConversionSender<
    ole::Sender<AnySender<RandomizeRCOTSender<kos::Sender<chou_orlandi::Receiver>>>, P256>,
    P256,
>;
type FollowerConv = ShareConversionReceiver<
    ole::Receiver<AnyReceiver<RandomizeRCOTReceiver<kos::Receiver<chou_orlandi::Sender>>>, P256>,
    P256,
>;

/// Offline-preprocessed ECtF state (`Chou-Orlandi` + `KOS` + `OLE` setup) ready
/// for online field-coordinate conversion without OT setup round-trips.
pub struct PreparedEctf {
    conv: EctfConv,
}

enum EctfConv {
    Leader(LeaderConv),
    Follower(FollowerConv),
}

/// Runs offline OT and OLE preprocessing for one ECtF execution (`3` conversions).
pub async fn prepare_ectf<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    role: Role,
    rng: &mut R,
) -> Result<PreparedEctf, TwoPcError> {
    let mut conv = match role {
        Role::Leader => {
            let base_ot = chou_orlandi::Receiver::new();
            let kos = kos::Sender::new(kos::SenderConfig::default(), random_block(rng), base_ot);
            let rot = AnySender::new(RandomizeRCOTSender::new(kos));
            let ole = ole::Sender::<_, P256>::new(random_block(rng), rot);
            EctfConv::Leader(ShareConversionSender::<_, P256>::new(ole))
        }
        Role::Follower => {
            let base_ot = chou_orlandi::Sender::new();
            let kos = kos::Receiver::new(kos::ReceiverConfig::default(), base_ot);
            let rot = AnyReceiver::new(RandomizeRCOTReceiver::new(kos));
            let ole = ole::Receiver::<_, P256>::new(rot);
            EctfConv::Follower(ShareConversionReceiver::<_, P256>::new(ole))
        }
    };
    match &mut conv {
        EctfConv::Leader(c) => {
            AdditiveToMultiplicative::alloc(c, CONVERSIONS_PER_ECTF)
                .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
            c.flush(ctx)
                .await
                .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
        }
        EctfConv::Follower(c) => {
            AdditiveToMultiplicative::alloc(c, CONVERSIONS_PER_ECTF)
                .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
            c.flush(ctx)
                .await
                .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
        }
    }
    Ok(PreparedEctf { conv })
}

/// Completes ECtF using an offline-prepared [`PreparedEctf`] and big-endian affine coordinates.
pub async fn finish_ectf(
    ctx: &mut Context,
    prepared: PreparedEctf,
    x_be: &[u8; P256_FIELD_BYTES],
    y_be: &[u8; P256_FIELD_BYTES],
) -> Result<PmsShare, TwoPcError> {
    let (x, y) = coords_from_be(x_be, y_be)?;
    match prepared.conv {
        EctfConv::Leader(mut c) => run_ectf(ctx, Role::Leader, &mut c, x, y, false).await,
        EctfConv::Follower(mut c) => run_ectf(ctx, Role::Follower, &mut c, x, y, false).await,
    }
}

/// Runs two-party ECtF over P-256 using real Chou-Orlandi + KOS OT + ROLE.
///
/// Inputs `x_be` and `y_be` are the big-endian affine coordinates of `Z_L = a*S`
/// (Leader) or `Z_F = b*S` (Follower). Neither point may be the point at infinity,
/// and if `Z_L == +- Z_F` (`x_L == x_F`), both parties return
/// [`TwoPcError::DegeneratePoints`].
pub async fn ectf<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    role: Role,
    x_be: &[u8; P256_FIELD_BYTES],
    y_be: &[u8; P256_FIELD_BYTES],
    rng: &mut R,
) -> Result<PmsShare, TwoPcError> {
    let (x, y) = coords_from_be(x_be, y_be)?;
    ectf_field(ctx, role, x, y, rng).await
}

/// Runs two-party ECtF directly on `mpz_fields::p256::P256` coordinates.
pub async fn ectf_field<R: CryptoRng + ?Sized>(
    ctx: &mut Context,
    role: Role,
    x: P256,
    y: P256,
    rng: &mut R,
) -> Result<PmsShare, TwoPcError> {
    match role {
        Role::Leader => {
            let base_ot = chou_orlandi::Receiver::new();
            let kos = kos::Sender::new(kos::SenderConfig::default(), random_block(rng), base_ot);
            let rot = AnySender::new(RandomizeRCOTSender::new(kos));
            let ole = ole::Sender::<_, P256>::new(random_block(rng), rot);
            let mut conv = ShareConversionSender::<_, P256>::new(ole);
            run_ectf(ctx, role, &mut conv, x, y, true).await
        }
        Role::Follower => {
            let base_ot = chou_orlandi::Sender::new();
            let kos = kos::Receiver::new(kos::ReceiverConfig::default(), base_ot);
            let rot = AnyReceiver::new(RandomizeRCOTReceiver::new(kos));
            let ole = ole::Receiver::<_, P256>::new(rot);
            let mut conv = ShareConversionReceiver::<_, P256>::new(ole);
            run_ectf(ctx, role, &mut conv, x, y, true).await
        }
    }
}

async fn run_ectf<C>(
    ctx: &mut Context,
    role: Role,
    conv: &mut C,
    x: P256,
    y: P256,
    need_alloc: bool,
) -> Result<PmsShare, TwoPcError>
where
    C: AdditiveToMultiplicative<P256> + MultiplicativeToAdditive<P256> + Flush,
    <C as AdditiveToMultiplicative<P256>>::Error: std::fmt::Display,
    <C as MultiplicativeToAdditive<P256>>::Error: std::fmt::Display,
    <C as Flush>::Error: std::fmt::Display,
{
    if need_alloc {
        AdditiveToMultiplicative::alloc(conv, CONVERSIONS_PER_ECTF)
            .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
    }

    // Step 1: additive shares of dx = x_F - x_L and dy = y_F - y_L.
    let (dx_local, dy_local) = match role {
        Role::Leader => (-x, -y),
        Role::Follower => (x, y),
    };

    // Step 2: A2M twice -> dx = d_L * d_F, dy = n_L * n_F.
    let mut a2m_fut = conv
        .queue_to_multiplicative(&[dx_local, dy_local])
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
    conv.flush(ctx)
        .await
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;

    let a2m_out = a2m_fut
        .try_recv()
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?
        .ok_or_else(|| TwoPcError::ShareConversion("missing A2M output".into()))?;
    let d_share = a2m_out.shares[0];
    let n_share = a2m_out.shares[1];

    // Step 3: reject Z_L == +- Z_F (dx == 0 => d_L == 0 or d_F == 0).
    let d_inv = d_share.inverse();
    let local_ok = d_inv.is_some();
    let peer_ok = exchange_ok(ctx, role, local_ok).await?;
    if !local_ok || !peer_ok {
        return Err(TwoPcError::DegeneratePoints);
    }

    // Step 4: local slope and square: (n_i / d_i)^2.
    let lambda = n_share * d_inv.expect("checked Some");
    let lambda_sq = lambda.square();

    // Step 5: M2A -> t_L + t_F = lambda^2.
    let mut m2a_fut = conv
        .queue_to_additive(&[lambda_sq])
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;
    conv.flush(ctx)
        .await
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?;

    let m2a_out = m2a_fut
        .try_recv()
        .map_err(|e| TwoPcError::ShareConversion(e.to_string()))?
        .ok_or_else(|| TwoPcError::ShareConversion("missing M2A output".into()))?;
    let t_share = m2a_out.shares[0];

    // Step 6: s_i = t_i - x_i, so s_L + s_F = lambda^2 - x_L - x_F = (Z_L + Z_F).x.
    let s_share = t_share - x;
    let mut out = p256_to_pms_share(s_share);
    // Avoid keeping non-zeroized copies in stack slices where possible.
    let mut dummy = [0u8; P256_FIELD_BYTES];
    dummy.zeroize();
    let _ = &mut out;
    Ok(out)
}

async fn exchange_ok(ctx: &mut Context, role: Role, local_ok: bool) -> Result<bool, TwoPcError> {
    match role {
        Role::Leader => {
            ctx.io_mut().send(local_ok).await?;
            Ok(ctx.io_mut().expect_next().await?)
        }
        Role::Follower => {
            let peer_ok: bool = ctx.io_mut().expect_next().await?;
            ctx.io_mut().send(local_ok).await?;
            Ok(peer_ok)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_common::context::test_st_context;
    use p256::{
        AffinePoint, ProjectivePoint, Scalar,
        elliptic_curve::{
            ops::Reduce,
            sec1::{FromEncodedPoint, ToEncodedPoint},
        },
    };
    use rand::{Rng, SeedableRng, rngs::StdRng};

    fn random_scalar(rng: &mut impl Rng) -> Scalar {
        let mut bytes = [0u8; 32];
        rng.fill_bytes(&mut bytes);
        let s = <Scalar as Reduce<p256::U256>>::reduce_bytes(&bytes.into());
        if s == Scalar::ZERO {
            Scalar::ONE
        } else {
            s
        }
    }

    fn point_coords_be(pt: &AffinePoint) -> ([u8; 32], [u8; 32]) {
        let enc = pt.to_encoded_point(false);
        let x: [u8; 32] = enc.x().unwrap().as_slice().try_into().unwrap();
        let y: [u8; 32] = enc.y().unwrap().as_slice().try_into().unwrap();
        (x, y)
    }

    /// Reconstructs s_L + s_F mod p in TEST CODE ONLY to check against plain ECDH.
    fn add_shares_mod_p(s_l: &PmsShare, s_f: &PmsShare) -> [u8; 32] {
        let mut l_le = *s_l.as_be_bytes();
        let mut f_le = *s_f.as_be_bytes();
        l_le.reverse();
        f_le.reverse();
        let sum = P256::try_from(l_le).unwrap() + P256::try_from(f_le).unwrap();
        sum.to_be_bytes().try_into().unwrap()
    }

    #[test]
    fn appendix_a6_toy_field_local_ectf_arithmetic() {
        // Spec Appendix A.3-A.6 toy field F_23, curve y^2 = x^3 + x + 1 (mod 23).
        // Z_A = (3, 10), Z_B = (9, 7), r_dx = 5, r_dy = 3, M2A output (21, 8).
        const P: i64 = 23;
        fn mod_p(v: i64) -> i64 {
            v.rem_euclid(P)
        }
        fn inv_p(a: i64) -> i64 {
            let a = mod_p(a);
            assert_ne!(a, 0);
            (1..P).find(|&x| mod_p(a * x) == 1).unwrap()
        }

        let (x_a, y_a) = (3, 10);
        let (x_b, y_b) = (9, 7);

        let dx_a = mod_p(-x_a);
        let dx_b = mod_p(x_b);
        assert_eq!(dx_a, 20);
        assert_eq!(dx_b, 9);
        assert_eq!(mod_p(dx_a + dx_b), 6);

        let dy_a = mod_p(-y_a);
        let dy_b = mod_p(y_b);
        assert_eq!(dy_a, 13);
        assert_eq!(dy_b, 7);
        assert_eq!(mod_p(dy_a + dy_b), 20);

        // Appendix A.5 A2M with r_dx = 5, r_dy = 3.
        let d_a = inv_p(5);
        let d_b = mod_p(mod_p(dx_a + dx_b) * 5);
        assert_eq!((d_a, d_b), (14, 7));

        let n_a = inv_p(3);
        let n_b = mod_p(mod_p(dy_a + dy_b) * 3);
        assert_eq!((n_a, n_b), (8, 14));

        // Local slope & square.
        let l_a = mod_p(n_a * inv_p(d_a));
        let l_b = mod_p(n_b * inv_p(d_b));
        assert_eq!((l_a, l_b), (17, 2));
        assert_eq!(mod_p(l_a * l_b), 11);

        let l2_a = mod_p(l_a * l_a);
        let l2_b = mod_p(l_b * l_b);
        assert_eq!((l2_a, l2_b), (13, 4));
        assert_eq!(mod_p(l2_a + 0), 13);
        assert_eq!(mod_p(l2_a * l2_b), 6);

        // Appendix A.6 M2A pair (21, 8) summing to 6 mod 23.
        let (t_a, t_b) = (21, 8);
        assert_eq!(mod_p(t_a + t_b), mod_p(l2_a * l2_b));
        let s_a = mod_p(t_a - x_a);
        let s_b = mod_p(t_b - x_b);
        assert_eq!((s_a, s_b), (18, 22));
        assert_eq!(mod_p(s_a + s_b), 17);
    }

    #[tokio::test]
    async fn ectf_p256_matches_plain_ecdh() {
        let mut rng_l = StdRng::seed_from_u64(10);
        let mut rng_f = StdRng::seed_from_u64(20);
        let mut rng_srv = StdRng::seed_from_u64(30);

        for _ in 0..3 {
            let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);

            let a = random_scalar(&mut rng_l);
            let b = random_scalar(&mut rng_f);
            let s = random_scalar(&mut rng_srv);

            let s_pub = (ProjectivePoint::GENERATOR * s).to_affine();
            let client_pub = (ProjectivePoint::GENERATOR * a) + (ProjectivePoint::GENERATOR * b);

            let z_l = (ProjectivePoint::from(s_pub) * a).to_affine();
            let z_f = (ProjectivePoint::from(s_pub) * b).to_affine();

            let (xl, yl) = point_coords_be(&z_l);
            let (xf, yf) = point_coords_be(&z_f);

            let (s_l, s_f) = futures::join!(
                async { ectf(&mut ctx_l, Role::Leader, &xl, &yl, &mut rng_l).await.unwrap() },
                async { ectf(&mut ctx_f, Role::Follower, &xf, &yf, &mut rng_f).await.unwrap() }
            );

            // Shares individually must not equal the PMS.
            let expected_point = (client_pub * s).to_affine();
            let (expected_x, _) = point_coords_be(&expected_point);
            let reconstructed = add_shares_mod_p(&s_l, &s_f);
            assert_eq!(reconstructed, expected_x);
            assert_ne!(s_l.as_be_bytes(), &expected_x);
            assert_ne!(s_f.as_be_bytes(), &expected_x);
        }
    }

    #[tokio::test]
    async fn ectf_rejects_degenerate_equal_and_opposite_points() {
        let mut rng_l = StdRng::seed_from_u64(101);
        let mut rng_f = StdRng::seed_from_u64(102);

        let pt = (ProjectivePoint::GENERATOR * Scalar::from(42u64)).to_affine();
        let neg_pt = (-ProjectivePoint::from(pt)).to_affine();
        let (x, y) = point_coords_be(&pt);
        let (nx, ny) = point_coords_be(&neg_pt);
        assert_eq!(x, nx);

        // Case 1: Z_L == Z_F
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);
        let (res_l, res_f) = futures::join!(
            ectf(&mut ctx_l, Role::Leader, &x, &y, &mut rng_l),
            ectf(&mut ctx_f, Role::Follower, &x, &y, &mut rng_f)
        );
        assert!(matches!(res_l, Err(TwoPcError::DegeneratePoints)));
        assert!(matches!(res_f, Err(TwoPcError::DegeneratePoints)));

        // Case 2: Z_L == -Z_F
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);
        let (res_l, res_f) = futures::join!(
            ectf(&mut ctx_l, Role::Leader, &x, &y, &mut rng_l),
            ectf(&mut ctx_f, Role::Follower, &nx, &ny, &mut rng_f)
        );
        assert!(matches!(res_l, Err(TwoPcError::DegeneratePoints)));
        assert!(matches!(res_f, Err(TwoPcError::DegeneratePoints)));
    }

    #[tokio::test]
    async fn ectf_handles_horizontal_secant_same_y_different_x() {
        let mut rng_l = StdRng::seed_from_u64(201);
        let mut rng_f = StdRng::seed_from_u64(202);
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);

        // Two distinct points on P-256 with the same y coordinate: pick x1, compute y,
        // or check algebraic field test where y_L == y_F and x_L != x_F.
        // Using field elements directly still verifies (y_F - y_L)/(x_F - x_L) == 0 -> x3 = -x_L - x_F.
        let x_l = P256::try_from([1u8; 32]).unwrap();
        let x_f = P256::try_from([2u8; 32]).unwrap();
        let y = P256::try_from([3u8; 32]).unwrap();

        let (s_l, s_f) = futures::join!(
            ectf_field(&mut ctx_l, Role::Leader, x_l, y, &mut rng_l),
            ectf_field(&mut ctx_f, Role::Follower, x_f, y, &mut rng_f)
        );
        let (s_l, s_f) = (s_l.unwrap(), s_f.unwrap());
        let sum = add_shares_mod_p(&s_l, &s_f);
        let expected: [u8; 32] = (-(x_l + x_f)).to_be_bytes().try_into().unwrap();
        assert_eq!(sum, expected);

        // Ensure AffinePoint unused import isn't flagged.
        let _ = AffinePoint::from_encoded_point;
    }
}
