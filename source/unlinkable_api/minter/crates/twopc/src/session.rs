//! Two-party garbled-circuit session over real OT (Chou-Orlandi base OT +
//! KOS OT extension) with shared-input and double-masked shared-output helpers.

// --- TUNABLE PARAMETERS ---
/// Seed byte length for garbler and OT PRGs.
const SEED_BYTES: usize = 16;

use std::sync::Arc;

use mpz_circuits::{Circuit, CircuitBuilder, circuits::xor};
use mpz_common::Context;
use mpz_core::{Block, bitvec::BitVec};
use mpz_garble::protocol::semihonest::{Evaluator, Garbler};
use mpz_memory_core::{
    Array, DecodeFutureTyped, MemoryExt, Repr, StaticSize, Vector, ViewExt,
    binary::{Binary, U8},
    correlated::Delta,
};
use mpz_ot::{
    chou_orlandi,
    cot::{DerandCOTReceiver, DerandCOTSender},
    ferret, kos,
};
use mpz_vm_core::{Call, CallableExt, Execute, OneTimePad};
use rand::CryptoRng;
use zeroize::Zeroizing;

use crate::{Role, TwoPcError};

type LeaderCot = DerandCOTSender<ferret::Sender<kos::Sender<chou_orlandi::Receiver>>>;
type FollowerCot = DerandCOTReceiver<ferret::Receiver<kos::Receiver<chou_orlandi::Sender>>>;

enum PartyVm {
    Leader(Garbler<LeaderCot>),
    Follower(Evaluator<FollowerCot>),
}

/// A two-party garbled-circuit VM session backed by real Chou-Orlandi base OT,
/// KOS bootstrap, and Ferret OT extension (supporting multiple `execute_all` rounds).
pub struct Session {
    vm: PartyVm,
}

impl Session {
    /// Creates a new Leader (garbler) session with fresh randomness.
    pub fn new_leader<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut seed = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut *seed);
        let mut ferret_seed = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut *ferret_seed);
        let delta = Delta::random(rng);
        let base_ot = chou_orlandi::Receiver::new();
        let kos_sender =
            kos::Sender::new(kos::SenderConfig::default(), delta.into_inner(), base_ot);
        let ferret_sender = ferret::Sender::new(
            ferret::FerretConfig::default(),
            Block::from(*ferret_seed),
            kos_sender,
        );
        let cot = DerandCOTSender::new(ferret_sender);
        let gb = Garbler::new(cot, *seed, delta);
        Self {
            vm: PartyVm::Leader(gb),
        }
    }

    /// Creates a new Follower (evaluator) session with fresh randomness.
    pub fn new_follower<R: CryptoRng + ?Sized>(rng: &mut R) -> Self {
        let mut ferret_seed = Zeroizing::new([0u8; SEED_BYTES]);
        rng.fill_bytes(&mut *ferret_seed);
        let base_ot = chou_orlandi::Sender::new();
        let kos_receiver = kos::Receiver::new(kos::ReceiverConfig::default(), base_ot);
        let ferret_receiver = ferret::Receiver::new(
            ferret::FerretConfig::default(),
            Block::from(*ferret_seed),
            kos_receiver,
        );
        let cot = DerandCOTReceiver::new(ferret_receiver);
        let ev = Evaluator::new(cot);
        Self {
            vm: PartyVm::Follower(ev),
        }
    }

    /// Returns this party's role.
    pub fn role(&self) -> Role {
        match &self.vm {
            PartyVm::Leader(_) => Role::Leader,
            PartyVm::Follower(_) => Role::Follower,
        }
    }

    /// Allocates and marks a public wire whose concrete value is supplied later.
    pub fn reserve_public<R>(&mut self) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.alloc::<R>()?;
        self.mark_public(wire)?;
        Ok(wire)
    }

    /// Assigns and commits a previously reserved public wire.
    pub fn submit_public<R>(&mut self, wire: R, value: R::Clear) -> Result<(), TwoPcError>
    where
        R: Repr<Binary> + Copy,
    {
        self.assign(wire, value)?;
        self.commit(wire)?;
        Ok(())
    }

    /// Allocates, marks public, assigns, and commits a value known to both parties.
    pub fn input_public<R>(&mut self, value: R::Clear) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.reserve_public::<R>()?;
        self.submit_public(wire, value)?;
        Ok(wire)
    }

    /// Marks, assigns, and commits a pre-allocated public `Vector<U8>`.
    pub fn set_public_vec(&mut self, wire: Vector<U8>, value: &[u8]) -> Result<(), TwoPcError> {
        self.mark_public(wire)?;
        self.assign(wire, value.to_vec())?;
        self.commit(wire)?;
        Ok(())
    }

    /// Allocates and marks a private input supplied later by the Leader.
    pub fn reserve_leader<R>(&mut self) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.alloc::<R>()?;
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.mark_private(wire)?,
            PartyVm::Follower(ev) => ev.mark_blind(wire)?,
        }
        Ok(wire)
    }

    /// Supplies and commits Leader's reserved private input.
    pub fn submit_leader<R>(&mut self, wire: R, value: Option<R::Clear>) -> Result<(), TwoPcError>
    where
        R: Repr<Binary> + Copy,
    {
        match (&mut self.vm, value) {
            (PartyVm::Leader(gb), Some(v)) => {
                gb.assign(wire, v)?;
                gb.commit(wire)?;
            }
            (PartyVm::Follower(ev), None) => ev.commit(wire)?,
            _ => return Err(TwoPcError::InvalidArg("leader input role mismatch")),
        }
        Ok(())
    }

    /// Allocates and commits a private input supplied by the Leader.
    ///
    /// Leader must pass `Some(value)`; Follower must pass `None`.
    pub fn input_leader<R>(&mut self, value: Option<R::Clear>) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.reserve_leader::<R>()?;
        self.submit_leader(wire, value)?;
        Ok(wire)
    }

    /// Allocates and marks a private input supplied later by the Follower.
    pub fn reserve_follower<R>(&mut self) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.alloc::<R>()?;
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.mark_blind(wire)?,
            PartyVm::Follower(ev) => ev.mark_private(wire)?,
        }
        Ok(wire)
    }

    /// Supplies and commits Follower's reserved private input.
    pub fn submit_follower<R>(&mut self, wire: R, value: Option<R::Clear>) -> Result<(), TwoPcError>
    where
        R: Repr<Binary> + Copy,
    {
        match (&mut self.vm, value) {
            (PartyVm::Leader(gb), None) => gb.commit(wire)?,
            (PartyVm::Follower(ev), Some(v)) => {
                ev.assign(wire, v)?;
                ev.commit(wire)?;
            }
            _ => return Err(TwoPcError::InvalidArg("follower input role mismatch")),
        }
        Ok(())
    }

    /// Allocates and commits a private input supplied by the Follower.
    ///
    /// Follower must pass `Some(value)`; Leader must pass `None`.
    pub fn input_follower<R>(&mut self, value: Option<R::Clear>) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary> + Copy,
    {
        let wire = self.reserve_follower::<R>()?;
        self.submit_follower(wire, value)?;
        Ok(wire)
    }

    /// Inputs two fixed-size XOR shares (`share_L ^ share_F`) and combines them
    /// inside the VM via free XOR gates.
    pub fn input_shared_bytes<const N: usize>(
        &mut self,
        share: &[u8; N],
    ) -> Result<Array<U8, N>, TwoPcError> {
        let (l_wire, f_wire): (Array<U8, N>, Array<U8, N>) = match self.role() {
            Role::Leader => (
                self.input_leader(Some(*share))?,
                self.input_follower(None)?,
            ),
            Role::Follower => (
                self.input_leader(None)?,
                self.input_follower(Some(*share))?,
            ),
        };
        let combined: Array<U8, N> = self.call(
            Call::builder(Arc::new(xor(N * 8)))
                .arg(l_wire)
                .arg(f_wire)
                .build()?,
        )?;
        Ok(combined)
    }

    /// Inputs two variable-length XOR shares (`share_L ^ share_F`) of identical
    /// length `len` and combines them inside the VM.
    pub fn input_shared_vec(&mut self, share: &[u8]) -> Result<Vector<U8>, TwoPcError> {
        let len = share.len();
        if len == 0 {
            return Err(TwoPcError::InvalidArg("shared vector must be non-empty"));
        }
        let l_wire: Vector<U8> = self.alloc_vec::<U8>(len)?;
        let f_wire: Vector<U8> = self.alloc_vec::<U8>(len)?;
        match &mut self.vm {
            PartyVm::Leader(gb) => {
                gb.mark_private(l_wire)?;
                gb.assign(l_wire, share.to_vec())?;
                gb.commit(l_wire)?;
                gb.mark_blind(f_wire)?;
                gb.commit(f_wire)?;
            }
            PartyVm::Follower(ev) => {
                ev.mark_blind(l_wire)?;
                ev.commit(l_wire)?;
                ev.mark_private(f_wire)?;
                ev.assign(f_wire, share.to_vec())?;
                ev.commit(f_wire)?;
            }
        }
        let combined: Vector<U8> = self.call(
            Call::builder(Arc::new(xor(len * 8)))
                .arg(l_wire)
                .arg(f_wire)
                .build()?,
        )?;
        Ok(combined)
    }

    /// Queues a double-masked decode of a fixed-size wire so that both parties
    /// receive fresh XOR shares (`share_L ^ share_F == value`) and neither
    /// learns `value` (since `mpz` `decode` reveals the decoded value to both).
    pub fn output_shared_bytes<const N: usize, R: CryptoRng + ?Sized>(
        &mut self,
        wire: Array<U8, N>,
        rng: &mut R,
    ) -> Result<SharedBytesFuture<N>, TwoPcError> {
        let mut mask = Zeroizing::new([0u8; N]);
        rng.fill_bytes(&mut *mask);
        let decode_fut = match &mut self.vm {
            PartyVm::Leader(gb) => {
                let w1 = gb.mask_private(wire, *mask)?;
                let w2 = gb.mask_blind(w1)?;
                gb.decode(w2)?
            }
            PartyVm::Follower(ev) => {
                let w1 = ev.mask_blind(wire)?;
                let w2 = ev.mask_private(w1, *mask)?;
                ev.decode(w2)?
            }
        };
        Ok(SharedBytesFuture {
            role: self.role(),
            mask,
            decode_fut,
        })
    }

    /// Queues a double-masked decode of a variable-length `Vector<U8>` wire.
    pub fn output_shared_vec<R: CryptoRng + ?Sized>(
        &mut self,
        wire: Vector<U8>,
        rng: &mut R,
    ) -> Result<SharedVecFuture, TwoPcError> {
        let len = wire.len();
        let mut mask = Zeroizing::new(vec![0u8; len]);
        rng.fill_bytes(&mut *mask);
        let decode_fut = match &mut self.vm {
            PartyVm::Leader(gb) => {
                let w1 = gb.mask_private(wire, mask.to_vec())?;
                let w2 = gb.mask_blind(w1)?;
                gb.decode(w2)?
            }
            PartyVm::Follower(ev) => {
                let w1 = ev.mask_blind(wire)?;
                let w2 = ev.mask_private(w1, mask.to_vec())?;
                ev.decode(w2)?
            }
        };
        Ok(SharedVecFuture {
            role: self.role(),
            mask,
            decode_fut,
        })
    }

    /// Queues a public decode of `wire`, revealing it to both parties.
    pub fn output_public<R>(&mut self, wire: R) -> Result<DecodeFutureTyped<BitVec, R::Clear>, TwoPcError>
    where
        R: Repr<Binary>,
    {
        Ok(match &mut self.vm {
            PartyVm::Leader(gb) => gb.decode(wire)?,
            PartyVm::Follower(ev) => ev.decode(wire)?,
        })
    }

    /// Compares two `N`-byte wires inside the VM returning a `U8` (`1u8` iff equal)
    /// without queuing `decode` yet (for offline preprocessing).
    pub fn reserve_bytes_equal<const N: usize>(
        &mut self,
        a: Array<U8, N>,
        b: Array<U8, N>,
    ) -> Result<U8, TwoPcError> {
        self.call(
            Call::builder(equal_bytes_circuit(N))
                .arg(a)
                .arg(b)
                .build()?,
        )
    }

    /// Compares two `N`-byte wires inside the VM and queues a public 1-bit
    /// pass (`1u8`) / fail (`0u8`) decode without revealing either wire.
    pub fn output_bytes_equal<const N: usize>(
        &mut self,
        a: Array<U8, N>,
        b: Array<U8, N>,
    ) -> Result<DecodeFutureTyped<BitVec, u8>, TwoPcError> {
        let bit = self.reserve_bytes_equal(a, b)?;
        self.output_public(bit)
    }

    /// Queues a circuit call on the underlying VM.
    pub fn call<R>(&mut self, call: Call) -> Result<R, TwoPcError>
    where
        R: Repr<Binary>,
    {
        Ok(match &mut self.vm {
            PartyVm::Leader(gb) => gb.call(call)?,
            PartyVm::Follower(ev) => ev.call(call)?,
        })
    }

    /// Allocates a typed wire on the underlying VM.
    pub fn alloc<R>(&mut self) -> Result<R, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary>,
    {
        Ok(match &mut self.vm {
            PartyVm::Leader(gb) => gb.alloc()?,
            PartyVm::Follower(ev) => ev.alloc()?,
        })
    }

    /// Allocates a typed vector wire on the underlying VM.
    pub fn alloc_vec<R>(&mut self, len: usize) -> Result<Vector<R>, TwoPcError>
    where
        R: Repr<Binary> + StaticSize<Binary>,
    {
        Ok(match &mut self.vm {
            PartyVm::Leader(gb) => gb.alloc_vec(len)?,
            PartyVm::Follower(ev) => ev.alloc_vec(len)?,
        })
    }

    fn mark_public<R>(&mut self, wire: R) -> Result<(), TwoPcError>
    where
        R: Repr<Binary>,
    {
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.mark_public(wire)?,
            PartyVm::Follower(ev) => ev.mark_public(wire)?,
        }
        Ok(())
    }

    fn assign<R>(&mut self, wire: R, value: R::Clear) -> Result<(), TwoPcError>
    where
        R: Repr<Binary>,
    {
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.assign(wire, value)?,
            PartyVm::Follower(ev) => ev.assign(wire, value)?,
        }
        Ok(())
    }

    fn commit<R>(&mut self, wire: R) -> Result<(), TwoPcError>
    where
        R: Repr<Binary>,
    {
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.commit(wire)?,
            PartyVm::Follower(ev) => ev.commit(wire)?,
        }
        Ok(())
    }

    /// Performs offline OT setup and circuit preprocessing for queued calls
    /// whose input visibilities have been declared (before values are assigned).
    pub async fn preprocess_all(&mut self, ctx: &mut Context) -> Result<(), TwoPcError> {
        async fn drive<T: Execute>(vm: &mut T, ctx: &mut Context) -> Result<(), TwoPcError> {
            loop {
                if vm.wants_flush() {
                    vm.flush(ctx).await?;
                } else if vm.wants_preprocess() {
                    vm.preprocess(ctx).await?;
                } else {
                    return Ok(());
                }
            }
        }
        match &mut self.vm {
            PartyVm::Leader(gb) => drive(gb, ctx).await,
            PartyVm::Follower(ev) => drive(ev, ctx).await,
        }
    }

    /// Flushes memory/OTs and executes all ready calls on the VM.
    pub async fn execute_all(&mut self, ctx: &mut Context) -> Result<(), TwoPcError> {
        match &mut self.vm {
            PartyVm::Leader(gb) => gb.execute_all(ctx).await?,
            PartyVm::Follower(ev) => ev.execute_all(ctx).await?,
        }
        Ok(())
    }
}

/// Pending double-masked fixed-size XOR share output.
pub struct SharedBytesFuture<const N: usize> {
    role: Role,
    mask: Zeroizing<[u8; N]>,
    decode_fut: DecodeFutureTyped<BitVec, [u8; N]>,
}

impl<const N: usize> SharedBytesFuture<N> {
    /// Extracts this party's XOR share after `Session::execute_all` completes.
    pub fn resolve(mut self) -> Result<Zeroizing<[u8; N]>, TwoPcError> {
        let mut opened = Zeroizing::new(
            self.decode_fut
                .try_recv()?
                .ok_or(TwoPcError::InvalidArg("output not decoded yet"))?,
        );
        match self.role {
            Role::Leader => {
                // Leader's share is its own random mask; discard `opened` immediately.
                drop(opened);
                Ok(self.mask)
            }
            Role::Follower => {
                for (o, m) in opened.iter_mut().zip(self.mask.iter()) {
                    *o ^= *m;
                }
                Ok(opened)
            }
        }
    }
}

/// Pending double-masked variable-length XOR share output.
pub struct SharedVecFuture {
    role: Role,
    mask: Zeroizing<Vec<u8>>,
    decode_fut: DecodeFutureTyped<BitVec, Vec<u8>>,
}

/// Builds a circuit `fn(a: [u8; len], b: [u8; len]) -> u8` returning `1u8` iff
/// all bits of `a` and `b` match and `0u8` otherwise.
pub(crate) fn equal_bytes_circuit(len: usize) -> Arc<Circuit> {
    let mut builder = CircuitBuilder::new();
    let bits = len * 8;
    let a: Vec<_> = (0..bits).map(|_| builder.add_input()).collect();
    let b: Vec<_> = (0..bits).map(|_| builder.add_input()).collect();
    let zero = builder.add_xor_gate(a[0], a[0]);

    // any_diff = OR_i (a[i] ^ b[i])
    let mut any_diff = builder.get_const_zero();
    for (x, y) in a.into_iter().zip(b) {
        let diff = builder.add_xor_gate(x, y);
        // OR(acc, diff) = (acc ^ diff) ^ (acc & diff)
        let acc_xor = builder.add_xor_gate(any_diff, diff);
        let acc_and = builder.add_and_gate(any_diff, diff);
        any_diff = builder.add_xor_gate(acc_xor, acc_and);
    }
    let eq = builder.add_inv_gate(any_diff);
    builder.add_output(eq);
    for _ in 1..8 {
        let z = builder.add_id_gate(zero);
        builder.add_output(z);
    }
    Arc::new(builder.build().expect("equal_bytes_circuit valid"))
}

impl SharedVecFuture {
    /// Extracts this party's XOR share after `Session::execute_all` completes.
    pub fn resolve(mut self) -> Result<Zeroizing<Vec<u8>>, TwoPcError> {
        let mut opened = Zeroizing::new(
            self.decode_fut
                .try_recv()?
                .ok_or(TwoPcError::InvalidArg("output not decoded yet"))?,
        );
        if opened.len() != self.mask.len() {
            return Err(TwoPcError::InvalidArg("decoded length mismatch"));
        }
        match self.role {
            Role::Leader => {
                drop(opened);
                Ok(self.mask)
            }
            Role::Follower => {
                for (o, m) in opened.iter_mut().zip(self.mask.iter()) {
                    *o ^= *m;
                }
                Ok(opened)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpz_circuits::AES128;
    use mpz_common::context::test_st_context;
    use rand::{SeedableRng, rngs::StdRng};

    #[tokio::test]
    async fn shared_input_and_double_masked_output_over_real_ot() {
        let mut rng_l = StdRng::seed_from_u64(1);
        let mut rng_f = StdRng::seed_from_u64(2);
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);

        let key = [0x11u8; 16];
        let key_share_l = [0x5au8; 16];
        let key_share_f: [u8; 16] = std::array::from_fn(|i| key[i] ^ key_share_l[i]);
        let msg = [0x22u8; 16];

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let (share_l, share_f) = futures::join!(
            async {
                let k = leader.input_shared_bytes(&key_share_l).unwrap();
                let m: Array<U8, 16> = leader.input_public(msg).unwrap();
                let ct: Array<U8, 16> = leader
                    .call(Call::builder(AES128.clone()).arg(k).arg(m).build().unwrap())
                    .unwrap();
                let out_fut = leader.output_shared_bytes(ct, &mut rng_l).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                out_fut.resolve().unwrap()
            },
            async {
                let k = follower.input_shared_bytes(&key_share_f).unwrap();
                let m: Array<U8, 16> = follower.input_public(msg).unwrap();
                let ct: Array<U8, 16> = follower
                    .call(Call::builder(AES128.clone()).arg(k).arg(m).build().unwrap())
                    .unwrap();
                let out_fut = follower.output_shared_bytes(ct, &mut rng_f).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                out_fut.resolve().unwrap()
            }
        );

        // Reconstruct only in test code and compare with plain AES-128.
        let mut got = [0u8; 16];
        for i in 0..16 {
            got[i] = share_l[i] ^ share_f[i];
        }
        assert_ne!(share_l.as_slice(), got.as_slice());
        assert_ne!(share_f.as_slice(), got.as_slice());

        use aes::Aes128;
        use aes::cipher::{BlockEncrypt, KeyInit};
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut expected = aes::Block::from(msg);
        cipher.encrypt_block(&mut expected);
        assert_eq!(got, expected.as_slice());
    }

    #[tokio::test]
    async fn preprocessed_aes128_executes_with_deferred_inputs() {
        let mut rng_l = StdRng::seed_from_u64(11);
        let mut rng_f = StdRng::seed_from_u64(12);
        let (mut ctx_l, mut ctx_f) = test_st_context(1024 * 1024);

        let key = [0x33u8; 16];
        let key_l = [0x6au8; 16];
        let key_f: [u8; 16] = std::array::from_fn(|i| key[i] ^ key_l[i]);
        let msg = [0x44u8; 16];

        let mut leader = Session::new_leader(&mut rng_l);
        let mut follower = Session::new_follower(&mut rng_f);

        let build = |s: &mut Session| {
            let kl = s.reserve_leader::<Array<U8, 16>>().unwrap();
            let kf = s.reserve_follower::<Array<U8, 16>>().unwrap();
            let k: Array<U8, 16> = s
                .call(Call::builder(Arc::new(xor(128))).arg(kl).arg(kf).build().unwrap())
                .unwrap();
            let m = s.reserve_public::<Array<U8, 16>>().unwrap();
            let ct: Array<U8, 16> = s
                .call(Call::builder(AES128.clone()).arg(k).arg(m).build().unwrap())
                .unwrap();
            (kl, kf, m, ct)
        };
        let (l_kl, l_kf, l_m, l_ct) = build(&mut leader);
        let (f_kl, f_kf, f_m, f_ct) = build(&mut follower);

        futures::try_join!(leader.preprocess_all(&mut ctx_l), follower.preprocess_all(&mut ctx_f))
            .unwrap();

        let (share_l, share_f) = futures::join!(
            async {
                leader.submit_leader(l_kl, Some(key_l)).unwrap();
                leader.submit_follower(l_kf, None).unwrap();
                leader.submit_public(l_m, msg).unwrap();
                let out_fut = leader.output_shared_bytes(l_ct, &mut rng_l).unwrap();
                leader.execute_all(&mut ctx_l).await.unwrap();
                out_fut.resolve().unwrap()
            },
            async {
                follower.submit_leader(f_kl, None).unwrap();
                follower.submit_follower(f_kf, Some(key_f)).unwrap();
                follower.submit_public(f_m, msg).unwrap();
                let out_fut = follower.output_shared_bytes(f_ct, &mut rng_f).unwrap();
                follower.execute_all(&mut ctx_f).await.unwrap();
                out_fut.resolve().unwrap()
            }
        );

        let mut got = [0u8; 16];
        for i in 0..16 {
            got[i] = share_l[i] ^ share_f[i];
        }
        use aes::Aes128;
        use aes::cipher::{BlockEncrypt, KeyInit};
        let cipher = Aes128::new_from_slice(&key).unwrap();
        let mut expected = aes::Block::from(msg);
        cipher.encrypt_block(&mut expected);
        assert_eq!(got, expected.as_slice());
    }
}
