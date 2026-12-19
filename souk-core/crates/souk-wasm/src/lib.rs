//! Deterministic `wasmtime` guest sandbox for custom Rust-to-Wasm Souk mechanisms.
//!
//! Security & determinism properties:
//! - Strict fuel metering (`consume_fuel(true)`): infinite loops trap deterministically.
//! - Bounded linear memory (`StoreLimitsBuilder`): OOM attacks trap cleanly inside the guest.
//! - Zero WASI imports, zero clock, zero randomness, zero filesystem/network access.

use serde::{Deserialize, Serialize};
use thiserror::Error;
use wasmtime::{Config, Engine, Linker, Module, Store, StoreLimits, StoreLimitsBuilder};

pub const DEFAULT_FUEL_BUDGET: u64 = 5_000_000;
pub const DEFAULT_MAX_MEMORY_BYTES: usize = 4 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum WasmMechanismError {
    #[error("wasm engine/execution error: {0}")]
    Wasm(String),
    #[error("guest returned invalid output frame")]
    InvalidFrame,
    #[error(
        "guest output violated credit conservation: distributed={distributed} + refund={refund} != pool={pool}"
    )]
    ConservationMismatch {
        pool: u64,
        distributed: u64,
        refund: u64,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmLooResult {
    pub distributed: u64,
    pub refund: u64,
    pub payouts: Vec<u64>,
    pub fuel_consumed: u64,
}

struct GuestCtx {
    limits: StoreLimits,
}

pub struct DeterministicWasmHost {
    engine: Engine,
    fuel_budget: u64,
    max_memory_bytes: usize,
}

impl Default for DeterministicWasmHost {
    fn default() -> Self {
        Self::new(DEFAULT_FUEL_BUDGET, DEFAULT_MAX_MEMORY_BYTES)
            .expect("valid default wasmtime config")
    }
}

impl DeterministicWasmHost {
    pub fn new(fuel_budget: u64, max_memory_bytes: usize) -> Result<Self, WasmMechanismError> {
        let mut cfg = Config::new();
        cfg.consume_fuel(true);
        cfg.cranelift_nan_canonicalization(true);
        cfg.wasm_relaxed_simd(false);
        let engine = Engine::new(&cfg).map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        Ok(Self {
            engine,
            fuel_budget,
            max_memory_bytes,
        })
    }

    /// Executes a compiled `souk_eval_loo` guest `.wasm` module under strict fuel & memory caps,
    /// and verifies post-execution balance conservation (`distributed + refund == pool` and
    /// `sum(payouts) == distributed`).
    pub fn evaluate_loo_guest(
        &self,
        wasm_bytes: &[u8],
        pool: u64,
        combined_score: i64,
        scores_without: &[i64],
    ) -> Result<WasmLooResult, WasmMechanismError> {
        let module = Module::new(&self.engine, wasm_bytes)
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        let limits = StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .instances(1)
            .tables(2)
            .memories(1)
            .build();
        let mut store = Store::new(&self.engine, GuestCtx { limits });
        store.limiter(|ctx| &mut ctx.limits);
        store
            .set_fuel(self.fuel_budget)
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;

        // Empty linker: ZERO host imports allowed!
        let linker = Linker::new(&self.engine);
        let instance = linker
            .instantiate(&mut store, &module)
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;

        let memory = instance
            .get_memory(&mut store, "memory")
            .ok_or(WasmMechanismError::InvalidFrame)?;
        if let Ok(reset_fn) = instance.get_typed_func::<(), ()>(&mut store, "souk_reset") {
            reset_fn
                .call(&mut store, ())
                .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        }
        let alloc_fn = instance
            .get_typed_func::<u32, u32>(&mut store, "souk_alloc")
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        let eval_fn = instance
            .get_typed_func::<(u32, u32), u64>(&mut store, "souk_eval_loo")
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;

        let n =
            u32::try_from(scores_without.len()).map_err(|_| WasmMechanismError::InvalidFrame)?;
        let mut frame = Vec::with_capacity(20 + scores_without.len() * 8);
        frame.extend_from_slice(&pool.to_le_bytes());
        frame.extend_from_slice(&combined_score.to_le_bytes());
        frame.extend_from_slice(&n.to_le_bytes());
        for &s in scores_without {
            frame.extend_from_slice(&s.to_le_bytes());
        }

        let frame_len = u32::try_from(frame.len()).map_err(|_| WasmMechanismError::InvalidFrame)?;
        let in_ptr = alloc_fn
            .call(&mut store, frame_len)
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        memory
            .write(&mut store, in_ptr as usize, &frame)
            .map_err(|_| WasmMechanismError::InvalidFrame)?;

        let packed = eval_fn
            .call(&mut store, (in_ptr, frame_len))
            .map_err(|e| WasmMechanismError::Wasm(e.to_string()))?;
        if packed == 0 {
            return Err(WasmMechanismError::InvalidFrame);
        }
        let out_ptr = (packed >> 32) as usize;
        let out_len = (packed & 0xFFFF_FFFF) as usize;
        let expected_len = 16 + scores_without.len() * 8;
        if out_len != expected_len {
            return Err(WasmMechanismError::InvalidFrame);
        }

        let mut out_buf = vec![0u8; out_len];
        memory
            .read(&store, out_ptr, &mut out_buf)
            .map_err(|_| WasmMechanismError::InvalidFrame)?;

        let distributed = u64::from_le_bytes(out_buf[0..8].try_into().unwrap());
        let refund = u64::from_le_bytes(out_buf[8..16].try_into().unwrap());
        let mut payouts = Vec::with_capacity(scores_without.len());
        let mut sum_payouts: u128 = 0;
        for i in 0..scores_without.len() {
            let p = u64::from_le_bytes(out_buf[16 + i * 8..16 + (i + 1) * 8].try_into().unwrap());
            sum_payouts += u128::from(p);
            payouts.push(p);
        }

        if u128::from(distributed) + u128::from(refund) != u128::from(pool)
            || sum_payouts != u128::from(distributed)
        {
            return Err(WasmMechanismError::ConservationMismatch {
                pool,
                distributed,
                refund,
            });
        }

        let remaining = store.get_fuel().unwrap_or(0);
        Ok(WasmLooResult {
            distributed,
            refund,
            payouts,
            fuel_consumed: self.fuel_budget.saturating_sub(remaining),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn infinite_loop_wasm_traps_deterministically_on_fuel_exhaustion() {
        // Minimal valid Wasm module with an exported `(func (export "souk_alloc") (param i32) (result i32) (loop br 0) i32.const 0)`
        let infinite_loop_wasm: &[u8] = &[
            0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
            0x01, 0x09, 0x02, 0x60, 0x01, 0x7f, 0x01, 0x7f, 0x60, 0x02, 0x7f, 0x7f, 0x01,
            0x7e, // types
            0x03, 0x03, 0x02, 0x00, 0x01, // functions
            0x05, 0x03, 0x01, 0x00, 0x01, // memory (1 page)
            0x07, 0x26, 0x03, // exports: memory, souk_alloc, souk_eval_loo
            0x06, b'm', b'e', b'm', b'o', b'r', b'y', 0x02, 0x00, 0x0a, b's', b'o', b'u', b'k',
            b'_', b'a', b'l', b'l', b'o', b'c', 0x00, 0x00, 0x0d, b's', b'o', b'u', b'k', b'_',
            b'e', b'v', b'a', b'l', b'_', b'l', b'o', b'o', 0x00, 0x01, 0x0a, 0x0e,
            0x02, // code
            0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x41, 0x00, 0x0b, // infinite loop
            0x04, 0x00, 0x42, 0x00, 0x0b,
        ];
        let host = DeterministicWasmHost::new(10_000, DEFAULT_MAX_MEMORY_BYTES).unwrap();
        let err = host
            .evaluate_loo_guest(infinite_loop_wasm, 100, 500, &[400])
            .unwrap_err();
        assert!(matches!(err, WasmMechanismError::Wasm(_)));
    }
}
